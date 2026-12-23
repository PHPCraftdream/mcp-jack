//! A real SDK server in this process, and a scripted one signing with the same
//! key. Both record every request.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tower::{Layer, ServiceExt};

use mcp_jack::auth_header::{format_response_auth, parse_request_auth, ResponseAuth};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::Encryption;
use mcp_jack::server::http::HandlerBuilder;
use mcp_jack::server::modern::Profile;
use mcp_jack::server::native::{Native, NativeOptions};
use mcp_jack::server::state_file::FileState;
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::signing::response_signing_string;
use mcp_jack::user_key::ServerSigningKey;

pub const AUD: &str = "https://commands.test/mcp";
const SERVER_SEED: [u8; 32] = [42; 32];

#[derive(Clone)]
pub struct Seen {
    pub method: String,
    pub target: String,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
}

/// One scripted answer.
#[derive(Clone)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    pub signed: bool,
}

impl Reply {
    /// A signed `200` tool result around `structured`.
    pub fn result(structured: &str) -> Self {
        Self::body(format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"structuredContent":{structured}}}}}"#
        ))
    }

    pub fn body(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: vec![("Content-Type", "application/json".to_owned())],
            body: body.into(),
            signed: true,
        }
    }
}

#[derive(Clone)]
pub enum Behaviour {
    Serve,
    /// The server does the work and the connection drops without an answer.
    LoseAnswer,
    /// No answer at all.
    Stall,
    Answer(Reply),
}

struct Shared {
    seen: Mutex<Vec<Seen>>,
    behaviour: Mutex<Behaviour>,
}

pub struct Server {
    address: SocketAddr,
    shared: Arc<Shared>,
    service: Arc<Mutex<Served>>,
    state_path: String,
    _runtime: tokio::runtime::Runtime,
}

pub fn server_key() -> ServerSigningKey {
    ServerSigningKey::from_bytes(&SERVER_SEED)
}

fn signed(reply: &Reply, request_sig: &str) -> http::Response<Full<Bytes>> {
    let mut builder = http::Response::builder().status(reply.status);
    for (name, value) in &reply.headers {
        builder = builder.header(*name, value);
    }
    if reply.signed {
        let key = server_key();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let message = response_signing_string(
            i64::from(reply.status),
            request_sig,
            key.kid(),
            ts,
            &reply.body,
        );
        builder = builder.header(
            "Jack-Auth",
            format_response_auth(&ResponseAuth {
                kid: key.kid().to_owned(),
                ts,
                sig: encode_b64url(&key.sign(message.as_bytes())),
            }),
        );
    }
    builder
        .body(Full::new(Bytes::from(reply.body.clone())))
        .expect("response")
}

/// The SDK server over the state file.
fn service(state: &str, encryption: Encryption) -> Served {
    let state = Arc::new(FileState::open(state).expect("state file"));
    let verifier = Arc::new(
        VerifierBuilder::new(AUD.to_owned(), state)
            .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
            .try_build()
            .expect("verifier"),
    );
    let inner = tower::service_fn(
        (|_| std::future::ready(Ok(http::Response::new(Full::new(Bytes::new())))))
            as fn(http::Request<Full<Bytes>>) -> Inner,
    );
    HandlerBuilder::new(verifier, server_key())
        .with_profile(Profile::Both)
        .encryption(encryption)
        .build()
        .layer(inner)
}

type Inner = std::future::Ready<Result<http::Response<Full<Bytes>>, Infallible>>;
type Served = mcp_jack::server::http::JackService<
    tower::util::ServiceFn<fn(http::Request<Full<Bytes>>) -> Inner>,
>;

impl Server {
    /// A new server over the same state with another setting.
    pub fn restart_encrypted(&mut self, encryption: Encryption) {
        *self.service.lock().unwrap() = service(&self.state_path, encryption);
    }

    /// Serves the state file at `state` on a loopback port.
    pub fn start(state: &str) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let state_path = state.to_owned();
        let service = Arc::new(Mutex::new(service(&state_path, Encryption::Off)));
        let restarted = Arc::clone(&service);
        let shared = Arc::new(Shared {
            seen: Mutex::new(Vec::new()),
            behaviour: Mutex::new(Behaviour::Serve),
        });
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let accept = Arc::clone(&shared);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (shared, service) = (Arc::clone(&accept), Arc::clone(&restarted));
                tokio::spawn(async move {
                    let handle = hyper::service::service_fn(
                        move |request: http::Request<hyper::body::Incoming>| {
                            let shared = Arc::clone(&shared);
                            let service = service.lock().unwrap().clone();
                            async move {
                                let (parts, body) = request.into_parts();
                                let body = body.collect().await.expect("body").to_bytes();
                                shared.seen.lock().unwrap().push(Seen {
                                    method: parts.method.to_string(),
                                    target: parts.uri.to_string(),
                                    headers: parts.headers.clone(),
                                    body: body.to_vec(),
                                });
                                let behaviour = shared.behaviour.lock().unwrap().clone();
                                let lose = matches!(behaviour, Behaviour::LoseAnswer);
                                match behaviour {
                                    Behaviour::Answer(reply) => {
                                        let auth = parts.headers["Jack-Auth"].to_str().unwrap();
                                        let sig = parse_request_auth(&[auth]).unwrap().sig;
                                        Ok(signed(&reply, &sig))
                                    }
                                    Behaviour::Stall => std::future::pending().await,
                                    Behaviour::Serve | Behaviour::LoseAnswer => {
                                        let request =
                                            http::Request::from_parts(parts, Full::new(body));
                                        let response = service
                                            .oneshot(request)
                                            .await
                                            .map_err(|_| std::io::Error::other("service"))?;
                                        if lose {
                                            return Err(std::io::Error::other("lost"));
                                        }
                                        Ok(response)
                                    }
                                }
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), handle)
                        .await;
                });
            }
        });
        Self {
            address,
            shared,
            service,
            state_path,
            _runtime: runtime,
        }
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}/mcp", self.address)
    }

    pub fn behave(&self, behaviour: Behaviour) {
        *self.shared.behaviour.lock().unwrap() = behaviour;
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }

    pub fn count(&self) -> usize {
        self.shared.seen.lock().unwrap().len()
    }
}
