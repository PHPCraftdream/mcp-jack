//! `SigningTransport::open_stream` over `HttpTransport` against the real
//! [`StreamLayer`] served by hyper on loopback, plain and TLS.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{mpsc, Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming};
use hyper_util::rt::TokioIo;
use mcp_jack::client::http_transport::HttpTransport;
use mcp_jack::client::transport::{HttpRequest, OpenStreamResult, SigningTransport};
use mcp_jack::server::http::{StreamBody, StreamCancellation, StreamLayer, StreamLayerBuilder};
use mcp_jack::server::modern::Profile;
use mcp_jack::server::native::{Native, NativeOptions};
use mcp_jack::server::nonce::NonceStore;
use mcp_jack::server::state::{MemoryState, RegistryEntry, StateStore};
use mcp_jack::server::verify::{Clock, VerifierBuilder};
use mcp_jack::stream::StreamCode;
use mcp_jack::user_key::ServerSigningKey;
use tower::{Layer, ServiceExt};

use super::{
    cert_der, gen_ca, gen_leaf, make_transport, oracle, server_tls_parts, signing_transport,
    tls_server_config,
};
use crate::common::fixtures;
use crate::common::harness::{FIXTURE_AUD, FIXTURE_NOW};

const PATIENCE: Duration = Duration::from_secs(30);
const MESSAGE: &str = r#"{"jsonrpc":"2.0","method":"notifications/events/heartbeat"}"#;
const REQUEST_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"svc.status","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
const SERVER_SEED: [u8; 32] = [43; 32];

/// How the handler's body goes on after its queued frames.
enum Tail {
    End,
    Fail,
    /// Pends forever; dropping the body disconnects the channel.
    Pend {
        _dropped: mpsc::Sender<()>,
    },
}

struct EventBody {
    frames: VecDeque<Bytes>,
    tail: Tail,
}

impl EventBody {
    fn events(count: usize, tail: Tail) -> Self {
        let event = Bytes::from(format!("data: {MESSAGE}\n\n"));
        EventBody {
            frames: std::iter::repeat_n(event, count).collect(),
            tail,
        }
    }
}

impl Body for EventBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        if let Some(bytes) = self.frames.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        match self.tail {
            Tail::End => Poll::Ready(None),
            Tail::Fail => Poll::Ready(Some(Err(std::io::Error::other("handler failed")))),
            Tail::Pend { .. } => Poll::Pending,
        }
    }
}

type Respond = Arc<dyn Fn(&http::Request<Full<Bytes>>) -> http::Response<EventBody> + Send + Sync>;

/// The wrapped service. Named types: closures here defeat the `Send` proof of the spawned task.
#[derive(Clone)]
struct Handler(Respond);

impl tower::Service<http::Request<Full<Bytes>>> for Handler {
    type Response = http::Response<EventBody>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Full<Bytes>>) -> Self::Future {
        std::future::ready(Ok((self.0)(&req)))
    }
}

/// One connection's hyper service: the stream layer around [`Handler`].
struct Layered {
    layer: Arc<StreamLayer>,
    handler: Handler,
}

impl hyper::service::Service<http::Request<Incoming>> for Layered {
    type Response = http::Response<StreamBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn call(&self, req: http::Request<Incoming>) -> Self::Future {
        Box::pin(self.layer.layer(self.handler.clone()).oneshot(req))
    }
}

fn answer(content_type: &str, body: EventBody) -> http::Response<EventBody> {
    http::Response::builder()
        .status(200)
        .header("Content-Type", content_type)
        .body(body)
        .expect("response parts")
}

fn layer(profile: Profile) -> StreamLayer {
    let state = MemoryState::new();
    let registry = fixtures::load_registry().expect("registry.json");
    state
        .update(&mut |edit| {
            for e in &registry.keys {
                edit.put_key(RegistryEntry {
                    kid: e.kid.clone(),
                    public_key: e.public_key.clone(),
                    name: e.name.clone(),
                    admin: e.admin,
                    not_before: e.not_before,
                    not_after: e.not_after,
                });
            }
            Ok(())
        })
        .expect("seed registry");
    let now: Clock = Arc::new(|| FIXTURE_NOW);
    let verifier = VerifierBuilder::new(FIXTURE_AUD.to_string(), Arc::new(state))
        .nonces(Arc::new(NonceStore::new()))
        .audit(None)
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
        .window_seconds(30)
        .now(now)
        .try_build()
        .expect("verifier");
    StreamLayerBuilder::new(
        Arc::new(verifier),
        ServerSigningKey::from_bytes(&SERVER_SEED),
    )
    .profile(profile)
    .build()
}

/// Serves until the returned runtime is dropped.
fn serve(
    profile: Profile,
    tls: Option<tokio_rustls::TlsAcceptor>,
    respond: Respond,
) -> (tokio::runtime::Runtime, String) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind loopback");
    let scheme = if tls.is_some() { "https" } else { "http" };
    let url = format!("{scheme}://{}/mcp", listener.local_addr().expect("address"));
    let layer = Arc::new(layer(profile));
    runtime.spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let service = Layered {
                layer: layer.clone(),
                handler: Handler(respond.clone()),
            };
            let tls = tls.clone();
            tokio::spawn(async move {
                let http = hyper::server::conn::http1::Builder::new();
                // A client that goes away is an expected connection error here.
                let _ = match tls {
                    Some(tls) => match tls.accept(socket).await {
                        Ok(socket) => http.serve_connection(TokioIo::new(socket), service).await,
                        Err(_) => return,
                    },
                    None => http.serve_connection(TokioIo::new(socket), service).await,
                };
            });
        }
    });
    (runtime, url)
}

fn client(ca: Option<Vec<u8>>) -> SigningTransport<HttpTransport> {
    let mut client = signing_transport(make_transport(PATIENCE, ca), &oracle());
    client.server_key = ServerSigningKey::from_bytes(&SERVER_SEED)
        .verifying_key()
        .to_bytes();
    client
}

fn request(url: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".to_owned(),
        url: url.to_owned(),
        headers: [
            ("MCP-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "svc.status"),
            ("Content-Type", "application/json"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .to_vec(),
        body: REQUEST_BODY.to_vec(),
    }
}

fn open(client: &SigningTransport<HttpTransport>, url: &str) -> OpenStreamResult {
    client
        .open_stream(request(url))
        .unwrap_or_else(|e| panic!("open_stream: {e}"))
}

fn assert_complete_stream(result: OpenStreamResult) {
    let OpenStreamResult::Stream(mut stream) = result else {
        panic!("expected a stream");
    };
    assert_eq!(stream.next(), Some(Ok(MESSAGE.to_owned())));
    assert_eq!(stream.next(), Some(Ok(MESSAGE.to_owned())));
    assert!(
        stream.next().is_none(),
        "the end frame completes the stream"
    );
    assert_eq!(stream.frames_verified(), 3);
}

fn two_events() -> Respond {
    Arc::new(|_| answer("text/event-stream", EventBody::events(2, Tail::End)))
}

#[test]
fn a_signed_stream_verifies_to_its_end() {
    let (_runtime, url) = serve(Profile::Modern, None, two_events());
    assert_complete_stream(open(&client(None), &url));
}

#[test]
fn a_signed_stream_verifies_over_tls_and_an_unknown_ca_is_refused() {
    let (ca, issuer) = gen_ca("mcp-jack stream test CA");
    let (leaf, leaf_key) = gen_leaf("127.0.0.1", &issuer);
    let (chain, key) = server_tls_parts(&leaf, &leaf_key, &ca);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_server_config(chain, key)));
    let (_runtime, url) = serve(Profile::Modern, Some(acceptor), two_events());
    assert_complete_stream(open(&client(Some(cert_der(&ca))), &url));

    let (other, _) = gen_ca("an unrelated CA");
    let error = client(Some(cert_der(&other)))
        .open_stream(request(&url))
        .err()
        .expect("unknown CA");
    assert!(error.to_string().contains("TLS:"), "{error}");
}

#[test]
fn a_non_stream_answer_is_a_verified_response() {
    let respond: Respond = Arc::new(|_| {
        let mut body = EventBody::events(0, Tail::End);
        body.frames.push_back(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"result":{"marker":7}}"#,
        ));
        answer("application/json", body)
    });
    let (_runtime, url) = serve(Profile::Modern, None, respond);
    let OpenStreamResult::Response(response) = open(&client(None), &url) else {
        panic!("expected a buffered response");
    };
    assert_eq!(response.status, 200);
    assert!(String::from_utf8_lossy(&response.body).contains("\"marker\":7"));
}

#[test]
fn a_signed_refusal_is_a_verified_response() {
    let (_runtime, url) = serve(Profile::Legacy, None, two_events());
    let OpenStreamResult::Response(response) = open(&client(None), &url) else {
        panic!("expected a buffered response");
    };
    assert_eq!(response.status, 501);
}

#[test]
fn a_failed_handler_truncates_the_stream() {
    let respond: Respond =
        Arc::new(|_| answer("text/event-stream", EventBody::events(1, Tail::Fail)));
    let (_runtime, url) = serve(Profile::Modern, None, respond);
    let OpenStreamResult::Stream(mut stream) = open(&client(None), &url) else {
        panic!("expected a stream");
    };
    assert_eq!(stream.next(), Some(Ok(MESSAGE.to_owned())));
    let failure = stream.next().expect("terminal").expect_err("failure");
    assert_eq!(failure.code, StreamCode::Truncated);
}

#[test]
fn dropping_the_stream_cancels_the_server_handler() {
    let (dropped, body_dropped) = mpsc::channel::<()>();
    let (token, tokens) = mpsc::channel::<StreamCancellation>();
    let dropped = Mutex::new(Some(dropped));
    let respond: Respond = Arc::new(move |req| {
        let cancellation = req.extensions().get::<StreamCancellation>();
        let _ = token.send(cancellation.expect("stream token").clone());
        let _dropped = dropped.lock().expect("sender").take().expect("one request");
        answer(
            "text/event-stream",
            EventBody::events(1, Tail::Pend { _dropped }),
        )
    });
    let (_runtime, url) = serve(Profile::Modern, None, respond);
    let OpenStreamResult::Stream(mut stream) = open(&client(None), &url) else {
        panic!("expected a stream");
    };
    assert_eq!(stream.next(), Some(Ok(MESSAGE.to_owned())));
    let token = tokens.recv_timeout(PATIENCE).expect("token");
    assert!(!token.is_cancelled());
    drop(stream);
    assert_eq!(
        body_dropped.recv_timeout(PATIENCE),
        Err(mpsc::RecvTimeoutError::Disconnected),
        "the server drops the handler body"
    );
    assert!(token.is_cancelled());
}
