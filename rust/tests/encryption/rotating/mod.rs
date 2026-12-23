//! A rotating server with encryption: the real signer selection and page check
//! of `RotationServerProvider` behind the server-key client, ordinary calls and
//! streams.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use tower::{Layer, ServiceExt};

use mcp_jack::client::http_transport::HttpTransport;
use mcp_jack::client::rotation_http::RotationHttpClient;
use mcp_jack::client::signer::{InMemorySigner, Signer};
use mcp_jack::client::transport::{OpenStreamResult, SigningTransport, Transport};
use mcp_jack::client::EncryptingTransport;
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::Encryption;
use mcp_jack::rotation::{
    Checkpoint, OwnedBinding, RotationError, RotationServerKey, RotationServerProvider,
    RotationServerStore, RotationServerStoreOptions, RotationStoreOptions, RotationTrustStore,
};
use mcp_jack::server::http::{StreamLayer, StreamLayerBuilder};
use mcp_jack::server::modern::Profile;
use mcp_jack::server::server_key::ServerKeyTool;
use mcp_jack::server::state::{MemoryState, RegistryEntry, StateStore};
use mcp_jack::server::verify::VerifierBuilder;

use super::harness::call;

const TS: u64 = 1200;
const AUD: &str = "rotating-enc-test";

type Clock = fn() -> Result<u64, RotationError>;

const CLOCK: Clock = || Ok(TS);

fn key(seed: u8) -> InMemorySigner {
    InMemorySigner::from_seed(&[seed; 32]).expect("seed")
}

fn checkpoint() -> Checkpoint {
    Checkpoint {
        ordinal: 0,
        hash: "-".to_owned(),
        kid: key(31).kid().to_owned(),
        public_key: key(31).public_key(),
        published_at: 0,
    }
}

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let mut token = [0; 16];
        getrandom::fill(&mut token).expect("entropy");
        let name = format!("jack-rotating-enc-{}", encode_b64url(&token));
        let path = std::env::temp_dir().join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("sandbox");
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&path).expect("sandbox");
        Self(path)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The layer over a ring that has published its next key.
fn layer(sandbox: &Sandbox, endpoint: &str) -> Arc<StreamLayer> {
    let binding = OwnedBinding {
        endpoint: endpoint.to_owned(),
        aud: AUD.to_owned(),
    };
    let options = RotationServerStoreOptions {
        binding,
        window: 30,
        checkpoint: checkpoint(),
        anchor_reference: "anchor".to_owned(),
    };
    let path = sandbox.0.join("ring");
    RotationServerStore::initialize_unused(&path, options.clone(), CLOCK).expect("initialize");
    let store = RotationServerStore::open(&path, options, CLOCK).expect("open");
    let store = Arc::new(std::sync::Mutex::new(store));
    let inventory = [("anchor", 31), ("next", 32)]
        .map(|(reference, seed)| RotationServerKey {
            reference: reference.to_owned(),
            signer: Arc::new(key(seed)),
        })
        .into();
    let provider =
        Arc::new(RotationServerProvider::new(Arc::clone(&store), inventory).expect("inventory"));
    provider.announce("next", key(32).kid()).expect("announce");

    let state = MemoryState::new();
    state
        .update(&mut |edit| {
            edit.put_key(RegistryEntry {
                kid: key(61).kid().to_owned(),
                public_key: encode_b64url(&key(61).public_key()),
                name: "alice".to_owned(),
                admin: false,
                not_before: None,
                not_after: None,
            });
            Ok(())
        })
        .expect("registry");
    let tool = Arc::new(ServerKeyTool::new(store, Arc::clone(&provider)));
    let verifier = VerifierBuilder::new(AUD, Arc::new(state))
        .server_keys(tool)
        .now(Arc::new(|| TS as i64))
        .try_build()
        .expect("verifier");
    Arc::new(
        StreamLayerBuilder::rotating(Arc::new(verifier), provider)
            .with_profile(Profile::Both)
            .encryption(Encryption::Required)
            .build(),
    )
}

/// The wrapped handler: an event stream for `svc.events`, else a JSON result.
fn handler(events: bool) -> http::Response<Full<Bytes>> {
    let (content_type, body) = if events {
        ("text/event-stream", "data: {\"note\":\"one\"}\n\n")
    } else {
        (
            "application/json",
            r#"{"jsonrpc":"2.0","id":7,"result":{}}"#,
        )
    };
    http::Response::builder()
        .header("Content-Type", content_type)
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("response")
}

struct World {
    endpoint: String,
    sandbox: Sandbox,
    _runtime: tokio::runtime::Runtime,
}

impl World {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let endpoint = format!("http://{}/mcp", listener.local_addr().expect("address"));
        let sandbox = Sandbox::new();
        let layer = layer(&sandbox, &endpoint);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let layer = Arc::clone(&layer);
                tokio::spawn(async move {
                    let handle = hyper::service::service_fn(
                        move |request: http::Request<hyper::body::Incoming>| {
                            let inner = tower::service_fn(|request: http::Request<Full<Bytes>>| {
                                let events = request
                                    .headers()
                                    .get("Mcp-Name")
                                    .is_some_and(|name| name == "svc.events");
                                async move { Ok::<_, Infallible>(handler(events)) }
                            });
                            layer.layer(inner).oneshot(request)
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), handle)
                        .await;
                });
            }
        });
        Self {
            endpoint,
            sandbox,
            _runtime: runtime,
        }
    }
}

#[test]
fn a_required_client_commits_the_published_key() {
    let world = World::new();
    let options = RotationStoreOptions {
        binding: OwnedBinding {
            endpoint: world.endpoint.clone(),
            aud: AUD.to_owned(),
        },
        window: 30,
        checkpoint: checkpoint(),
    };
    let path = world.sandbox.0.join("trust");
    RotationTrustStore::initialize_unused(&path, options.clone(), CLOCK).expect("initialize");
    let mut store = RotationTrustStore::open(&path, options.clone(), CLOCK).expect("open");
    let client = RotationHttpClient::new(
        options.binding,
        30,
        checkpoint(),
        Arc::new(key(61)),
        Duration::from_secs(20),
    )
    .expect("client")
    .with_encryption(Encryption::Required);
    let result = client.refresh(&mut store).expect("refresh");
    assert!(result.committed && result.complete);
    assert_eq!(result.revision, 2);
    assert_eq!(result.head.ordinal, 1);
}

#[test]
fn ordinary_calls_and_streams_work_behind_the_rotating_signer() {
    let world = World::new();
    let http = HttpTransport::new().expect("transport");
    let server_key = key(31).public_key();
    let mut signing = SigningTransport::new(http, AUD, Arc::new(key(61)), server_key);
    signing.now = Arc::new(|| TS as i64);
    let transport = EncryptingTransport::new(signing, Encryption::Required);

    let response = transport
        .round_trip(call(&world.endpoint, "svc.echo", true))
        .expect("call");
    assert_eq!(response.status, 200);
    assert!(String::from_utf8_lossy(&response.body).contains("\"result\""));

    let request = call(&world.endpoint, "svc.events", true);
    let OpenStreamResult::Stream(stream) = transport.open_stream(request).expect("open") else {
        panic!("not a stream");
    };
    let messages: Vec<String> = stream.map(|m| m.expect("verified")).collect();
    assert_eq!(messages, [r#"{"note":"one"}"#]);
}
