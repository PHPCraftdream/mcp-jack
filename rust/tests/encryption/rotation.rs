//! The server-key client against a server in each mode, with every answer
//! verified by the keys of its trust store.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tower::{Layer, ServiceExt};

use mcp_jack::auth_header::{format_response_auth, parse_request_auth, ResponseAuth};
use mcp_jack::client::rotation_http::RotationHttpClient;
use mcp_jack::client::signer::{InMemorySigner, Signer};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::Encryption;
use mcp_jack::error::JackError;
use mcp_jack::rotation::{
    create_record, Binding, Checkpoint, OwnedBinding, RotationStoreOptions, RotationTrustStore,
};
use mcp_jack::server::http::{HandlerBuilder, JackLayer};
use mcp_jack::server::state::{MemoryState, RegistryEntry, StateStore};
use mcp_jack::server::verify::{NativeCall, NativeResult, NativeTools, VerifierBuilder};
use mcp_jack::signing::response_signing_string;
use mcp_jack::user_key::ServerSigningKey;

use super::harness::{is_envelope, is_open};

const TS: u64 = 1200;
const AUD: &str = "rotation-enc-test";
const ANCHOR_SEED: [u8; 32] = [31; 32];

fn anchor() -> InMemorySigner {
    InMemorySigner::from_seed(&ANCHOR_SEED).expect("seed")
}

fn caller() -> InMemorySigner {
    InMemorySigner::from_seed(&[61; 32]).expect("seed")
}

fn checkpoint() -> Checkpoint {
    Checkpoint {
        ordinal: 0,
        hash: "-".to_owned(),
        kid: anchor().kid().to_owned(),
        public_key: anchor().public_key(),
        published_at: 0,
    }
}

/// The published page: one record after the anchor.
fn page(endpoint: &str) -> Value {
    let next = InMemorySigner::from_seed(&[32; 32]).expect("seed");
    let binding = Binding { endpoint, aud: AUD };
    let record =
        create_record(binding, &checkpoint(), &anchor(), &next, TS).expect("signed record");
    json!({
        "current": {
            "kid": anchor().kid(),
            "public_key": encode_b64url(&anchor().public_key()),
        },
        "records": [record.wire],
        "head": { "ordinal": record.ordinal, "hash": record.hash },
        "complete": true,
    })
}

/// `jack.server.key`, counting its executions.
#[derive(Default)]
struct Pages {
    page: Mutex<Value>,
    served: Mutex<usize>,
}

impl NativeTools for Pages {
    fn call(&self, _call: &mut NativeCall) -> Result<NativeResult, JackError> {
        *self.served.lock().unwrap() += 1;
        Ok(NativeResult::new(self.page.lock().unwrap().clone()))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Behaviour {
    Serve,
    /// A signed page in the clear in answer to an envelope.
    ClearAnswer,
    /// An unsigned "not supported" in answer to the opening.
    UnsignedRefusal,
}

struct Shared {
    layer: Mutex<Arc<JackLayer>>,
    pages: Arc<Pages>,
    bodies: Mutex<Vec<Vec<u8>>>,
    behaviour: Mutex<Behaviour>,
}

fn layer(mode: Encryption, pages: Arc<Pages>) -> Arc<JackLayer> {
    let state = MemoryState::new();
    state
        .update(&mut |edit| {
            edit.put_key(RegistryEntry {
                kid: caller().kid().to_owned(),
                public_key: encode_b64url(&caller().public_key()),
                name: "alice".to_owned(),
                admin: false,
                not_before: None,
                not_after: None,
            });
            Ok(())
        })
        .expect("registry");
    let verifier = VerifierBuilder::new(AUD, Arc::new(state))
        .server_keys(pages)
        .now(Arc::new(|| TS as i64))
        .try_build()
        .expect("verifier");
    let key = ServerSigningKey::from_bytes(&ANCHOR_SEED);
    Arc::new(
        HandlerBuilder::new(Arc::new(verifier), key)
            .encryption(mode)
            .build(),
    )
}

/// A signed or unsigned answer the SDK server would not give.
fn scripted(
    behaviour: Behaviour,
    shared: &Shared,
    request_auth: &str,
    body: &[u8],
) -> Option<http::Response<Full<Bytes>>> {
    let (status, text, signed) = match behaviour {
        Behaviour::ClearAnswer if is_envelope(body) => {
            let payload = shared.pages.page.lock().unwrap().clone();
            let text = json!({"jsonrpc": "2.0", "id": 1, "result": {
                "content": [{"type": "text", "text": payload.to_string()}],
                "structuredContent": payload,
                "isError": false,
            }});
            (200, text.to_string(), true)
        }
        Behaviour::UnsignedRefusal if is_open(body) => {
            let text = json!({"error": {"code": "operation_denied", "message": "m"}});
            (403, text.to_string(), false)
        }
        _ => return None,
    };
    let mut response = http::Response::builder().status(status);
    if signed {
        let key = ServerSigningKey::from_bytes(&ANCHOR_SEED);
        let sig = parse_request_auth(&[request_auth]).expect("auth").sig;
        let message = response_signing_string(
            i64::from(status),
            &sig,
            key.kid(),
            TS as i64,
            text.as_bytes(),
        );
        let header = format_response_auth(&ResponseAuth {
            kid: key.kid().to_owned(),
            ts: TS as i64,
            sig: encode_b64url(&key.sign(message.as_bytes())),
        });
        response = response.header("Jack-Auth", header);
    }
    Some(
        response
            .body(Full::new(Bytes::from(text)))
            .expect("response"),
    )
}

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let mut token = [0; 16];
        getrandom::fill(&mut token).expect("entropy");
        let name = format!("jack-rotation-enc-{}", encode_b64url(&token));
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

type Clock = fn() -> Result<u64, mcp_jack::rotation::RotationError>;

struct World {
    shared: Arc<Shared>,
    endpoint: String,
    store: RotationTrustStore<Clock>,
    _sandbox: Sandbox,
    _runtime: tokio::runtime::Runtime,
}

impl World {
    fn new(server: Encryption) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let pages = Arc::new(Pages::default());
        let shared = Arc::new(Shared {
            layer: Mutex::new(layer(server, Arc::clone(&pages))),
            pages,
            bodies: Mutex::new(Vec::new()),
            behaviour: Mutex::new(Behaviour::Serve),
        });
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let endpoint = format!("http://{}/mcp", listener.local_addr().expect("address"));
        *shared.pages.page.lock().unwrap() = page(&endpoint);
        let accept = Arc::clone(&shared);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let shared = Arc::clone(&accept);
                tokio::spawn(async move {
                    let handle = hyper::service::service_fn(
                        move |request: http::Request<hyper::body::Incoming>| {
                            serve(Arc::clone(&shared), request)
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), handle)
                        .await;
                });
            }
        });
        let sandbox = Sandbox::new();
        let path = sandbox.0.join("trust");
        let options = RotationStoreOptions {
            binding: OwnedBinding {
                endpoint: endpoint.clone(),
                aud: AUD.to_owned(),
            },
            window: 30,
            checkpoint: checkpoint(),
        };
        let clock: Clock = || Ok(TS);
        RotationTrustStore::initialize_unused(&path, options.clone(), clock).expect("initialize");
        let store = RotationTrustStore::open(&path, options, clock).expect("open");
        Self {
            shared,
            endpoint,
            store,
            _sandbox: sandbox,
            _runtime: runtime,
        }
    }

    fn client(&self, mode: Encryption) -> RotationHttpClient {
        let binding = OwnedBinding {
            endpoint: self.endpoint.clone(),
            aud: AUD.to_owned(),
        };
        RotationHttpClient::new(
            binding,
            30,
            checkpoint(),
            Arc::new(caller()),
            Duration::from_secs(20),
        )
        .expect("client")
        .with_encryption(mode)
    }

    /// The refresh result's `committed`, or the refusal code.
    fn refresh(&mut self, client: &RotationHttpClient) -> Result<bool, String> {
        client
            .refresh(&mut self.store)
            .map(|result| result.committed)
            .map_err(|error| error.error().code.clone())
    }

    fn revision(&mut self) -> u64 {
        self.store.snapshot().expect("snapshot").0.revision
    }

    fn served(&self) -> usize {
        *self.shared.pages.served.lock().unwrap()
    }

    fn bodies(&self) -> Vec<Vec<u8>> {
        self.shared.bodies.lock().unwrap().clone()
    }
}

async fn serve(
    shared: Arc<Shared>,
    request: http::Request<hyper::body::Incoming>,
) -> Result<http::Response<Full<Bytes>>, Infallible> {
    let (parts, body) = request.into_parts();
    let body = body.collect().await.expect("body").to_bytes();
    shared.bodies.lock().unwrap().push(body.to_vec());
    let behaviour = *shared.behaviour.lock().unwrap();
    let auth = parts.headers["Jack-Auth"].to_str().expect("auth");
    if let Some(response) = scripted(behaviour, &shared, auth, &body) {
        return Ok(response);
    }
    let layer = Arc::clone(&shared.layer.lock().unwrap());
    let inner = tower::service_fn(|_: http::Request<Full<Bytes>>| async {
        Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::new())))
    });
    layer
        .layer(inner)
        .oneshot(http::Request::from_parts(parts, Full::new(body)))
        .await
}

fn only_protected(bodies: &[Vec<u8>]) -> bool {
    bodies.iter().all(|b| is_open(b) || is_envelope(b))
}

#[test]
fn a_required_server_is_refreshed_inside_a_session() {
    for mode in [Encryption::Optional, Encryption::Required] {
        let mut world = World::new(Encryption::Required);
        let client = world.client(mode);
        assert_eq!(world.refresh(&client), Ok(true), "{mode:?}");
        assert_eq!(world.refresh(&client), Ok(false), "{mode:?}");
        assert_eq!(world.revision(), 2);
        let bodies = world.bodies();
        // One opening for both calls.
        assert_eq!(bodies.len(), 3, "{mode:?}");
        assert!(is_open(&bodies[0]) && is_envelope(&bodies[1]) && is_envelope(&bodies[2]));
    }
    let mut world = World::new(Encryption::Required);
    let client = world.client(Encryption::Off);
    assert_eq!(
        world.refresh(&client),
        Err("rotation_result_invalid".into())
    );
    assert_eq!(world.served(), 0);
}

#[test]
fn an_optional_server_takes_both() {
    for mode in [Encryption::Off, Encryption::Required] {
        let mut world = World::new(Encryption::Optional);
        let client = world.client(mode);
        assert_eq!(world.refresh(&client), Ok(true), "{mode:?}");
        assert_eq!(
            world.bodies().len(),
            if mode == Encryption::Off { 1 } else { 2 }
        );
    }
}

#[test]
fn an_off_server_gets_a_plain_request_only_from_an_optional_client() {
    let mut world = World::new(Encryption::Off);
    let client = world.client(Encryption::Required);
    assert_eq!(world.refresh(&client), Err("encryption_unavailable".into()));
    assert_eq!(world.bodies().len(), 1);
    assert!(only_protected(&world.bodies()));
    assert_eq!(world.served(), 0);

    let client = world.client(Encryption::Optional);
    assert_eq!(world.refresh(&client), Ok(true));
    let bodies = world.bodies();
    assert_eq!(bodies.len(), 3);
    assert!(!only_protected(&bodies[2..]));
}

#[test]
fn a_restart_costs_one_resend_and_one_execution() {
    let mut world = World::new(Encryption::Required);
    let client = world.client(Encryption::Required);
    world.refresh(&client).expect("first");
    let pages = Arc::clone(&world.shared.pages);
    *world.shared.layer.lock().unwrap() = layer(Encryption::Required, pages);
    assert_eq!(world.refresh(&client), Ok(false));
    assert_eq!(world.served(), 2);
    let bodies = world.bodies();
    // open, envelope; refused envelope, open, resent envelope.
    assert_eq!(bodies.len(), 5);
    assert!(is_open(&bodies[3]) && is_envelope(&bodies[4]));
    assert!(only_protected(&bodies));
}

#[test]
fn a_clear_answer_to_an_envelope_extends_no_trust() {
    let mut world = World::new(Encryption::Required);
    *world.shared.behaviour.lock().unwrap() = Behaviour::ClearAnswer;
    let client = world.client(Encryption::Required);
    let refused = world.refresh(&client);
    assert_eq!(refused, Err("encryption_plaintext_response".into()));
    assert_eq!(world.revision(), 1);
    assert!(only_protected(&world.bodies()));
}

#[test]
fn an_unverified_refusal_never_leads_to_a_plain_request() {
    for mode in [Encryption::Optional, Encryption::Required] {
        let mut world = World::new(Encryption::Required);
        *world.shared.behaviour.lock().unwrap() = Behaviour::UnsignedRefusal;
        let client = world.client(mode);
        assert!(world.refresh(&client).is_err());
        assert_eq!(world.bodies().len(), 1);
        assert!(only_protected(&world.bodies()), "{mode:?}");
    }
}

#[test]
fn the_wire_half_alone_is_refused_under_encryption() {
    let mut world = World::new(Encryption::Required);
    let client = world.client(Encryption::Required);
    let error = client
        .refresh_response(&mut world.store)
        .map(|_| ())
        .expect_err("refused");
    assert_eq!(error.code, "encryption_required");
    assert!(world.bodies().is_empty());
}

#[test]
fn a_server_that_now_requires_encryption_is_asked_again() {
    let mut world = World::new(Encryption::Off);
    let client = world.client(Encryption::Optional);
    assert_eq!(world.refresh(&client), Ok(true));
    let pages = Arc::clone(&world.shared.pages);
    *world.shared.layer.lock().unwrap() = layer(Encryption::Required, pages);
    let sent = world.bodies().len();
    assert_eq!(
        world.refresh(&client),
        Err("rotation_result_invalid".into())
    );
    assert_eq!(world.bodies().len(), sent + 1, "not resent");
    assert_eq!(world.refresh(&client), Ok(false));
    assert!(is_envelope(world.bodies().last().unwrap()));
}
