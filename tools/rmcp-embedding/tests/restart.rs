//! Restart behaviour of the durable server: users, invites and replay protection survive a stop
//! and a start on the same data directory; an in-memory server forgets a replay.
use hyper::{body::Incoming, server::conn::http1};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use mcp_jack::client::{
    Client, ClientEra, HttpRequest, HttpResponse, HttpTransport, InMemorySigner, NonceSource,
    RpcClientBuilder, Transport, TransportError,
};
use mcp_jack::user_key::ServerSigningKey;
use rmcp_embedding::{
    build_service,
    durable_server::{build_durable_service, initialize, issue_first_admin_invite, DurableHandle},
    Counts,
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

const NOW: i64 = 1_782_000_000;
/// Deployment identity: identical before and after every restart, whatever port is bound.
const AUDIENCE: &str = "http://jack.example.test/mcp";
const SERVER_SEED: [u8; 32] = [0x44; 32];

async fn blocking<T: Send + 'static, E: Send + 'static>(
    operation: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    tokio::task::spawn_blocking(operation)
        .await
        .expect("blocking operation panicked")
}

/// A private data directory removed on drop.
struct DataDir(PathBuf);

impl DataDir {
    fn new() -> Self {
        // Tests run in parallel threads of one process: the clock alone can repeat, a counter cannot.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_nanos();
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "jack-rmcp-restart-{}-{nanos}-{serial}",
            std::process::id()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("server.seed"), SERVER_SEED).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                path.join("server.seed"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        Self(path)
    }
}

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Signs nothing itself: adds the Accept header rmcp expects and records every request.
struct Recording {
    inner: HttpTransport,
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

impl Transport for Recording {
    fn round_trip(&self, mut request: HttpRequest) -> Result<HttpResponse, TransportError> {
        request.headers.push((
            "Accept".into(),
            "application/json, text/event-stream".into(),
        ));
        self.requests.lock().unwrap().push(request.clone());
        self.inner.round_trip(request)
    }
}

fn accept<S>(listener: tokio::net::TcpListener, service: S) -> tokio::task::JoinHandle<()>
where
    S: Clone
        + tower::Service<
            hyper::Request<Incoming>,
            Response = http::Response<http_body_util::Full<bytes::Bytes>>,
            Error = std::convert::Infallible,
        > + 'static,
    S::Future: 'static,
{
    tokio::task::spawn_local(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service.clone();
            tokio::task::spawn_local(async move {
                let bridge = tower::service_fn(move |request: hyper::Request<Incoming>| {
                    let service = service.clone();
                    async move {
                        tokio::time::timeout(Duration::from_secs(5), service.oneshot(request))
                            .await
                            .unwrap()
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), TowerToHyperService::new(bridge))
                    .await;
            });
        }
    })
}

async fn bind() -> (tokio::net::TcpListener, SocketAddr) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

/// One run of the durable server on `dir`, as a process start would do.
async fn start_durable(dir: &Path) -> (SocketAddr, DurableHandle, tokio::task::JoinHandle<()>) {
    let (listener, addr) = bind().await;
    let (service, handle) = build_durable_service(
        dir,
        addr.to_string(),
        AUDIENCE.to_owned(),
        Counts::default(),
        Arc::new(Mutex::new("note".into())),
        Arc::new(|| NOW),
    )
    .expect("durable service");
    (addr, handle, accept(listener, service))
}

fn client(
    addr: SocketAddr,
    signer: &Arc<InMemorySigner>,
    server_key: [u8; 32],
    requests: &Arc<Mutex<Vec<HttpRequest>>>,
) -> Arc<Client> {
    // A distinct nonce range per client, as random nonces would be, so a client created after a
    // restart never repeats a nonce the store has already seen.
    static NEXT_CLIENT: AtomicU64 = AtomicU64::new(1);
    let prefix = NEXT_CLIENT.fetch_add(1, Ordering::SeqCst);
    let counter = Arc::new(AtomicU64::new(0));
    let nonce: NonceSource = Arc::new(move || {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&prefix.to_be_bytes());
        bytes[8..].copy_from_slice(&counter.fetch_add(1, Ordering::SeqCst).to_be_bytes());
        Ok(bytes.to_vec())
    });
    let transport: Arc<dyn Transport> = Arc::new(Recording {
        inner: HttpTransport::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap(),
        requests: requests.clone(),
    });
    Arc::new(
        RpcClientBuilder::new(
            format!("http://{addr}/mcp"),
            AUDIENCE,
            signer.clone(),
            server_key,
            transport,
        )
        .clock(Arc::new(|| NOW))
        .nonce_source(nonce)
        .try_build()
        .unwrap()
        .with_era(ClientEra::Legacy),
    )
}

fn recorder() -> Arc<Mutex<Vec<HttpRequest>>> {
    Arc::new(Mutex::new(Vec::new()))
}

/// The signed `read_note` call, exactly as it went over the wire.
fn recorded_read_note(requests: &Arc<Mutex<Vec<HttpRequest>>>) -> HttpRequest {
    requests
        .lock()
        .unwrap()
        .iter()
        .find(|request| {
            request.method == "POST"
                && request.header("Jack-Auth").is_some()
                && serde_json::from_slice::<serde_json::Value>(&request.body).is_ok_and(|body| {
                    body["method"] == "tools/call" && body["params"]["name"] == "read_note"
                })
        })
        .expect("a recorded signed read_note call")
        .clone()
}

/// Sends the captured request unchanged to another server instance.
async fn replay(mut request: HttpRequest, addr: SocketAddr) -> HttpResponse {
    request.url = format!("http://{addr}/mcp");
    let transport = HttpTransport::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    blocking(move || transport.round_trip(request))
        .await
        .unwrap()
}

#[tokio::test]
async fn users_and_replay_protection_survive_a_restart() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = DataDir::new();

            // New deployment: init creates the nonce store and issues the first invite; serving
            // starts only afterwards.
            let code = initialize(&dir.0, AUDIENCE, &now()).expect("init");
            let (addr_a, handle_a, accept_a) = start_durable(&dir.0).await;
            let alice = Arc::new(InMemorySigner::from_seed(&[0x11; 32]).unwrap());
            let requests = recorder();
            let before = client(addr_a, &alice, handle_a.server_key, &requests);
            let enroller = before.clone();
            let signer = alice.clone();
            let enrolled = blocking(move || enroller.enroll(&code, "alice", signer.as_ref()))
                .await
                .expect("enroll with the bootstrap invite");
            assert!(enrolled.admin, "the bootstrap invite grants admin");
            let reader = before.clone();
            let note: serde_json::Value = blocking(move || reader.call_tool("read_note", None))
                .await
                .unwrap();
            assert_eq!(note["text"], "note");
            let captured = recorded_read_note(&requests);

            // Graceful stop, then a second start on the same directory.
            accept_a.abort();
            handle_a.close().expect("graceful close");
            let (addr_b, handle_b, accept_b) = start_durable(&dir.0).await;
            assert!(
                issue_first_admin_invite(&dir.0, NOW).is_err(),
                "no second first-administrator invite once a user is enrolled"
            );
            assert_eq!(handle_b.server_key, handle_a.server_key);

            // The enrolled user is still known.
            let after = client(addr_b, &alice, handle_b.server_key, &recorder());
            let whoami = blocking(move || after.whoami()).await.unwrap();
            assert_eq!(whoami.name, "alice");
            assert!(whoami.admin);

            // The old request is refused as a replay, not for any other reason.
            let replayed = replay(captured, addr_b).await;
            assert_eq!(replayed.status, 401);
            let body: serde_json::Value = serde_json::from_slice(&replayed.body).unwrap();
            assert_eq!(body["error"]["code"], "replayed_nonce");

            accept_b.abort();
            handle_b.close().expect("graceful close");
        })
        .await;
}

fn now() -> mcp_jack::server::verify::Clock {
    Arc::new(|| NOW)
}

/// Serving never creates state: a lost file is reported, not mistaken for a first deployment.
#[tokio::test]
async fn serving_refuses_an_incomplete_directory_and_creates_nothing() {
    for lost in ["nonces.db", "state.json"] {
        let dir = DataDir::new();
        initialize(&dir.0, AUDIENCE, &now()).expect("init");
        std::fs::remove_file(dir.0.join(lost)).unwrap();
        let error = build_durable_service(
            &dir.0,
            "127.0.0.1:1".into(),
            AUDIENCE.to_owned(),
            Counts::default(),
            Arc::new(Mutex::new("note".into())),
            now(),
        )
        .err()
        .expect("an incomplete directory must be refused");
        assert!(error.to_string().contains(lost), "{error}");
        assert!(
            !dir.0.join(lost).exists(),
            "serving must not recreate {lost}"
        );
    }
}

#[tokio::test]
async fn init_refuses_existing_state_and_a_bad_seed() {
    let dir = DataDir::new();
    initialize(&dir.0, AUDIENCE, &now()).expect("first init");
    assert!(
        initialize(&dir.0, AUDIENCE, &now()).is_err(),
        "second init over state"
    );

    let short = DataDir::new();
    std::fs::write(short.0.join("server.seed"), [0u8; 31]).unwrap();
    assert!(
        initialize(&short.0, AUDIENCE, &now()).is_err(),
        "31-byte seed"
    );
    assert!(
        !short.0.join("nonces.db").exists(),
        "a bad seed creates no state"
    );
}

/// A lost first invite is re-issued only after it expired and only while nobody is enrolled.
#[tokio::test]
async fn first_invite_is_reissued_only_after_it_expired() {
    let dir = DataDir::new();
    initialize(&dir.0, AUDIENCE, &now()).expect("init");
    assert!(
        issue_first_admin_invite(&dir.0, NOW).is_err(),
        "unexpired invite exists"
    );
    assert!(
        issue_first_admin_invite(&dir.0, NOW + 601).is_ok(),
        "expired invite"
    );
}

/// The control: with the in-memory nonce store the same replay is accepted after a restart.
#[tokio::test]
async fn memory_nonces_accept_a_replay_after_a_restart() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let alice = Arc::new(InMemorySigner::from_seed(&[0x11; 32]).unwrap());
            let server_key = ServerSigningKey::from_bytes(&[0x33; 32]).public_key();
            let start = || async {
                let (listener, addr) = bind().await;
                let service = build_service(
                    addr.to_string(),
                    AUDIENCE.to_owned(),
                    Counts::default(),
                    Arc::new(Mutex::new("note".into())),
                    false,
                    Arc::new(|| NOW),
                );
                (addr, accept(listener, service))
            };
            let requests = recorder();
            let (addr_a, accept_a) = start().await;
            let first = client(addr_a, &alice, server_key, &requests);
            blocking(move || first.call_tool::<serde_json::Value>("read_note", None))
                .await
                .unwrap();
            let captured = recorded_read_note(&requests);
            accept_a.abort();

            let (addr_b, accept_b) = start().await;
            let replayed = replay(captured, addr_b).await;
            assert_eq!(
                replayed.status, 200,
                "a restarted in-memory server has no memory of the nonce"
            );
            accept_b.abort();
        })
        .await;
}
