//! End-to-end checks for the shared rmcp + Jack service.
use hyper::{body::Incoming, server::conn::http1};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use mcp_jack::client::{
    Client, ClientEra, HttpRequest, HttpResponse, HttpTransport, NonceSource, RpcClientBuilder,
    SigningTransport, Transport, TransportError,
};
use mcp_jack::{client::InMemorySigner, user_key::ServerSigningKey};
use rmcp_embedding::{build_service, Counts};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

async fn blocking<T: Send + 'static, E: Send + 'static>(
    operation: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    tokio::task::spawn_blocking(operation)
        .await
        .expect("blocking operation panicked")
}
use tower::ServiceExt;

const ALICE: [u8; 32] = [0x11; 32];
const ROOT: [u8; 32] = [0x22; 32];
const SERVER: [u8; 32] = [0x33; 32];
const NOW: i64 = 1_782_000_000;
#[derive(Clone)]
struct Wrapped {
    inner: Arc<dyn Transport>,
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    replay: Option<HttpRequest>,
    inject_accept: bool,
}
impl Transport for Wrapped {
    fn round_trip(&self, mut req: HttpRequest) -> Result<HttpResponse, TransportError> {
        if let Some(saved) = &self.replay {
            req = saved.clone();
        }
        if self.inject_accept {
            req.headers.push((
                "Accept".into(),
                "application/json, text/event-stream".into(),
            ));
        }
        self.requests.lock().unwrap().push(req.clone());
        self.inner.round_trip(req)
    }
}
fn recorder() -> Arc<Mutex<Vec<HttpRequest>>> {
    Arc::new(Mutex::new(Vec::new()))
}
async fn server(stateful: bool) -> (SocketAddr, Counts) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let authority = addr.to_string();
    let audience = format!("http://{authority}/mcp");
    let counts = Counts::default();
    let service = build_service(
        authority,
        audience,
        counts.clone(),
        Arc::new(Mutex::new("initial note".into())),
        stateful,
        Arc::new(|| NOW),
    );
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
    });
    (addr, counts)
}
fn client(
    addr: SocketAddr,
    admin: bool,
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    replay: Option<HttpRequest>,
    inject_accept: bool,
) -> Arc<Client> {
    let authority = addr.to_string();
    let url = format!("http://{authority}/mcp");
    let signer = Arc::new(InMemorySigner::from_seed(if admin { &ROOT } else { &ALICE }).unwrap());
    let transport = HttpTransport::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let wrapped: Arc<dyn Transport> = Arc::new(Wrapped {
        inner: Arc::new(transport),
        requests,
        replay,
        inject_accept,
    });
    let counter = Arc::new(AtomicUsize::new(1));
    let nonce: NonceSource = Arc::new(move || {
        let n = counter.fetch_add(1, Ordering::SeqCst) as u64;
        let mut bytes = [0; 16];
        bytes[8..].copy_from_slice(&n.to_be_bytes());
        Ok(bytes.to_vec())
    });
    Arc::new(
        RpcClientBuilder::new(
            url.clone(),
            url,
            signer,
            ServerSigningKey::from_bytes(&SERVER)
                .verifying_key()
                .to_bytes(),
            wrapped,
        )
        .clock(Arc::new(|| NOW))
        .nonce_source(nonce)
        .try_build()
        .unwrap()
        .with_era(ClientEra::Legacy),
    )
}
#[tokio::test]
async fn rpc_authorization_and_exact_replay() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (addr, counts) = server(false).await;
            let requests = recorder();
            let alice = client(addr, false, requests.clone(), None, true);
            let read_client = alice.clone();
            let initial: serde_json::Value = blocking(move || read_client.call_tool("read_note", None))
                .await
                .unwrap();
            assert_eq!(initial["text"], "initial note");
            assert_eq!(counts.read_calls(), 1);
            let raw_client = alice.clone();
            let raw = blocking(move || raw_client.call_tool_raw("read_note", None))
                .await
                .unwrap();
            assert_eq!(raw["text"], "initial note");
            let calls_before = counts.read_calls();
            let url = format!("http://{}/mcp", addr);
            let transport = HttpTransport::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let unsigned_url = url.clone();
            let unsigned = blocking(move || transport.round_trip(HttpRequest {
                    method: "POST".into(),
                    url: unsigned_url,
                    headers: vec![
                        ("Accept".into(), "application/json, text/event-stream".into()),
                        ("Content-Type".into(), "application/json".into()),
                    ],
                    body: br#"{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"read_note","arguments":{}}}"#.to_vec(),
                }))
            .await
            .unwrap();
            assert_eq!(unsigned.status, 401);
            assert!(unsigned.header("Jack-Auth").is_none());
            let refusal: serde_json::Value = serde_json::from_slice(&unsigned.body).unwrap();
            assert_eq!(refusal["error"]["code"], "missing_auth");
            assert_eq!(counts.read_calls(), calls_before);
            let denied_client = alice.clone();
            let denied = blocking(move || {
                denied_client.call_tool::<serde_json::Value>("set_note", Some(&serde_json::json!({"text":"forbidden"})))
            })
            .await
            .unwrap_err();
            assert!(matches!(denied, mcp_jack::client::ClientError::Rpc(ref error) if error.code == -32600));
            assert_eq!(counts.change_calls(), 0);
            let read_client = alice.clone();
            let unchanged: serde_json::Value = blocking(move || read_client.call_tool("read_note", None))
                .await
                .unwrap();
            assert_eq!(unchanged["text"], "initial note");
            let admin = client(addr, true, recorder(), None, true);
            let write_client = admin.clone();
            let updated: serde_json::Value = blocking(move || {
                write_client.call_tool(
                    "set_note",
                    Some(&serde_json::json!({"text":"updated note"})),
                )
            })
            .await
            .unwrap();
            assert_eq!(updated["text"], "updated note");
            let read_client = alice.clone();
            let read: serde_json::Value = blocking(move || read_client.call_tool("read_note", None))
                .await
                .unwrap();
            assert_eq!(read["text"], "updated note");
            let accepted = requests
                .lock()
                .unwrap()
                .iter()
                .find(|request| {
                    request.method == "POST"
                        && request.header("Jack-Auth").is_some()
                        && serde_json::from_slice::<serde_json::Value>(&request.body)
                            .is_ok_and(|body| body["method"] == "tools/call" && body["params"]["name"] == "read_note")
                })
                .expect("recorded signed read_note tools/call")
                .clone();
            assert!(accepted.header("Jack-Auth").is_some());
            let calls_before_replay = counts.read_calls();
            let replay = blocking(move || {
                Wrapped {
                    inner: Arc::new(
                        HttpTransport::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap(),
                    ),
                    requests: recorder(),
                    replay: Some(accepted),
                    inject_accept: false,
                }
                .round_trip(HttpRequest {
                    method: "GET".into(),
                    url,
                    headers: vec![],
                    body: vec![],
                })
            })
            .await
            .unwrap();
            assert_eq!(replay.status, 401);
            let body: serde_json::Value = serde_json::from_slice(&replay.body).unwrap();
            assert_eq!(body["error"]["code"], "replayed_nonce");
            assert_eq!(counts.read_calls(), calls_before_replay);
        })
        .await;
}
#[tokio::test]
async fn sse_requested_on_signed_initialize_gets_signed_501_and_get_is_405() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (addr, _) = server(true).await;
            let requests = recorder();
            let signer = Arc::new(InMemorySigner::from_seed(&ALICE).unwrap());
            let transport = HttpTransport::builder().timeout(Duration::from_secs(5)).build().unwrap();
            let wrapped: Arc<dyn Transport> = Arc::new(Wrapped { inner: Arc::new(transport), requests: requests.clone(), replay: None, inject_accept: true });
            let mut signed = SigningTransport::new(wrapped, format!("http://{}/mcp", addr), signer, ServerSigningKey::from_bytes(&SERVER).verifying_key().to_bytes());
            signed.now = Arc::new(|| NOW);
            let nonce_counter = Arc::new(AtomicUsize::new(0));
            signed.nonce = {
                let nonce_counter = nonce_counter.clone();
                Arc::new(move || {
                    let n = nonce_counter.fetch_add(1, Ordering::SeqCst) as u64;
                    let mut bytes = [0; 16];
                    bytes[8..].copy_from_slice(&n.to_be_bytes());
                    Ok(bytes.to_vec())
                })
            };
            let signed = blocking(move || signed.round_trip(HttpRequest { method: "POST".into(), url: format!("http://{}/mcp", addr), headers: vec![("Content-Type".into(), "application/json".into())], body: br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#.to_vec() })).await.unwrap();
            assert_eq!(signed.status, 501);
            assert!(signed.header("Jack-Auth").is_some());
            let init_body: serde_json::Value = serde_json::from_slice(&signed.body).unwrap();
            assert_eq!(init_body["error"]["code"], "streaming_unsupported");
            assert_eq!(requests.lock().unwrap()[0].method, "POST");
            assert!(requests.lock().unwrap()[0].header("Jack-Auth").is_some());
            let (stateless_addr, _) = server(false).await;
            let mut get_signing = SigningTransport::new(
                HttpTransport::builder().timeout(Duration::from_secs(5)).build().unwrap(),
                format!("http://{}/mcp", stateless_addr),
                Arc::new(InMemorySigner::from_seed(&ALICE).unwrap()),
                ServerSigningKey::from_bytes(&SERVER).verifying_key().to_bytes(),
            );
            get_signing.now = Arc::new(|| NOW);
            get_signing.nonce = Arc::new(|| Ok(vec![0x77; 16]));
            let raw = blocking(move || get_signing.round_trip(HttpRequest { method: "GET".into(), url: format!("http://{}/mcp", stateless_addr), headers: vec![], body: vec![] })).await.unwrap();
            assert_eq!(raw.status, 405);

        })
        .await;
}
