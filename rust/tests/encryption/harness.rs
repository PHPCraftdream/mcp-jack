//! A real layered server on loopback that records what reaches it, a client
//! transport that records and tampers, and a byte-capturing proxy.

use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tower::{Layer, ServiceExt};

use mcp_jack::client::http_transport::HttpTransport;
use mcp_jack::client::signer::{InMemorySigner, Signer};
use mcp_jack::client::stream::{StreamResponse, StreamSource};
use mcp_jack::client::transport::{
    Clock, HttpRequest, HttpResponse, SigningTransport, Transport, TransportError,
};
use mcp_jack::client::{ClientEra, ClientError, EncryptingTransport, RpcClientBuilder};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::{Encryption, SessionLimits};
use mcp_jack::server::http::{StreamLayer, StreamLayerBuilder};
use mcp_jack::server::identity::VerifiedIdentity;
use mcp_jack::server::modern::Profile;
use mcp_jack::server::native::{Native, NativeOptions};
use mcp_jack::server::state::{MemoryState, RegistryEntry, StateStore};
use mcp_jack::server::stream::StreamOptions;
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::user_key::ServerSigningKey;

pub const AUD: &str = "https://enc.test/mcp";
const SERVER_SEED: [u8; 32] = [91; 32];
pub const CLIENT_SEED: [u8; 32] = [17; 32];
/// Strings that must not be readable between client and server.
pub const MARKERS: [&str; 4] = [
    "ARGUMENT-MARKER",
    "svc.echo",
    "RESPONSE-SESSION-MARKER",
    "STREAM-MARKER",
];

pub fn server_key() -> ServerSigningKey {
    ServerSigningKey::from_bytes(&SERVER_SEED)
}

pub fn server_public() -> [u8; 32] {
    server_key().verifying_key().to_bytes()
}

pub fn signer() -> Arc<dyn Signer> {
    Arc::new(InMemorySigner::from_seed(&CLIENT_SEED).expect("seed"))
}

/// Wall-clock seconds shifted by the test.
#[derive(Clone, Default)]
pub struct Time(Arc<AtomicI64>);

impl Time {
    pub fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }

    pub fn clock(&self) -> Clock {
        let offset = Arc::clone(&self.0);
        Arc::new(move || {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            now.as_secs() as i64 + offset.load(Ordering::SeqCst)
        })
    }
}

/// What the wrapped handler received.
#[derive(Clone)]
pub struct Handled {
    pub headers: http::HeaderMap,
    pub encrypted: bool,
}

pub struct Options {
    pub mode: Encryption,
    pub limits: SessionLimits,
    pub frame_max_bytes: usize,
}

impl Options {
    pub fn mode(mode: Encryption) -> Self {
        Self {
            mode,
            limits: SessionLimits::default(),
            frame_max_bytes: 0,
        }
    }
}

struct Shared {
    layer: Mutex<Arc<StreamLayer>>,
    handled: Mutex<Vec<Handled>>,
    arrived: AtomicUsize,
}

pub struct Server {
    address: SocketAddr,
    shared: Arc<Shared>,
    pub time: Time,
    _runtime: tokio::runtime::Runtime,
}

fn build_layer(options: &Options, time: &Time) -> Arc<StreamLayer> {
    let state = MemoryState::new();
    let key = InMemorySigner::from_seed(&CLIENT_SEED).expect("seed");
    state
        .update(&mut |edit| {
            edit.put_key(RegistryEntry {
                kid: key.kid().to_owned(),
                public_key: encode_b64url(&key.public_key()),
                name: "alice".to_owned(),
                admin: false,
                not_before: None,
                not_after: None,
            });
            Ok(())
        })
        .expect("registry");
    let verifier = VerifierBuilder::new(AUD.to_owned(), Arc::new(state))
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
        .now(time.clock())
        .try_build()
        .expect("verifier");
    let streams = StreamOptions::default().with_frame_max_bytes(options.frame_max_bytes);
    Arc::new(
        StreamLayerBuilder::new(Arc::new(verifier), server_key())
            .with_profile(Profile::Both)
            .streams(streams)
            // Above the client's cap, which the tests probe.
            .max_response_bytes(4 << 20)
            .encryption(options.mode)
            .session_limits(options.limits)
            .build(),
    )
}

/// The wrapped MCP handler.
fn answer(
    shared: &Shared,
    request: http::Request<Full<Bytes>>,
    body: Bytes,
) -> http::Response<Full<Bytes>> {
    let message: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let encrypted = request
        .extensions()
        .get::<VerifiedIdentity>()
        .is_some_and(VerifiedIdentity::encrypted);
    shared.handled.lock().unwrap().push(Handled {
        headers: request.headers().clone(),
        encrypted,
    });
    let id = message["id"].clone();
    let name = message["params"]["name"].as_str().unwrap_or_default();
    if let Some(size) = name.strip_prefix("svc.size.") {
        let size = size.parse().expect("size");
        return http::Response::builder()
            .header("Content-Type", "text/plain")
            .header("Mcp-Session-Id", "RESPONSE-SESSION-MARKER")
            .body(Full::new(Bytes::from(vec![b'x'; size])))
            .expect("response");
    }
    let reply = |status: u16, content_type: &str, text: String| {
        http::Response::builder()
            .status(status)
            .header("Content-Type", content_type)
            .header("Mcp-Session-Id", "RESPONSE-SESSION-MARKER")
            .body(Full::new(Bytes::from(text)))
            .expect("response")
    };
    if id.is_null() {
        return http::Response::builder()
            .status(202)
            .body(Full::new(Bytes::new()))
            .expect("response");
    }
    match name {
        // The application's own use of the code a lost session has.
        "svc.conflict" => reply(
            409,
            "application/json",
            json!({"error": {"code": "encryption_session_unknown", "message": "app"}}).to_string(),
        ),
        "svc.fail" => reply(
            500,
            "application/json",
            json!({"error": {"code": "svc_broke", "message": "no"}}).to_string(),
        ),
        "svc.events" => reply(
            200,
            "text/event-stream",
            "data: {\"note\":\"STREAM-MARKER one\"}\n\ndata: {\"note\":\"STREAM-MARKER two\"}\n\n"
                .to_owned(),
        ),
        "svc.big" => reply(
            200,
            "text/event-stream",
            format!("data: {}\n\n", "x".repeat(2000)),
        ),
        _ => reply(
            200,
            "application/json",
            json!({"jsonrpc": "2.0", "id": id, "result": {
                "content": [],
                "structuredContent": {"echo": message["params"]["arguments"]},
            }})
            .to_string(),
        ),
    }
}

impl Server {
    pub fn start(options: Options) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("runtime");
        let time = Time::default();
        let shared = Arc::new(Shared {
            layer: Mutex::new(build_layer(&options, &time)),
            handled: Mutex::new(Vec::new()),
            arrived: AtomicUsize::new(0),
        });
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("bind");
        let address = listener.local_addr().expect("address");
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
        Self {
            address,
            shared,
            time,
            _runtime: runtime,
        }
    }

    /// A restart: every session and nonce is gone.
    pub fn restart(&self, options: Options) {
        *self.shared.layer.lock().unwrap() = build_layer(&options, &self.time);
    }

    pub fn url(&self) -> String {
        format!("http://{}/mcp", self.address)
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn handled(&self) -> Vec<Handled> {
        self.shared.handled.lock().unwrap().clone()
    }

    /// How many requests reached the server's socket.
    pub fn arrived(&self) -> usize {
        self.shared.arrived.load(Ordering::SeqCst)
    }

    pub fn signing(&self, transport: Probe) -> SigningTransport<Probe> {
        let mut signing = SigningTransport::new(transport, AUD, signer(), server_public());
        signing.now = self.time.clock();
        signing
    }

    pub fn transport(&self, probe: Probe, mode: Encryption) -> EncryptingTransport<Probe> {
        EncryptingTransport::new(self.signing(probe), mode)
    }

    pub fn client(
        &self,
        url: &str,
        probe: Probe,
        mode: Encryption,
        era: ClientEra,
    ) -> mcp_jack::client::Client {
        RpcClientBuilder::new(url, AUD, signer(), server_public(), Arc::new(probe))
            .clock(self.time.clock())
            .encryption(mode)
            .try_build()
            .expect("client")
            .with_era(era)
    }
}

async fn serve(
    shared: Arc<Shared>,
    request: http::Request<hyper::body::Incoming>,
) -> Result<http::Response<mcp_jack::server::http::StreamBody>, Infallible> {
    let (parts, body) = request.into_parts();
    let body = body.collect().await.expect("body").to_bytes();
    shared.arrived.fetch_add(1, Ordering::SeqCst);
    let layer = Arc::clone(&shared.layer.lock().unwrap());
    let handler = Arc::clone(&shared);
    let inner = tower::service_fn(move |request: http::Request<Full<Bytes>>| {
        let shared = Arc::clone(&handler);
        async move {
            let (parts, body) = request.into_parts();
            let body = body.collect().await.expect("body").to_bytes();
            let request = http::Request::from_parts(parts, Full::new(body.clone()));
            Ok::<_, Infallible>(answer(&shared, request, body))
        }
    });
    layer
        .layer(inner)
        .oneshot(http::Request::from_parts(parts, Full::new(body)))
        .await
}

type Edit = dyn Fn(&mut HttpRequest) + Send + Sync;
type Fake = dyn Fn(&HttpRequest) -> Option<Result<HttpResponse, TransportError>> + Send + Sync;

/// The client's inner transport: records what would be sent, optionally edits
/// it after signing, or answers instead of the server.
#[derive(Clone)]
pub struct Probe {
    inner: Arc<HttpTransport>,
    pub sent: Arc<Mutex<Vec<HttpRequest>>>,
    edit: Option<Arc<Edit>>,
    fake: Option<Arc<Fake>>,
    pub calls: Arc<AtomicUsize>,
}

impl Default for Probe {
    fn default() -> Self {
        Self::new()
    }
}

impl Probe {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(HttpTransport::new().expect("transport")),
            sent: Arc::new(Mutex::new(Vec::new())),
            edit: None,
            fake: None,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn editing(mut self, edit: impl Fn(&mut HttpRequest) + Send + Sync + 'static) -> Self {
        self.edit = Some(Arc::new(edit));
        self
    }

    pub fn faking(
        mut self,
        fake: impl Fn(&HttpRequest) -> Option<Result<HttpResponse, TransportError>>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.fake = Some(Arc::new(fake));
        self
    }

    pub fn sent(&self) -> Vec<HttpRequest> {
        self.sent.lock().unwrap().clone()
    }

    fn prepare(&self, mut request: HttpRequest) -> HttpRequest {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.sent.lock().unwrap().push(request.clone());
        if let Some(edit) = &self.edit {
            edit(&mut request);
        }
        request
    }
}

impl Transport for Probe {
    fn round_trip(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let request = self.prepare(request);
        if let Some(outcome) = self.fake.as_ref().and_then(|fake| fake(&request)) {
            return outcome;
        }
        self.inner.round_trip(request)
    }
}

impl StreamSource for Probe {
    fn open_stream(&self, request: HttpRequest) -> Result<StreamResponse, TransportError> {
        let request = self.prepare(request);
        self.inner.open_stream(request)
    }
}

pub fn is_envelope(body: &[u8]) -> bool {
    body.starts_with(b"JKE1")
}

pub fn is_open(body: &[u8]) -> bool {
    String::from_utf8_lossy(body).contains("jack.session.open")
}

/// A `tools/call` request in the legacy or the modern form.
pub fn call(url: &str, tool: &str, modern: bool) -> HttpRequest {
    let mut params = json!({"name": tool, "arguments": {"note": "ARGUMENT-MARKER"}});
    let mut headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    if modern {
        let mirrors =
            mcp_jack::client::build_mirrors("2026-07-28", "tools/call", &params).expect("mirrors");
        params["_meta"] = mirrors.meta;
        headers.extend(mirrors.headers);
    }
    let body = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params});
    HttpRequest {
        method: "POST".to_owned(),
        url: url.to_owned(),
        headers,
        body: body.to_string().into_bytes(),
    }
}

/// The `code` of a client-side or server refusal.
pub fn code(error: &ClientError) -> String {
    match error {
        ClientError::Protocol(e) => e.code.clone(),
        ClientError::Http(e) => e.code.clone(),
        other => panic!("unexpected error {other}"),
    }
}

pub fn transport_code(error: &TransportError) -> String {
    match error {
        TransportError::Protocol(e) => e.code.clone(),
        other => panic!("unexpected error {other}"),
    }
}

/// Forwards loopback connections and keeps every byte of both directions.
pub struct Capture {
    address: SocketAddr,
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl Capture {
    pub fn to(server: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&bytes);
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let Ok(upstream) = TcpStream::connect(server) else {
                    return;
                };
                let pipe = |mut from: TcpStream, mut to: TcpStream, log: Arc<Mutex<Vec<u8>>>| {
                    std::thread::spawn(move || {
                        let mut buffer = [0u8; 4096];
                        while let Ok(read @ 1..) = from.read(&mut buffer) {
                            log.lock().unwrap().extend_from_slice(&buffer[..read]);
                            if to.write_all(&buffer[..read]).is_err() {
                                break;
                            }
                        }
                        let _ = to.shutdown(Shutdown::Write);
                    });
                };
                pipe(
                    client.try_clone().expect("clone"),
                    upstream.try_clone().expect("clone"),
                    Arc::clone(&log),
                );
                pipe(upstream, client, Arc::clone(&log));
            }
        });
        Self { address, bytes }
    }

    pub fn url(&self) -> String {
        format!("http://{}/mcp", self.address)
    }

    pub fn contains(&self, marker: &str) -> bool {
        let bytes = self.bytes.lock().unwrap();
        bytes
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
    }
}

/// The local answer to a method that cannot be encrypted.
pub fn assert_method_refusal(response: &HttpResponse) {
    assert_eq!(response.status, 405);
    assert_eq!(response.header("Allow"), Some("POST"));
    assert_eq!(response.header("Content-Type"), Some("application/json"));
    assert_eq!(
        response.body,
        br#"{"error":{"code":"encryption_required","message":"only a POST can be encrypted"}}"#
    );
}
