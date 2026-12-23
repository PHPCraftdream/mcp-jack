//! The server program.

use std::convert::Infallible;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tower_layer::Layer as _;
use tower_service::Service;

use mcp_jack::encryption::SessionLimits;
use mcp_jack::server::durable_admission::{BoxedDurableClock, SharedDurableNonceStore};
use mcp_jack::server::durable_store::{DurableNonceStore, DurableStoreOptions};
use mcp_jack::server::http::{StreamLayer, StreamLayerBuilder};
use mcp_jack::server::identity::VerifiedIdentity;
use mcp_jack::server::modern::Profile;
use mcp_jack::server::native::{Native, NativeOptions};
use mcp_jack::server::state_file::FileState;
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::user_key::ServerSigningKey;

use super::{emit, fail, flag, mode, need, seed};

type Reply = http::Response<Full<Bytes>>;

fn reply(status: u16, headers: &[(&str, &str)], body: String) -> Reply {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|e| fail(e))
}

fn answer(parts: &http::request::Parts, body: &[u8]) -> Reply {
    const JSON: (&str, &str) = ("Content-Type", "application/json");
    let get = parts.method == http::Method::GET;
    let message: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let executed = if get {
        "GET"
    } else {
        message["params"]["name"]
            .as_str()
            .or_else(|| message["method"].as_str())
            .unwrap_or_default()
    };
    let encrypted = parts
        .extensions
        .get::<VerifiedIdentity>()
        .is_some_and(VerifiedIdentity::encrypted);
    emit(&json!({"executed": executed, "encrypted": encrypted}));

    let text = message["params"]["arguments"]["text"]
        .as_str()
        .unwrap_or_default();
    let id = &message["id"];
    if get {
        return reply(200, &[JSON], "{}".to_owned());
    }
    if id.is_null() {
        return reply(202, &[], String::new());
    }
    match executed {
        "app.fail" => reply(
            403,
            &[JSON],
            json!({"error": {"code": "application_denied", "message": text}}).to_string(),
        ),
        "app.unknown-session" => reply(
            409,
            &[JSON],
            json!({"error": {"code": "encryption_session_unknown", "message": ""}}).to_string(),
        ),
        "app.stream" => {
            let progress = json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"message": text}});
            let result = json!({"jsonrpc": "2.0", "id": id, "result": {"text": text}});
            reply(
                200,
                &[("Content-Type", "text/event-stream")],
                format!("data: {progress}\n\ndata: {result}\n\n"),
            )
        }
        _ => {
            let seen = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
            let body = json!({"jsonrpc": "2.0", "id": id, "result": {"content": [], "structuredContent": {
                "text": text,
                "version": seen("mcp-protocol-version"),
                "session": seen("mcp-session-id"),
                "method": seen("mcp-method"),
                "name": seen("mcp-name"),
            }}});
            reply(200, &[JSON, ("Mcp-Session-Id", text)], body.to_string())
        }
    }
}

/// The wrapped MCP handler.
#[derive(Clone)]
struct Handler;

impl Service<http::Request<Full<Bytes>>> for Handler {
    type Response = Reply;
    type Error = Infallible;
    type Future =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<Reply, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Full<Bytes>>) -> Self::Future {
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let Ok(body) = body.collect().await;
            Ok(answer(&parts, &body.to_bytes()))
        })
    }
}

fn number(name: &str, default: u32) -> u32 {
    flag(name).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|_| fail(format!("{name} must be a number")))
    })
}

const DURABLE_WINDOW: i64 = 30;

/// The store of `--durable-file`, created on the first start.
fn durable_store(aud: &str) -> Option<Arc<SharedDurableNonceStore>> {
    let path = std::path::PathBuf::from(flag("--durable-file")?);
    let options = DurableStoreOptions::new(aud, DURABLE_WINDOW);
    let clock = || -> BoxedDurableClock { Box::new(crate::interop::unix_now) };
    if !path.exists() {
        DurableNonceStore::initialize_unused(&path, &options, clock())
            .unwrap_or_else(|e| fail(format!("durable init: {e:?}")));
    }
    let store = DurableNonceStore::open(&path, &options, clock())
        .unwrap_or_else(|e| fail(format!("durable store: {e:?}")));
    Some(Arc::new(store))
}

fn build(durable: Option<Arc<SharedDurableNonceStore>>) -> StreamLayer {
    let state = FileState::open(need("--state")).unwrap_or_else(|e| fail(e));
    let mut builder = VerifierBuilder::new(need("--aud"), Arc::new(state))
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))));
    if let Some(store) = durable {
        builder = builder.durable_nonces(store).window_seconds(DURABLE_WINDOW);
    }
    let verifier = builder.try_build().unwrap_or_else(|e| fail(e));
    let limits = SessionLimits::new(
        number("--session-seconds", 3600),
        number("--sessions-per-key", 8) as usize,
        4096,
    )
    .unwrap_or_else(|e| fail(e));
    let key = ServerSigningKey::from_bytes(&seed("--server-seed-hex"));
    StreamLayerBuilder::new(Arc::new(verifier), key)
        .with_profile(Profile::Both)
        .encryption(mode())
        .session_limits(limits)
        .build()
}

pub fn run() -> ! {
    let durable = durable_store(&need("--aud"));
    let layer = Arc::new(build(durable.clone()));
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        if let Some(Err(e)) = durable.map(|store| store.close()) {
            fail(format!("durable close: {e:?}"));
        }
        std::process::exit(0)
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(e));
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| fail(e));
        let port = listener.local_addr().unwrap_or_else(|e| fail(e)).port();
        emit(&json!({"ready": true, "port": port}));
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let layer = Arc::clone(&layer);
            tokio::spawn(async move {
                let serve =
                    hyper::service::service_fn(move |r: http::Request<hyper::body::Incoming>| {
                        // The service is always ready.
                        layer.layer(Handler).call(r)
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), serve)
                    .await;
            });
        }
    })
}
