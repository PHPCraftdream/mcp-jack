//! A signed stream end to end over loopback, with throwaway keys.

use std::convert::Infallible;
use std::error::Error;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use mcp_jack::client::modern::build_mirrors;
use mcp_jack::client::transport::{HttpRequest, OpenStreamResult, SigningTransport};
use mcp_jack::client::{HttpTransport, InMemorySigner, Signer};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::modern::MODERN_MIN;
use mcp_jack::server::http::{StreamLayer, StreamLayerBuilder};
use mcp_jack::server::modern::Profile;
use mcp_jack::server::state::{MemoryState, RegistryEntry, StateStore};
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::user_key::ServerSigningKey;
use serde_json::json;
use tower::{Layer, ServiceExt};

const AUD: &str = "https://svc.example.test";

/// An endpoint that answers with plain SSE; the layer signs every event.
/// A long-running producer watches the `StreamCancellation` request extension.
async fn count(_: http::Request<Full<Bytes>>) -> Result<http::Response<Full<Bytes>>, Infallible> {
    let events = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",",
        "\"params\":{\"progressToken\":1,\"progress\":1}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n",
    );
    let mut response = http::Response::new(Full::new(Bytes::from_static(events.as_bytes())));
    let sse = http::HeaderValue::from_static("text/event-stream");
    response
        .headers_mut()
        .insert(http::header::CONTENT_TYPE, sse);
    Ok(response)
}

/// Signed streams need the modern profile: the default `Legacy` keeps the 501.
fn stream_layer(state: MemoryState, key: ServerSigningKey) -> Result<StreamLayer, Box<dyn Error>> {
    let verifier = VerifierBuilder::new(AUD, Arc::new(state)).try_build()?;
    Ok(StreamLayerBuilder::new(Arc::new(verifier), key)
        .with_profile(Profile::Both)
        .build())
}

fn read_stream(
    url: &str,
    signer: Arc<dyn Signer>,
    server_key: [u8; 32],
) -> Result<(), Box<dyn Error>> {
    let mut params = json!({ "name": "count", "arguments": {} });
    let mirrors = build_mirrors(MODERN_MIN, "tools/call", &params)?;
    params["_meta"] = mirrors.meta;
    let mut headers = mirrors.headers;
    headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params });

    let transport = SigningTransport::new(HttpTransport::new()?, AUD, signer, server_key);
    let request = HttpRequest {
        method: "POST".to_owned(),
        url: url.to_owned(),
        headers,
        body: body.to_string().into_bytes(),
    };
    match transport.open_stream(request)? {
        // Each value is verified before you see it; a bad or truncated stream is an error.
        OpenStreamResult::Stream(stream) => {
            for data in *stream {
                println!("{}", data?);
            }
        }
        // A verified ordinary answer, for example a refusal.
        OpenStreamResult::Response(response) => println!("status {}", response.status),
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let signer = Arc::new(InMemorySigner::generate()?);
    let state = MemoryState::new();
    state.update(&mut |edit| {
        edit.put_key(RegistryEntry {
            kid: signer.kid().to_owned(),
            public_key: encode_b64url(&signer.public_key()),
            name: "alice".to_owned(),
            ..RegistryEntry::default()
        });
        Ok(())
    })?;
    let server_key = ServerSigningKey::generate()?;
    let public_key = server_key.public_key();
    let layer = stream_layer(state, server_key)?;

    let runtime = tokio::runtime::Runtime::new()?;
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let layer = Arc::new(layer);
    runtime.spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let layer = Arc::clone(&layer);
            // StreamService is not Clone: build one for each request.
            let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                layer.layer(tower::service_fn(count)).oneshot(request)
            });
            let connection = http1::Builder::new().serve_connection(TokioIo::new(stream), service);
            tokio::spawn(connection);
        }
    });
    // The client blocks its thread: call it outside the runtime, or through `spawn_blocking`.
    read_stream(&url, signer, public_key)
}
