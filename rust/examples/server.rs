//! `server init <dir> <audience>` once, then `server serve <dir> <audience>`.

use std::convert::Infallible;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use mcp_jack::encoding::encode_b64url;
use mcp_jack::server::audit::JsonlAuditSink;
use mcp_jack::server::http::{HandlerBuilder, JackLayer};
use mcp_jack::server::identity::VerifiedIdentity;
use mcp_jack::server::native::{bootstrap_admin, Native, NativeOptions};
use mcp_jack::server::state_file::FileState;
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::user_key::ServerSigningKey;
use serde_json::{json, Value};
use tower::Layer;

/// Your MCP endpoint, unaware of signatures: only verified requests reach it.
async fn endpoint(
    req: http::Request<Full<Bytes>>,
) -> Result<http::Response<Full<Bytes>>, Infallible> {
    let caller = req.extensions().get::<VerifiedIdentity>().cloned();
    let body = req
        .into_body()
        .collect()
        .await
        .map(|body| body.to_bytes())
        .unwrap_or_default();
    let message: Value = serde_json::from_slice(&body).unwrap_or_default();
    let id = &message["id"];
    if id.is_null() {
        let mut accepted = http::Response::new(Full::new(Bytes::new()));
        *accepted.status_mut() = http::StatusCode::ACCEPTED;
        return Ok(accepted);
    }
    let result = if message["method"] == "tools/list" {
        json!({ "tools": [{ "name": "echo", "inputSchema": { "type": "object" } }] })
    } else {
        let name = caller.as_ref().map(|caller| caller.name());
        let echo = json!({ "caller": name, "arguments": message["params"]["arguments"] });
        json!({ "content": [], "structuredContent": echo })
    };
    let answer = json!({ "jsonrpc": "2.0", "id": id, "result": result });
    let mut response = http::Response::new(Full::new(Bytes::from(answer.to_string())));
    let json_type = http::HeaderValue::from_static("application/json");
    response
        .headers_mut()
        .insert(http::header::CONTENT_TYPE, json_type);
    Ok(response)
}

/// Creates a new file readable by its owner only (on Windows, protect the directory).
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// First run, once, by hand. `dir` must be private and empty.
fn init(dir: &Path, audience: &str) -> Result<(), Box<dyn Error>> {
    let (seed_file, state_file) = (dir.join("server.seed"), dir.join("state.json"));
    let invite_file = dir.join("admin.invite");
    if [&seed_file, &state_file, &invite_file]
        .iter()
        .any(|file| file.exists())
    {
        return Err("already initialized".into());
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    let key = ServerSigningKey::from_seed(&seed)?;
    write_private(&seed_file, &seed)?;
    // One-time invite of the first administrator, valid for 900 seconds; never log it.
    let state = FileState::open(&state_file)?;
    let invite = bootstrap_admin(&state, now(), 900, NativeOptions::default())?;
    write_private(&invite_file, invite.as_bytes())?;
    // Clients pin this public value and use the same audience.
    println!("audience: {audience}");
    println!("server public key: {}", encode_b64url(&key.public_key()));
    Ok(())
}

/// Every start: creates neither the key nor the registry, refuses without them.
fn layer(dir: &Path, audience: &str) -> Result<JackLayer, Box<dyn Error>> {
    let seed = fs::read(dir.join("server.seed"))?;
    let state_file = dir.join("state.json");
    // FileState::open takes a missing file for an empty registry, so check it first.
    if !state_file.is_file() {
        return Err("state.json is missing: restore it from a backup".into());
    }
    let state = Arc::new(FileState::open(state_file)?);
    let audit = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("audit.jsonl"))?;
    let verifier = VerifierBuilder::new(audience, state)
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
        .audit(Some(Arc::new(JsonlAuditSink::new(audit))))
        .try_build()?;
    let key = ServerSigningKey::from_seed(&seed)?;
    Ok(HandlerBuilder::new(Arc::new(verifier), key).build())
}

async fn serve(layer: JackLayer) -> Result<(), Box<dyn Error>> {
    let service = layer.layer(tower::service_fn(endpoint));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    let connections = Arc::new(tokio::sync::Semaphore::new(64));
    loop {
        let permit = Arc::clone(&connections).acquire_owned().await?;
        let (stream, _) = listener.accept().await?;
        let service = TowerToHyperService::new(service.clone());
        tokio::spawn(async move {
            let mut http = http1::Builder::new();
            http.timer(TokioTimer::new()).keep_alive(false);
            let connection = http.serve_connection(TokioIo::new(stream), service);
            // One request per connection, bounded in time.
            let _ = tokio::time::timeout(Duration::from_secs(30), connection).await;
            drop(permit);
        });
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["init", dir, audience] => init(Path::new(dir), audience),
        ["serve", dir, audience] => serve(layer(Path::new(dir), audience)?).await,
        _ => Err("usage: server init|serve <dir> <audience>".into()),
    }
}
