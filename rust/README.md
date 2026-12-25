# mcp-jack (Rust SDK)

Signed MCP over HTTP: Ed25519 request and response signatures, a verified caller identity, admin tools and audit. `mcp-jack` wraps an unmodified MCP endpoint in a tower layer on the server side and ships the matching client. Go and TypeScript SDKs speak the same [protocol](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/README.md); all three are checked against the same conformance vectors.

The protocol has had no human or third-party audit; see the [security policy](https://github.com/PHPCraftdream/mcp-jack/blob/main/SECURITY.md) and the [threat model](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/threat-model.md).

## Install

```sh
cargo add mcp-jack@0.1 --features http,client-http
```

Minimum supported Rust version: **1.88**. No feature is enabled by default.

| Feature | Adds |
|---|---|
| (none) | signing and verification, server verifier and state, `Client` over your own `Transport`, stream verifier, webhook receiver |
| `http` | tower layers `JackLayer` and `StreamLayer`, webhook sender and `http` adapters |
| `client-http` | `HttpTransport` (HTTP/1, rustls, Hickory DNS), `RotationHttpClient`; with `http`, the webhook HTTPS dialer |
| `commands` | management commands for your own CLI; includes `client-http` |
| `conformance` | conformance kit for custom storage |

The Rust blocks below are the files of [`rust/examples/`](https://github.com/PHPCraftdream/mcp-jack/tree/main/rust/examples), compiled in CI. Besides `mcp-jack` they use:

```sh
cargo add serde_json@1 http@1 bytes@1 http-body-util@0.1 getrandom@0.4
cargo add tower@0.5 --features util
cargo add hyper@1 --features server,http1
cargo add hyper-util@0.1 --features tokio,service
cargo add tokio@1 --features rt-multi-thread,macros,net,sync,time
```

## Server

Features: `http`. Setup and start are separate commands on a private directory:

1. `server init <dir> https://svc.example.test` (the audience, which the client example also uses), once: creates the server key, the registry and `admin.invite`, the one-time code of the first administrator (valid 900 seconds). The code is written to that file only, never printed. It refuses if any of the three files exists. Hand the code to the administrator over a private channel and delete the file. If the code expired unused, or `init` stopped halfway, clear the directory and run it again; do this only for a server that has no users.
2. `server serve <dir> <audience>`, every time: creates neither the key nor the registry and refuses to start without them. A missing file on a working server means lost data: restore it from a backup.

```rust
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
```

- The verifier authenticates and authorizes every request, answers the `jack.*` tools itself and forwards the rest to your service. Verified answers are signed with the server key. The audience is the configured value, never the `Host` header.
- Your service accepts `http::Request<http_body_util::Full<bytes::Bytes>>`; wrap an axum or hyper style service accordingly. `VerifiedIdentity` (`kid`, `name`, `admin`) is a request extension set only from a verified signature. The `admin` flag gates only the `jack.admin.*` tools; authorizing your own MCP operations is your job.
- `FileState` keeps the registry in memory and rewrites its file atomically: one process must own it, and the directory is yours to protect.
- The default nonce store is in memory: a restart forgets the replay history. For durable replay protection use `VerifierBuilder::durable_nonces`; see the [operations guide](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/operations.md) and the complete [`rmcp` embedding](https://github.com/PHPCraftdream/mcp-jack/tree/main/tools/rmcp-embedding).
- Terminate TLS in front of the server, or require encryption on both sides: otherwise clients accept `http` only for loopback IP literals. Add rate limiting there too: every signature check costs CPU, and the layer does not limit unauthenticated traffic.

### Limits of `JackLayer`

- Request body: 1 MiB by default (`max_body_bytes`), beyond it `413`.
- Responses are buffered so that they can be signed: 1 MiB by default (`max_response_bytes`), beyond it a signed `502 response_too_large`, with nothing of the upstream answer.
- A `text/event-stream` answer is refused with a signed `501 streaming_unsupported`; use [`StreamLayer`](#signed-streams) to sign streams.
- Both caps bound bytes, not time. There is no timeout option: put a deadline around the whole service call.

## Client

Features: `client-http`.

```rust
//! `client enroll <key-file> <server-public-key> <invite-file>`, then
//! `client call <key-file> <server-public-key>`.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;

use mcp_jack::client::{Client, HttpTransport, InMemorySigner, Profile, Signer};
use serde_json::{json, Value};

fn connect(signer: Arc<dyn Signer>, server_public_key: &str) -> Result<Client, Box<dyn Error>> {
    // Public data only; `load_profile` and `save_profile` read and write it as JSON.
    let profile = Profile {
        url: "http://127.0.0.1:8080/mcp".to_owned(), // http only for 127.x.y.z and [::1]
        aud: "https://svc.example.test".to_owned(),
        server_public_key: server_public_key.to_owned(),
        kid: String::new(),
        name: String::new(),
    };
    let transport = Arc::new(HttpTransport::new()?);
    Ok(Client::from_profile(&profile, signer, transport)?)
}

fn enroll(key_file: &str, server_public_key: &str, invite: &str) -> Result<(), Box<dyn Error>> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(key_file)?.write_all(&seed)?; // store the key before enrolling it
    let signer = Arc::new(InMemorySigner::from_seed(&seed)?);
    let client = connect(signer.clone(), server_public_key)?;
    client.enroll(invite.trim(), "alice", signer.as_ref())?;
    Ok(())
}

fn call(key_file: &str, server_public_key: &str) -> Result<(), Box<dyn Error>> {
    let signer = Arc::new(InMemorySigner::from_seed(&fs::read(key_file)?)?);
    let client = connect(signer, server_public_key)?;
    println!("{:?}", client.whoami()?);

    // `tools/call`: returns `structuredContent`, decoded into the type you ask for.
    let echo: Value = client.call_tool("echo", Some(&json!({ "text": "hi" })))?;
    println!("{echo}");

    // Any MCP method: returns the `result` member as received.
    println!("{}", client.call("tools/list", None)?);
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["enroll", key, server, invite] => enroll(key, server, &fs::read_to_string(invite)?),
        ["call", key, server] => call(key, server),
        _ => Err("usage: client enroll|call <key-file> <server-public-key> [invite-file]".into()),
    }
}
```

- `Client` signs every request and verifies every response against the pinned server key before returning anything. Get the invite code and the server public key over a trusted channel: there is no trust-on-first-use.
- `call_tool` returns `structuredContent` and fails on `isError`; `call` sends any MCP method and returns `result` as received.
- `Client` also has `rotate_key` and the `admin_user_*` / `admin_invite_*` methods for administrators. A `Signer` is anything with `sign`, `public_key` and `kid`, so the private key may stay in a key store.

### URL policy

The destination is checked as a raw string before anything is signed or sent:

- `https` for any well-formed host; `http` only for a literal canonical `127.x.y.z` or `[::1]` (not `localhost`), or for any host with `Encryption::Required`; then `Authorization`, `Proxy-Authorization` and `Cookie` are refused, because encryption does not cover them;
- userinfo, percent escapes in the authority, backslashes, spaces, control and non-ASCII bytes and bad ports are refused;
- redirects (301, 302, 303, 307, 308) are refused, never followed.

There is no insecure mode. The full table is in [`client-url-policy.json`](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/fixtures/client-url-policy.json).

### Transport

`HttpTransport` validates certificates and host names (WebPKI roots, or exactly the ones given to `trusted_certificates_der`), follows no redirects, ignores proxy variables and does not retry or pool connections. The default deadline is 15 seconds and covers asynchronous work, not the exact wall-clock return. It is blocking: in async code call it through `spawn_blocking`. `round_trip`, and therefore `Client`, refuses a `text/event-stream` answer; `open_stream` opens one.

A custom `Transport` must use TLS for `https`, connect to exactly the given URL and not follow redirects; the SDK cannot check this for you.

## Modern profile

MCP 2026-07-28 is selected per deployment ([spec 04](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/04-modern-profile.md)); the signatures do not change.

- Server: `HandlerBuilder::with_profile` takes `Profile::Legacy` (default), `Modern` or `Both`.
- Client: `Client::with_era` takes `ClientEra::Legacy` (default), `Modern` or `Auto` (probe once). `mcp_jack::client::modern` has the pieces for your own requests.

## Signed streams

Features: `http`, `client-http`. `StreamLayer` behaves like `JackLayer`, and in addition signs a `text/event-stream` answer event by event when a modern-era JSON-RPC request carries `Jack-Accept: s1` ([spec 05](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/05-signed-streams.md)). `SigningTransport::open_stream` adds that header and verifies the stream; the modern `_meta` and headers are built by the caller.

```rust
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
```

`StreamLayerBuilder::streams` takes `StreamOptions`: frame size (default 1 MiB), concurrent streams per identity (4), maximum duration (1 hour) and the heartbeat suggestion.

## Encrypted sessions

`enc1` ([candidate profile](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/candidate/session-encryption.md)) encrypts bodies, stream messages and `Mcp-*` headers between client and server, inside TLS. One setting per side, `Encryption::{Off, Optional, Required}`, `Off` by default:

- client: `RpcClientBuilder::encryption`, `Client::with_encryption`, or `EncryptingTransport::new` around a `SigningTransport`;
- server: `encryption` and `session_limits` of `HandlerBuilder`, `RotatingHandlerBuilder` and `StreamLayerBuilder`. A handler asks `VerifiedIdentity::encrypted()`.

Sessions are opened and renewed inside the SDK. `RotationHttpClient` takes the setting through `with_encryption`; with encryption on use its `refresh`, as `refresh_response` is refused.

Where only a `POST` may go out, any other method is answered locally with `405` and `Allow: POST`, and nothing is sent.

## Webhooks

Features: `http`, `client-http`. Signed event delivery to a subscriber ([spec 06](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/06-webhooks.md)). The SDK has no subscription store and no `events/subscribe` endpoint: your application owns subscriptions, events and cursors.

```rust
//! `webhooks send <key-file> <callback-url> <whsec-file>` and
//! `webhooks receive <webhook-public-key> <callback-url> <whsec-file>`.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use mcp_jack::encoding::{decode_b64url_fixed, encode_b64url, key_id};
use mcp_jack::user_key::ServerSigningKey;
use mcp_jack::webhook::card::jwk::accept_jwk_set;
use mcp_jack::webhook::encoding::WebhookSecret;
use mcp_jack::webhook::http::{
    accept, Clock, HttpsTransport, OutgoingMessage, SendOutcome, SenderBuilder, SystemResolver,
};
use mcp_jack::webhook::receiver::{JackConfigBuilder, Receiver, ReceiverBuilder, ReceiverSecret};
use mcp_jack::webhook::subscription::subscription_key;
use mcp_jack::webhook::verification::gate::EndpointGate;
use mcp_jack::webhook::MessageKind;
use serde_json::json;

const AUD: &str = "https://receiver.example.test";
const PRINCIPAL: &str = "alice";
const EVENT: &str = "build.finished";

struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as i64)
    }
    fn sleep_until_ms(&self, at_ms: i64) {
        let wait = at_ms.saturating_sub(self.now_ms()).max(0);
        std::thread::sleep(Duration::from_millis(wait as u64));
    }
}

/// Sender side. `seed` belongs to a dedicated webhook key, never the server response key.
fn send(seed: &[u8], callback_url: &str, whsec: &str) -> Result<SendOutcome, Box<dyn Error>> {
    let key = Arc::new(ServerSigningKey::from_seed(seed)?);
    let kid = key.kid().to_owned();
    println!("webhook public key: {}", encode_b64url(&key.public_key()));
    let subscription = subscription_key(PRINCIPAL, callback_url, EVENT, None)?;
    // HTTPS only, private addresses refused, no redirects.
    let sender = SenderBuilder::new(
        Arc::new(HttpsTransport::new()?),
        Arc::new(SystemResolver::new()?),
        Arc::new(SystemClock),
        // Empty allowlist: the endpoint must answer a challenge before it gets events.
        Arc::new(EndpointGate::new(Vec::new(), Some(3_600_000))),
    )
    .build();
    let event = json!({
        "eventId": "evt-1", "name": EVENT, "timestamp": "2026-01-01T00:00:00Z",
        "data": { "ok": true }, "cursor": null,
    });
    // Blocks while it retries by the spec schedule (up to 900 seconds).
    Ok(sender.deliver(&OutgoingMessage {
        principal: PRINCIPAL.to_owned(),
        url: callback_url.to_owned(),
        subscription_id: subscription.id,
        kind: MessageKind::Event,
        body: event.to_string().into_bytes(),
        secrets: vec![WebhookSecret::parse(whsec)?], // chosen by the subscriber
        signing_keys: vec![(kid.clone(), Arc::clone(&key))],
        aud: Some(AUD.to_owned()),
        jack_signing: Some((kid, key)),
        expires_at_ms: None,
    }))
}

/// Receiver side: pins the sender's public key and one subscription.
fn receiver(public_key: &str, callback_url: &str, whsec: &str) -> Result<Receiver, Box<dyn Error>> {
    let kid = key_id(&decode_b64url_fixed(public_key, 32)?);
    let jwk = json!({ "kty": "OKP", "crv": "Ed25519", "x": public_key, "kid": kid });
    let keys = accept_jwk_set(Some(&json!({ "keys": [jwk] })), None, None).accepted;
    let id = subscription_key(PRINCIPAL, callback_url, EVENT, None)?.id;
    let jack = JackConfigBuilder::new()
        .audience(AUD)
        .callback_urls(BTreeMap::from([(id.clone(), callback_url.to_owned())]))
        .build();
    Ok(ReceiverBuilder::new()
        .keys(keys)
        .secrets(vec![ReceiverSecret {
            secret: WebhookSecret::parse(whsec)?,
            subscription_id: Some(id.clone()),
            callback_url: Some(callback_url.to_owned()),
        }])
        .routed(vec![id])
        .jack(jack)
        .try_build()?)
}

/// Serve it behind HTTPS at the callback URL.
async fn serve(receiver: Receiver) -> Result<(), Box<dyn Error>> {
    let receiver = Arc::new(receiver);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8443").await?;
    let connections = Arc::new(tokio::sync::Semaphore::new(64));
    loop {
        let permit = Arc::clone(&connections).acquire_owned().await?;
        let (stream, _) = listener.accept().await?;
        let receiver = Arc::clone(&receiver);
        let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
            let receiver = Arc::clone(&receiver);
            async move {
                let now = SystemClock.now_ms() / 1000;
                let reply = accept(&receiver, now, request, |events| {
                    // Store the events durably before returning `Ok`.
                    println!("{} event(s)", events.len());
                    Ok(())
                })
                .await;
                Ok::<_, Infallible>(reply.map(Full::new))
            }
        });
        tokio::spawn(async move {
            let mut http = http1::Builder::new();
            http.keep_alive(false);
            let connection = http.serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(Duration::from_secs(30), connection).await;
            drop(permit);
        });
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["send", key, url, whsec] => {
            let outcome = send(&fs::read(key)?, url, fs::read_to_string(whsec)?.trim())?;
            println!("{outcome:?}");
            Ok(())
        }
        ["receive", public_key, url, whsec] => {
            let receiver = receiver(public_key, url, fs::read_to_string(whsec)?.trim())?;
            tokio::runtime::Runtime::new()?.block_on(serve(receiver))
        }
        _ => Err("usage: webhooks send|receive <key> <callback-url> <whsec-file>".into()),
    }
}
```

- Use a dedicated webhook key. Publish its public half to receivers over a channel they trust, or through your Server Card (`mcp_jack::webhook::card`).
- Rate-limit endpoint verification per destination host: the sender does not.
- The receiver keeps routing and deduplication in memory, so `enqueue` must store durably and be safe for concurrent calls.

## Management commands

Features: `commands`. The key, user, invite and store commands of [spec 07](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/07-commands.md), for your program to embed:

```rust
//! The management commands as a part of your own CLI.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    ExitCode::from(mcp_jack::commands::run(
        &args,
        "my-tool admin",
        &mut out,
        &mut err,
    ))
}
```

`my-tool admin help` lists the commands. `run_for(&[Group::Client], ..)` limits a host to one side (`Client`, `Admin`, `Server`); `names` and `names_for` list the command names. The call is synchronous, may be made inside a Tokio runtime thread, and never exits the process or reads standard input or the environment. The limit concerns the program, not the key: the server decides what a key may do. Procedures: [operations](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/operations.md#management-commands).

## Keys

`mcp_jack::user_key` holds the server signing key (`ServerSigningKey`: not `Clone`, not serializable, redacted `Debug`), client keys, and the transfer of a client key from the server that issues it to the client that imports it. A client accepts a credential only against a server identity it already trusts. Credentials, private envelopes and seeds are unencrypted secrets, with no zeroization guarantee. See the [design](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/design/user-keys.md).

## Server-key rotation

The server can replace its response-signing key without clients re-pinning by hand: a new key is announced once and takes over 48 hours later. The files in [`spec/candidate/`](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/candidate/README.md) still say "candidate", but the profile is implemented and wire-frozen for 0.1.x; each deployment selects it explicitly, and static clients and servers are unaffected.

| Side | Use (`mcp_jack::rotation` and neighbours) |
|---|---|
| Server | `RotationServerStore`, `RotationServerProvider` with `RotatingHandlerBuilder`; `ServerKeyTool` as `VerifierBuilder::server_keys`; `server-key-*` commands |
| Client | `RotationTrustStore` with `client::RotationHttpClient`, or `RotationController` with your own transport |

- Take the binding, window and checkpoint from an independent trusted source, never from a response or a store file.
- `initialize_unused` is only for a store that was never used. Normal startup is `open`; a missing, dirty or unsafe state is a refusal, not a reason to reset.
- Refresh is explicit and fetches one page. An error does not prove that trust is unchanged: check `RotationRefreshError::committed`.
- A rollback to a self-consistent backup is not detected. Only Linux has a strict file profile; elsewhere you protect the store directory, and power-loss durability is not verified.

Details: [specification](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/candidate/server-key-rotation.md), [design](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/design/server-key-rotation.md), [operations](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/operations.md), [portable file profile](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/design/portable-file-profile.md).

## Conformance kit

Features: `conformance`. `run_state_store` and `run_nonce_admission` in `mcp_jack::conformance` check your own `StateStore` and `NonceAdmission`, independent of any test runner. See the [guide](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/conformance-kit.md).

## API evolution

Selected public types are `#[non_exhaustive]`: build them with their constructors and setters (`HttpResponse::new`, `NativeResult::new`, `NativeOptions::default().with_random_bytes`, `DurableStoreOptions::new`, `StreamOptions::default().with_*`) and give matches on evolving enums a wildcard arm. Per-item decisions: [API freeze record](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/design/rust-api-freeze.md).

## Developing this crate

In the [repository](https://github.com/PHPCraftdream/mcp-jack), the tests read the shared fixtures in `spec/fixtures/`. Further reading: [MSRV and dependency record](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/design/rust-security-upgrade.md), [package inventory](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/package-inventory.md), [interop harness](https://github.com/PHPCraftdream/mcp-jack/blob/main/interop/README.md), [rmcp embedding](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/design/rmcp-embedding.md).

## License

MIT OR Apache-2.0.
