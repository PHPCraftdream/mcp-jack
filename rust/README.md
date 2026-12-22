This crate is the Rust SDK for mcp-jack, the secure transport protocol wrapping MCP with authentication, the admin flag and audit: server verifier and tower layer (feature `http`), client and native tools, mirroring the Go SDK. It is checked against the same conformance vectors in spec/fixtures. Its fixture-loading tests read ../spec/fixtures in place rather than embedding copies.

## Conformance kit (feature `conformance`)

An opt-in, dependency-free `conformance` Cargo feature (off by default) exposes the public conformance kit for third-party implementors of the SDK's `StateStore` and volatile `NonceAdmission` slots: `mcp_jack::conformance::run_state_store` and `run_nonce_admission` take a factory closure, an injected clock and a `report` callback, and return a `RunSummary` carrying the kit contract version, the lane name and the executed/skipped clause IDs; capability-gated clauses (SS-10) are reported skipped with their ID when the reopen hook is absent — never passed. See [docs/conformance-kit.md](../docs/conformance-kit.md) for the full guide and the Go/TypeScript counterparts.

## Rust compatibility and security migration

The crate's current minimum supported Rust version is **1.88**. This is required by the Hickory 0.26.3 DNS lower bounds and the development-time `time` parser fix (first shipped in 0.3.47, now `=0.3.55`); the crate remains edition 2021 and version 0.1.0; `publish = false` was removed on the owner's order, and publication happens only through the owner-dispatched manual workflow. The default feature set remains empty. Hickory resolver, network, and protocol dependencies are optional and activated only by `client-http`; their caret lower bounds (`0.26.3`) protect fresh downstream resolutions from upstream `^0.26.0` dependency ranges. Linux `rustix` likewise uses the approved caret lower bound `1.1.6`; `time =0.3.55` remains pinned. See [the Rust security upgrade record](../docs/design/rust-security-upgrade.md) for advisory scope, upstream provenance, limitations, and validation status. The dependency inventory later in this README is an explicitly historical snapshot from the original HTTP transport integration, not the current graph or MSRV.

## Management commands (feature `commands`)

`mcp_jack::commands::run(args, program, stdout, stderr)` runs the management commands of [spec 07](../spec/07-commands.md) for a host program and returns the exit status; `mcp_jack::commands::names()` lists them. The call is synchronous, may be made from inside a Tokio runtime thread, and never exits the process or reads standard input or the environment. The feature includes `client-http`.

A host that is only one side offers only that side: `run_for(&[Group::Client], args, program, stdout, stderr)` and `names_for(&[Group::Client])` take any of `Group::Client`, `Group::Admin` and `Group::Server` (spec 07 section 3.1), and an empty choice means all. A command or `keygen` role outside the choice is refused as a usage error before any file or network access and is not in the help. The choice limits the program, not the key: the server decides what a key may do.

## Server signing keys

`mcp_jack::user_key::ServerSigningKey` is the SDK-owned, non-`Clone`, non-serializable Ed25519 signing key for static responses, signed streams and webhooks. Use `from_seed(&[u8])` for an explicitly supplied 32-byte Ed25519 seed or `generate()` for OS entropy; it is not a loader for `server.seed`. `public_key()` returns the raw 32-byte public key, `kid()` the key id, and `sign()` the deterministic RFC 8032 signature bytes. Debug output is redacted; secret storage follows the existing best-effort zeroization policy, not a secure-erasure guarantee.

## Tower HTTP adapter (feature `http`)

`JackLayer` (Go: `server.NewHandler`) wraps an existing tower `Service`, buffers each request body up to `max_body_bytes` (default 1 MiB), verifies it and answers protocol-native `jack.*` tools itself. The admin flag gates exactly the `jack.admin.*` tools (`403 admin_required`; an undefined `jack.` name is `403 operation_denied`); everything else is forwarded unchanged to the inner service for any authenticated caller (no `tools/list` filtering), and the inner response is buffered and signed, so `text/event-stream` responses are refused with 501 (v0.1 cannot sign streams). The inner response is buffered up to `max_response_bytes` (default 1 MiB, independent of `max_body_bytes`; exactly the limit passes). Beyond it the answer is a signed 502 `response_too_large`: upstream status, headers and partial body are discarded, and the answer is a fresh JSON response with its own `Content-Type` plus the `Jack-Auth` signature header (no upstream header survives); the inner body is dropped. Limits of the cap: it bounds bytes read, not time. A body that never yields a frame, or yields only empty frames, is not stopped by it (empty frames add no bytes and are not retained, but the adapter keeps awaiting). A deadline on the inner service covers only obtaining the response (headers + body handle), not the later body consumption, which happens in the adapter's future; a deadline covering body consumption must wrap the whole `JackService` produced by `JackLayer` (tower timeout or `tokio::time::timeout` around the call; the caller's responsibility, this crate has no timeout option). The inner service's own allocations before it returns its response are not bounded. Inner service errors propagate unchanged. The inner service must accept `http::Request<http_body_util::Full<bytes::Bytes>>` — wrap a hyper/axum-style service accordingly (this crate does not depend on axum).

**Verified caller identity (spec 02 section 3).** The tower layer inserts `mcp_jack::server::identity::VerifiedIdentity` — a `{kid, name, admin}` snapshot taken at verification time — as a typed request extension into every forwarded request (ordinary MCP POST and GET); handlers read it via `req.extensions().get::<VerifiedIdentity>()`. It has no public constructor or setter, and it is `Clone`, so a handler may retain its snapshot. Native `jack.*` calls never reach the wrapped handler and therefore carry no identity. Registry changes affect subsequent requests while an in-flight handler keeps its snapshot.

**Embedding an `rmcp` server.** `tools/rmcp-embedding` (isolated crate, CI job `mcp-rmcp-embedding`) puts `JackLayer` in front of `rmcp` 3.9.0's `StreamableHttpService` in one process over TCP: legacy 2025-11-25, stateless JSON responses, exact allowed hosts and a whole-service deadline. Its tools read `VerifiedIdentity` from the request parts, an admin-only tool refuses other callers, and an event-stream answer is refused with a signed 501. The crate also shows a server whose users, first-administrator invite and replay protection survive a restart (`FileState`, `bootstrap_admin`, the durable nonce store, a server key read from a file; available on every platform, with the platform profiles below) with separate `init`, `invite` and `serve` commands, and tests that restart it and refuse an incomplete directory. `JackLayer` does not limit unauthenticated traffic and each signature check costs CPU: put a connection and request-rate limit in front of it. Design and limits: `docs/design/rmcp-embedding.md`.

```rust,ignore
use bytes::Bytes;
use http_body_util::Full;
use mcp_jack::server::http::{HandlerBuilder, JackLayer};
use tower::Layer as _;
use mcp_jack::server::nonce::NonceStore;
use mcp_jack::server::verify::{Verifier, VerifierBuilder};
use std::sync::Arc;

let verifier = VerifierBuilder::new("https://mcp.example/mcp", Arc::new(state_store))
    .nonces(Arc::new(NonceStore::new()))
    .audit(None)
    .native_tools(Some(Arc::new(native_tools)))
    .window_seconds(0)
    .now(Arc::new(|| unix_seconds()))
    .try_build()?;
let layer = HandlerBuilder::new(Arc::new(verifier), server_key)
    .max_body_bytes(0)
    .max_response_bytes(0)
    .build();
let service = layer.layer(tower::service_fn(
    |req: http::Request<Full<Bytes>>| async move {
        Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(Bytes::new())))
    },
));
```

## Webhook configuration builders

Webhook configurations are constructed with builders; `SenderConfig` is internal and receiver config fields are private. A sender requires its transport, resolver, clock and endpoint-verification gate; receiver defaults are retained and checked by `try_build`. A receiver `window` under 300 s is local policy, stricter than the profile; `require_webhook_key_check` compares two key sets and does not replace control of the Server Card source.

```rust,ignore
use mcp_jack::webhook::http::SenderBuilder;
use mcp_jack::webhook::receiver::{JackConfigBuilder, ReceiverBuilder};

let sender = SenderBuilder::new(transport, resolver, clock, gate)
    .allowed_ranges(allowed_ranges)
    .max_body_bytes(262_144)
    .verification_ttl_ms(Some(3_600_000))
    .build();
let jack = JackConfigBuilder::new()
    .audience("https://mcp.example")
    .window(30)
    .callback_urls(callback_urls)
    .build();
let receiver = ReceiverBuilder::new()
    .keys(keys)
    .secrets(secrets)
    .jack(jack)
    .try_build()?;
```

Use `ReceiverBuilder::default()` and `JackConfigBuilder::default()` for their default configurations. `SenderBuilder` defaults its optional limits/policy configuration while taking all required dependencies in `new`.

## Rust API evolution and output construction

Selected public structs are `#[non_exhaustive]` so the SDK can add fields without breaking exhaustive downstream patterns. Use the documented constructors and default/setter methods rather than struct literals. For example:

```rust,ignore
use mcp_jack::client::transport::HttpResponse;
use mcp_jack::server::durable_store::DurableStoreOptions;
use mcp_jack::server::native::NativeOptions;
use mcp_jack::server::stream::StreamOptions;
use mcp_jack::server::verify::NativeResult;

let response = HttpResponse::new(200, headers, body);
let result = NativeResult::new(serde_json::Value::Null);
let native_options = NativeOptions::default().with_random_bytes(random_bytes);
let durable_options = DurableStoreOptions::new("deployment-a", 30);
let stream_options = StreamOptions::default()
    .with_frame_max_bytes(2 * 1024 * 1024)
    .with_max_concurrent_streams(8)
    .with_max_stream_duration_ms(3_600_000)
    .with_heartbeat_ms(Some(5_000));
```

`NativeCall::new(tool, arguments, caller, kid, ts, now, aud, state)` constructs calls supplied to `NativeTools`; its `target` is initially empty and the handler sets it. `EchoVerdict` and `KeySnapshot` remain consumer-constructible values. Enum matches on selected SDK-controlled evolving results need a wildcard arm; see the per-item decisions in [the Rust API freeze record](../docs/design/rust-api-freeze.md).

## Modern profile (MCP 2026-07-28)

Spec 04 selects a per-request era (`legacy` = `2025-11-25`/`2025-06-18`, `modern` = `2026-07-28` and later) and adds request-metadata mirror headers around the unchanged `mcp-jack/v1` request and response signatures.

**Server.** `HandlerBuilder::with_profile` takes `mcp_jack::server::modern::Profile::{Legacy, Modern, Both}`; call it on `HandlerBuilder` (static signing) or `RotatingHandlerBuilder` (rotating signing) before `build()`. `Legacy` is the default and byte-identical to 0.1.x (no rule of spec 04 section 5 runs); `Modern` serves every request as modern; `Both` decides per request with `decide_era`. In the modern era `classify_request` applies `S1`-`S12`: mirror headers are validated against the signed body, `Mcp-Param-*` is forwarded unchecked, `Mcp-Session-Id` and `Last-Event-ID` are stripped, and a violation becomes a signed JSON-RPC error (`400`/`405`, code `-32020`/`-32600`, `Content-Type: application/json`, nonce consumed). Native `jack.*` results in a modern-era request carry `resultType: "complete"` and `_meta["io.modelcontextprotocol/serverInfo"]`; legacy-era results are unchanged. The engine is pure (`mcp_jack::server::modern::{ModernRequest, ModernOutcome, Refusal, RefusalReason}`) and can be driven without HTTP, which is what the vector runner does.

**Client.** `ClientEra` (`Legacy` default, `Modern`) is selected on `Client::with_era`. `mcp_jack::client::modern::{build_mirrors, add_client_info}` build `params._meta` and the `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name` headers in `C2` order; `mcp_jack::modern::{encode_header_value, decode_header_value}` are the RFC 4648 base64 sentinel codec of section 4; `validate_annotations`/`collect_annotations` implement `x-mcp-header` validation (`C5`), `ToolCatalog`/`EventCatalog` filter a `tools/list`/`events/list` result (`C5`, `C11`), `project_arguments` projects arguments onto `Mcp-Param-*` (`C6`), `detect_era` implements the era detection and fallback of `C9` with the closed `{era, action, reason}` vocabulary, `Resync` implements the `tools/list` and `events/list` resync flows (`C10`, `C12`), and `PrivateResultCache` is the private-only result cache of `C8` (keyed by the exact request, bounded by `ttlMs`, never shared because a response is signed over one request's signature).

```rust,ignore
let layer = HandlerBuilder::new(Arc::new(verifier), server_key)
    .with_profile(Profile::Both)
    .build();
let client = RpcClientBuilder::new(base_url, aud, signer, server_key, transport)
    .try_build()?
    .with_era(ClientEra::Modern);
```

**Conformance.** `rust/tests/modern` runs every case of `spec/fixtures/modern/{modern-request-vectors,header-encoding-vectors,x-mcp-header-vectors,era-detection-vectors}.json` against this crate and prints one `VECTOR-SUMMARY corpus=…` line per corpus; the spec's exemption table (`C7`, `C8`, `C10`, `C12`) is carried by the SDK tests `native_result_era_shape`, `client_cache_private_only`, `client_header_resync` and `client_events_resync` in the same group.

## Client (`mcp_jack::client`)

### Client URL policy

Spec 01 section 1 requires HTTPS for any non-loopback connection. `RpcClientBuilder::try_build`, `load_profile`, `Client::from_profile` and `SigningTransport` (`round_trip` / `round_trip_as`) apply one literal-only policy to the raw destination URL string, locally, before signing and before the injected `Transport` is called (normative table: `spec/fixtures/client-url-policy.json`; prose: `docs/design/interop.md` section 9):

- `https` is accepted for any host with valid syntax (no DNS is done).
- `http` is accepted only for a literal canonical `127.x.y.z` (four decimal octets, no leading zeros) or `[::1]`. `localhost` and its aliases, `127.1`, hex/octal/integer IPv4, `[::ffff:127.0.0.1]` and every other spelling are refused over `http`.
- Userinfo (`@` in the authority), percent escapes in the authority (so no zone IDs), backslashes, spaces, control and non-ASCII bytes, bad ports (valid: 1..=65535) and other schemes are refused.
- Path, query and fragment are not inspected beyond the byte rule; percent-encoded path/query bytes are accepted and the signed target stays byte-for-byte as configured (e.g. `/a%20b?x=%2F`).
- Redirects are never followed: `SigningTransport` refuses exactly the statuses 301, 302, 303, 307 and 308 with an error and does not verify them against the old target. This is a no-follow guard (a signed request must not be verified against another target), not TLS enforcement. Other statuses, including 300 and a signed 304, are verified as usual.

Transport obligations: an implementation must use TLS with certificate validation for `https` URLs, connect to exactly the URL in `HttpRequest::url` (the wire URL must equal the signed one), not follow redirects (301/302/303/307/308: return them as is) and not downgrade or rewrite the URL. There is no insecure or skip-verify option. The SDK ships no HTTP implementation behind the default features and cannot police a custom `Transport`; it only refuses locally what it can see. The optional `client-http` feature ships a TLS-validating HTTP/1 implementation; a finite asynchronous deadline is applied, but exact wall-clock completion is not guaranteed because task cleanup can add bounded scheduling overhead. Custom transports remain possible and outside the SDK's control.

### Optional HTTP transport (feature `client-http`)

`client-http` enables `HttpTransport`, a blocking HTTP/HTTPS `Transport` implemented with Hyper's low-level HTTP/1 client, a current-thread Tokio runtime, rustls with the ring provider, and Hickory DNS. Each round trip runs on its own joined standard thread; its registered DNS and HTTP-driver tasks are closed, aborted, and awaited before return. The builder snapshots system DNS configuration, hosts, and certificate roots during `build()`, outside the round-trip deadline. Those local file/registry reads are not interruptible and construction can fail because of the environment; both `HttpTransport::new()` and `HttpTransportBuilder::build()` are fallible. The default deadline is 15 seconds. The runtime deadline bounds asynchronous round-trip work, not exact wall-clock return. No claim is made that all runtime properties have been verified.

Pass the RAW transport to `RpcClientBuilder::new(base_url, aud, signer, server_key, transport)`; `clock`, `nonce_source`, and `response_window` are optional chained settings. `try_build()` validates the same URL/audience/key rules before I/O. For standalone signing use, wrap it in `SigningTransport` yourself. Caller headers (including repeated `Jack-Auth` values) are sent as given. CONNECT, caller framing headers (`Content-Length`/`Transfer-Encoding`), duplicate `Host`, non-UTF-8 `Host`/`Authorization`, and nonempty bodies on methods other than POST/PUT/PATCH are refused locally. Any valid HTTP token method (e.g. `PROPFIND`) is transmitted byte-exactly.

```rust,ignore
use std::sync::Arc;
use std::time::Duration;
use mcp_jack::client::http_transport::HttpTransport;
use mcp_jack::client::transport::{HttpRequest, SigningTransport, Transport as _};

let transport = HttpTransport::builder()
    .timeout(Duration::from_secs(15))
    .trusted_certificates_der(Vec::new()) // empty: default WebPKI roots
    .build()?;
let signing = SigningTransport {
    transport,
    aud: "https://svc.example.test".to_owned(),
    signer: Arc::new(signer),
    server_key,
    now: Arc::new(|| unix_seconds()),
    nonce: Arc::new(|| mcp_jack::client::random_nonce().map(|n| n.to_vec())),
    window_seconds: 0,
};
let resp = signing.round_trip(HttpRequest {
    method: "POST".to_owned(),
    url: "https://svc.example.test/mcp".to_owned(),
    headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
    body: body_bytes,
})?;
```

For the usual `Client` path, hand the raw transport to `RpcClientBuilder::new` (the builder wraps it in `SigningTransport` exactly once):

```rust,ignore
use std::sync::Arc;
use mcp_jack::client::rpc::RpcClientBuilder;
use mcp_jack::client::http_transport::HttpTransport;

let client = RpcClientBuilder::new(
    "https://mcp.example.test/mcp",
    "https://svc.example.test",
    Arc::new(signer),
    server_key,
    Arc::new(HttpTransport::new()?),
)
.try_build()?;
```

Status and guarantees: TLS certificate and hostname validation are enabled; `trusted_certificates_der` replaces the default roots (empty input selects WebPKI roots). URL policy is checked locally, fragments are stripped, and the HTTP/1 origin-form target remains byte-exact. Duplicate request header values are appended in order. Redirects are not followed; environment proxies are not used; there are no retries or connection pool/reuse/cache. No automatic `User-Agent`, `Accept`, or `Accept-Encoding` headers are added. `text/event-stream` is refused on response headers. Response bytes are streamed and capped at `MAX_BODY_BYTES + 1`; the raw transport returns those bytes and `SigningTransport` refuses an oversized response. Status and repeated response headers are preserved; cross-header wire order is not.

The configured absolute deadline is an asynchronous round-trip budget covering DNS, connect, TLS, send, headers, and body; it is not an idle timeout reset on progress. Owned resolver and HTTP-driver tasks are closed, aborted, and awaited before return; cleanup and runtime scheduling can extend wall-clock return beyond the budget. Builder-time reads are outside that deadline and are not interruptible. The transport is blocking and HTTP/1 only; callers in async contexts must avoid blocking runtime workers. This describes implementation structure, not independently verified runtime behavior.

#### Dependency graph and licence impact

At the client-http transport integration (`f34e25d`), the product graph had 183 exact package/version pairs (182 third-party plus this crate), compared with the prior 104-pair client-http/ureq graph. **Historical snapshot only:** this paragraph and the table below describe that earlier graph; they are not the current dependency inventory or current MSRV evidence. It retains every original third-party baseline pair unchanged, removes four ureq-only pairs (`ureq@3.4.3`, `ureq-proto@0.6.5`, `utf8-zero@0.8.1`, `base64@0.23.1`), and adds 83 pairs relative to the prior graph. The list below records the added pairs' published Cargo metadata license expression and declared `rust_version`; `UNKNOWN` means undeclared. It is all-target graph metadata, not platform activation or build proof.

| Package@version | License | MSRV |
|---|---|---|
| async-trait@0.1.92 | MIT OR Apache-2.0 | 1.71 |
| bitflags@2.13.2 | MIT OR Apache-2.0 | 1.56.0 |
| bumpalo@3.20.3 | MIT OR Apache-2.0 | 1.71.1 |
| critical-section@1.2.0 | MIT OR Apache-2.0 | UNKNOWN |
| crossbeam-channel@0.5.17 | MIT OR Apache-2.0 | 1.60 |
| crossbeam-epoch@0.9.21 | MIT OR Apache-2.0 | 1.61 |
| crossbeam-utils@0.8.23 | MIT OR Apache-2.0 | 1.60 |
| data-encoding@2.11.1 | MIT | 1.48 |
| displaydoc@0.2.7 | MIT OR Apache-2.0 | 1.71.0 |
| enum-as-inner@0.6.1 | MIT/Apache-2.0 | UNKNOWN |
| equivalent@1.0.3 | Apache-2.0 OR MIT | 1.6 |
| form_urlencoded@1.2.2 | MIT OR Apache-2.0 | 1.51 |
| futures-channel@0.3.34 | MIT OR Apache-2.0 | 1.71 |
| futures-io@0.3.34 | MIT OR Apache-2.0 | 1.36 |
| getrandom@0.3.4 | MIT OR Apache-2.0 | 1.63 |
| getrandom@0.4.3 | MIT OR Apache-2.0 | 1.85 |
| heck@0.5.0 | MIT OR Apache-2.0 | 1.56 |
| hickory-proto@0.25.2 | MIT OR Apache-2.0 | 1.71.1 |
| hickory-resolver@0.25.2 | MIT OR Apache-2.0 | 1.71.1 |
| icu_collections@2.1.1 | Unicode-3.0 | 1.83 |
| icu_locale_core@2.1.1 | Unicode-3.0 | 1.83 |
| icu_normalizer@2.1.1 | Unicode-3.0 | 1.83 |
| icu_normalizer_data@2.1.1 | Unicode-3.0 | 1.83 |
| icu_properties@2.1.2 | Unicode-3.0 | 1.83 |
| icu_properties_data@2.1.2 | Unicode-3.0 | 1.83 |
| icu_provider@2.1.1 | Unicode-3.0 | 1.83 |
| idna@1.1.0 | MIT OR Apache-2.0 | 1.57 |
| idna_adapter@1.2.1 | Apache-2.0 OR MIT | 1.82 |
| ipconfig@0.3.4 | MIT/Apache-2.0 | 1.71 |
| ipnet@2.12.2 | MIT OR Apache-2.0 | UNKNOWN |
| js-sys@0.3.107 | MIT OR Apache-2.0 | 1.81 |
| litemap@0.8.3 | Unicode-3.0 | 1.82 |
| lock_api@0.4.14 | MIT OR Apache-2.0 | 1.71.0 |
| moka@0.12.16 | (MIT OR Apache-2.0) AND Apache-2.0 | 1.71.1 |
| parking_lot@0.12.5 | MIT OR Apache-2.0 | 1.71 |
| parking_lot_core@0.9.12 | MIT OR Apache-2.0 | 1.71.0 |
| portable-atomic@1.15.0 | Apache-2.0 OR MIT | 1.34 |
| potential_utf@0.1.6 | Unicode-3.0 | 1.82 |
| ppv-lite86@0.2.21 | MIT OR Apache-2.0 | 1.61 |
| r-efi@5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | 1.68 |
| r-efi@6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | 1.68 |
| rand@0.9.5 | MIT OR Apache-2.0 | 1.63 |
| rand_chacha@0.9.0 | MIT OR Apache-2.0 | 1.63 |
| rand_core@0.9.5 | MIT OR Apache-2.0 | 1.63 |
| redox_syscall@0.5.18 | MIT | UNKNOWN |
| resolv-conf@0.7.6 | MIT OR Apache-2.0 | 1.61 |
| rustversion@1.0.23 | MIT OR Apache-2.0 | 1.31 |
| scopeguard@1.2.0 | MIT OR Apache-2.0 | UNKNOWN |
| stable_deref_trait@1.2.1 | MIT OR Apache-2.0 | UNKNOWN |
| synstructure@0.14.0 | MIT | 1.71 |
| tagptr@0.2.0 | MIT/Apache-2.0 | UNKNOWN |
| thiserror@2.0.21 | MIT OR Apache-2.0 | 1.77 |
| thiserror-impl@2.0.21 | MIT OR Apache-2.0 | 1.77 |
| tinystr@0.8.5 | Unicode-3.0 | 1.82 |
| tinyvec@1.13.3 | Zlib OR Apache-2.0 OR MIT | UNKNOWN |
| tracing@0.1.44 | MIT | 1.65.0 |
| tracing-core@0.1.36 | MIT | 1.65.0 |
| try-lock@0.2.5 | MIT | UNKNOWN |
| url@2.5.8 | MIT OR Apache-2.0 | 1.63 |
| utf8_iter@1.1.0 | Apache-2.0 OR MIT | 1.83 |
| utf_types@1.0.0 | Apache-2.0 OR MIT | 1.83 |
| uuid@1.26.1 | Apache-2.0 OR MIT | 1.85.0 |
| want@0.3.2 | MIT | UNKNOWN |
| wasip2@1.0.1+wasi-0.2.4 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.82.0 |
| wasm-bindgen@0.2.130 | MIT OR Apache-2.0 | 1.81 |
| wasm-bindgen-macro@0.2.130 | MIT OR Apache-2.0 | 1.81 |
| wasm-bindgen-macro-support@0.2.130 | MIT OR Apache-2.0 | 1.81 |
| wasm-bindgen-shared@0.2.130 | MIT OR Apache-2.0 | 1.81 |
| widestring@1.2.1 | MIT OR Apache-2.0 | 1.58 |
| windows-registry@0.6.1 | MIT OR Apache-2.0 | 1.82 |
| windows-result@0.4.1 | MIT OR Apache-2.0 | 1.82 |
| windows-strings@0.5.1 | MIT OR Apache-2.0 | 1.82 |
| wit-bindgen@0.46.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.82.0 |
| writeable@0.6.4 | Unicode-3.0 | 1.82 |
| yoke@0.8.4 | Unicode-3.0 | 1.82 |
| yoke-derive@0.8.4 | Unicode-3.0 | 1.82 |
| zerocopy@0.8.63 | BSD-2-Clause OR Apache-2.0 OR MIT | 1.56.0 |
| zerocopy-derive@0.8.63 | BSD-2-Clause OR Apache-2.0 OR MIT | UNKNOWN |
| zerofrom@0.1.8 | Unicode-3.0 | 1.71.1 |
| zerofrom-derive@0.1.8 | Unicode-3.0 | 1.71.1 |
| zerotrie@0.2.5 | Unicode-3.0 | 1.82 |
| zerovec@0.11.9 | Unicode-3.0 | 1.83 |
| zerovec-derive@0.11.7 | Unicode-3.0 | 1.83 |

Retained optional TLS/core packages from the prior client-http graph: `rustls@0.23.46` (Apache-2.0 OR ISC OR MIT; 1.71), `rustls-pki-types@1.15.1` (MIT OR Apache-2.0; 1.60), `rustls-webpki@0.103.16` (ISC; 1.71), `webpki-roots@1.0.11` (CDLA-Permissive-2.0; 1.71), `ring@0.17.14` (Apache-2.0 AND ISC; 1.66), and `untrusted@0.9.0` (ISC; undeclared). The separately retained test dependency `tokio-rustls@0.26.6` is MIT OR Apache-2.0 (1.71); test-only `rcgen@0.13.2` declares no MSRV. These figures are solely the historical graph's metadata; they do not establish the current graph's MSRV. Current MSRV is 1.88 as stated above.

License-policy notes: the existing global allowlist is Apache-2.0, MIT, BSD-3-Clause, Unlicense, and Unicode-3.0. Expressions with OR alternatives are satisfied through their permitted MIT/Apache-2.0 or Unicode-3.0 branches; this is not a claim that BSD-2-Clause, LGPL, or Zlib is allowlisted. The four existing approved, version-bounded exceptions are unchanged: `ring@0.17.x` (ISC), `untrusted@0.9` (ISC), `rustls-webpki@0.103.x` (ISC), and `webpki-roots@1.0.x` (CDLA-Permissive-2.0). The CDLA-licensed WebPKI root data requires retaining its license text when redistributing bundled roots. No license-policy tool or advisory check was run; advisory status is UNKNOWN. This is metadata-based inventory, not legal advice or license-text audit. The existing TLS 1.2/1.3 feature configuration is unchanged.


## Rust interop harness

The Rust interop harness is a separate, unpublished crate at `interop/rust/Cargo.toml`, outside the product SDK crate in `rust/`. From the repository root, build the harness with:

```sh
cargo build --manifest-path interop/rust/Cargo.toml --locked --release
```

This builds the `interop-server`, `interop-client`, and `interop-transfer` harness binaries. The `server` and `client` binaries also implement the rotation roles through `--mode rotation-server` and `--mode rotation-client`. The harness expects the release paths below, with `.exe` appended automatically on Windows (see [the interop README](../interop/README.md), section 2). Run `node interop/run.mjs` to drive the matrix, or `node interop/run.mjs --clients rust --servers rust` for just the Rust pair (interop/README.md section 3); the `--verify-only` and `--bootstrap-ttl` contract lives in interop/README.md section 4.

```text
interop/rust/target/release/interop-server
interop/rust/target/release/interop-client
interop/rust/target/release/interop-transfer
```

## User-key transfer (mcp_jack::user_key)

Role-specific transfer of Ed25519 client keys between the server (issuance) and the client (import). The full conformance table lives in `spec/fixtures/user-key-transfer.json` (shared with the Go and TypeScript lanes; see `docs/design/user-keys.md` sections 11 and 12.2) and is exercised by `tests/user_key/transfer/`.

### Server: issue a credential for delivery

```rust,ignore
use mcp_jack::user_key::{ConnectionData, server};

let connection = ConnectionData::new(
    "https://svc.example.test",            // validated URL (client URL policy)
    "https://svc.example.test",            // non-empty audience
    server_public_key_b64u,                // canonical unpadded base64url
    server_kid,
)?;
// Inject a CSPRNG byte source (production) — issue_user_key_os uses the OS.
let issued = server::issue_user_key_os(&connection)?;
let bytes: Vec<u8> = issued.credential_bytes(); // fresh copy per call
let public: mcp_jack::user_key::UserKeyPublic = issued.public_identity();
```

`IssuedUserKey` implements `Debug`/`Display` printing only the kid; the credential and the embedded private envelope are returned ONLY through the explicit `credential_bytes()` accessor. The credential and private envelope are UNENCRYPTED SECRET COPIES retained in plaintext with the issuer handle for its whole lifetime: there is no zeroization guarantee, every `credential_bytes()` call hands out a fresh sensitive copy, and the caller owns safe delivery and disposal. The SDK never persists them: no registry, profile or RPC surface of this crate carries credential or private-envelope bytes (those surfaces are public-data only). The secret types deliberately lack dangerous capabilities, and this is proven by compile-fail doc-test guards on the types themselves (`rust/src/user_key/mod.rs`): `IssuedUserKey` cannot `sign` — neither through an inherent-shaped call nor through the real public `Signer` trait route (the guard's compile-fail doctest passes only while no such implementation exists — introducing a forbidden `Signer` impl would make the snippet compile and the doctest FAIL; a matched positive companion proves the trait route genuinely works for the client key the credential carries) — and has no seed accessor and no serde path in either direction; `ClientSigningKey` and `IssuedClientKey` are not serializable, not deserializable and not `Clone` (the client type additionally has no seed export); `ServerPublicKey` is not serializable or deserializable. Each guard has an adjacent positive example (the methods a consumer CAN use — `credential_bytes`/`public_identity`, `from_seed`/`generate`, `from_public_key`), so the guards bind the real API shape, not an accidental absence. These are compile-time capability proofs: a downstream crate that writes `serde_json::to_string(&client_signing_key)`, `serde_json::from_str::<ClientSigningKey>(text)`, or `key.clone()` on a secret type fails to compile.

### Server: validate a delivered credential against a configured identity

```rust,ignore
use mcp_jack::user_key::{ExpectedIdentity, server};

let configured = ExpectedIdentity { url, aud, server_public_key, server_kid };
server::validate_issued_credential(&bytes, &configured)?;
```

Validation runs the full document pipeline first (version, member set, encodings, URL policy, embedded client_key strict import, canonical bytes) and only then compares the identity: an invalid document keeps its pipeline class (`kid_mismatch`, `bad_url`, `wrong_field_type`, `invalid_public_key`, ...), while a valid document whose server identity differs refuses with exactly `server_identity_mismatch`.

### Client: import a credential with an independently trusted tuple

```rust,ignore
use std::sync::Arc;
use mcp_jack::user_key::{ExpectedIdentity, client};

// The tuple comes from the caller's own pinning — NEVER from the credential.
let expected = ExpectedIdentity { url, aud, server_public_key, server_kid };
let imported = client::import_credential(&bytes, &expected)?;
let signature = imported.signer.sign(b"payload"); // works like any signer
// The imported signer itself becomes the client's signer.
let builder = imported.connection.client_builder(Arc::new(imported.signer), transport_arc);
```

The expected tuple must match the credential's decoded url/aud/server key exactly, byte for byte; a mismatch (wrong server, wrong aud, wrong server public key, wrong server kid, incomplete or invalid tuple — including a malformed kid spelling) fails closed with `server_identity_mismatch` AFTER the document itself has validated, and no signer or configuration is returned (the API returns `Result::Err` and nothing else).

Context-free import remains exactly that: importing a raw seed (`ClientSigningKey::from_seed`) or a private envelope (`client::import_private_envelope`) is context-free key material handling — it pins no server, no audience and no URL, and is NOT ready-to-connect authentication. Only `import_credential` plus a caller-pinned `ExpectedIdentity` yields validated connection data usable with the client.

### Public-only flows

```rust,ignore
let envelope = client::export_public_envelope(&dyn_signer)?;   // canonical bytes
let identity = client::import_public_envelope(&envelope)?;     // verify-only
let server_record = server::import_public_envelope(&envelope)?; // strict public import
identity.sign(b"x").unwrap_err();                              // not_private
```

`client::export_public_envelope` works with ANY implementation of `mcp_jack::client::signer::Signer`, including non-extractable ones (OS key stores, ssh-agent): the trait exposes only `sign`, `public_key` and `kid`, so exporting a public envelope never requires — or enables — revealing a seed. Private-envelope import is `client::import_private_envelope` (client sink); feeding a private or credential document to a public sink is refused (`wrong_envelope_type`, server sink: `private_material_rejected`).

Documents are canonical JCS-style JSON capped at 4096 bytes; every error from the transfer API carries only a class, an optional member name and optional length pair (`UserKeyError::class/member/lengths`) — never input or secret bytes. The 66-case shared table (`user_key_transfer.rs`) is the executable specification of these rules.

## Packaged crate consumer (CI)

Packing is NOT publication: `cargo package` produces a distributable `.crate` artifact, but there is no registry upload until the owner dispatches `publish.yml`; neither manual workflow creates a git tag or a GitHub Release, and the version stays 0.1.0. The CI-only driver pair packages the crate into a stage and verifies it from a standalone consumer crate:

```
node tools/consumer/package-rust.mjs tools/consumer/.scratch/rust-consumer
node tools/consumer/verify-rust.mjs tools/consumer/.scratch/rust-consumer
```

The stage is a fresh direct child of `tools/consumer/.scratch/`; both drivers are restricted to GitHub Actions. The packaged `.crate` contains the product SDK crate sources (`src/`), the tests, this README, and byte-exact copies of `LICENSE-MIT` and `LICENSE-APACHE` committed under `rust/`; the separate Rust interop harness is not part of this SDK package. CI byte-compares the packaged licence files against the repository root copies, so licence-text drift fails the run.

The consumer is a standalone edition-2024, rust-version-1.88 crate whose SDK dependency is only the extracted `.crate` — never the checkout (the adapter-driving harness crates named below are optional, feature-gated supporting dependencies). It resolves its dependency graph FRESH on Rust 1.88: no product lockfile is copied in, and the consumer-generated `Cargo.lock` must exist and differ byte-wise from the product `rust/Cargo.lock`, proving independent resolution (Cargo ignores a path-dependency's own lockfile). The feature matrix: the default features build first; `client-http` runs a real signed loopback request over a socket, and an unsigned 401 from the server must surface as `Unauthenticated`; `server-http` drives the real packaged adapter — the consumer builds `JackLayer` with `HandlerBuilder`, wraps an in-process inner service, and drives it through the SDK client, with wrong-pin and tampered-body refusals running through the same adapter. The adapter-only supporting crates `ed25519-dalek`/`getrandom`/`http`/`bytes`/`http-body-util`/`tower`/`futures` are optional harness-only deps behind the consumer's own `server-http` feature; the SDK dependency itself remains only the extracted `.crate`. CI uploads the `.crate` and inventory.json as workflow artifacts for parent inspection. This consumer run validates the packaged artifact on the declared MSRV with a fresh dependency resolution; it does not prove vulnerability-free dependencies or replace the locked product CI graph.

## Candidate client rotation trust store (Linux, Windows and portable)

`mcp_jack::rotation` exports `RotationStoreOptions` and
`RotationTrustStore<C>`, where `C: FnMut() -> Result<u64, RotationError>` supplies
Unix seconds. These store/controller/provider exports are available on all three
profiles: Linux (strict), Windows, and the portable profile (macOS and every
other target; see the portable profile paragraph below). The former
`#[cfg(any(target_os = "linux", windows))]` gates on the store and provider APIs
are gone; gates on `target_os = "linux"` that guard the Linux-only `rustix` code
and the Linux privacy tests remain. The independent out-of-band
binding, window (1..120 seconds), and checkpoint are mandatory. They are not
adopted from an opened file or network response. Static credentials and existing
clients are unchanged.

`initialize_unused` explicitly creates an unused store; `open` never creates or
resets trust. The common store contract is a bounded sealed bundle containing
separate serialized snapshot and ClockGuard records, a random create-exclusive
owner marker held for the owner's lifetime, same-directory temporary-file
replacement, and fail-closed handling of dirty, fenced, or uncertain state. There
is no stale-PID break, automatic dirty-state recovery, or backup adoption.

**Linux private-file profile:** the parent directory must be owned by the current
uid and private mode 0700; its ancestors must be safe owned/root directories.
The filesystem allow-list is ext4, XFS, and Btrfs. Files must be regular,
single-link, mode 0600, and owned by the current uid. Directory/file access uses
no-follow operations (`O_NOFOLLOW`); the parent is opened and its pathname
identity rechecked. File data and directory entries are synced, including
directory fsync after replacement.

**Windows profile:** the SDK does not check or set access to the store directory.
The operator should run under a dedicated user and protect the directory for
that user only; this is an operational recommendation, not an SDK-enforced ACL.
The file is flushed before same-directory replacement, but there is no directory
flush, so the last rename may not survive power loss. Final-component symlink
refusal is best effort. Rust on stable Rust does not verify directory-object
identity; a replaced parent directory is caught by the owner-marker check only,
not by directory-identity verification. See the [Windows paragraph in the operations guide](../docs/operations.md#durable-nonce-store-across-sdks).

**Portable profile (macOS and every other target):** per
[the portable file profile design](../docs/design/portable-file-profile.md), the
store runs on every platform that is not Linux or Windows; there is no
unsupported-platform refusal. The store logic and its formats, recovery rules
and fail-closed behavior are identical on every platform (a symbolic link as the
final path component is reported as `InvalidStore` here, `Unavailable` on strict
Linux); what it
does not do is check who may use the directory: directory privacy (owner, mode,
ancestors) is the operator's responsibility (the SDK only requires an absolute, normalized path and a
directory that exists, is a directory and is not a symlink), the filesystem type is not restricted, and
final-component symlink refusal is best effort (where `lstat` reports one). The
owner marker is an exclusive create, as on Windows. File data is flushed with
`F_FULLFSYNC` on macOS; there is no fallback, so a filesystem that rejects it
(for example an SMB mount) fails closed instead of opening. On Unix the parent directory is opened and synced after a replacement, and a
failure there fails the operation (the store fails closed); other targets skip
the directory flush.
**Portable UNVERIFIED:** portable-profile directory flush behavior is UNVERIFIED
on macOS, FreeBSD and every other target; the CI jobs exercise it without
making its power-loss behavior verified or guaranteed. The
`bbolt` `F_SETLK` lock scope on Solaris/illumos/AIX is separately UNVERIFIED;
FreeBSD runs the Go and Rust tests in CI; TypeScript and every other Unix
(OpenBSD, NetBSD, illumos, AIX, ...) are not run there.

**Windows UNVERIFIED:** the documentation and tests do not establish power-loss
durability of the last directory-entry replacement; behavior on network shares
or filesystems other than NTFS; or (where relevant) reparse point/junction refusal
and concurrent-reader atomicity. See [Windows SDK audit §6](../docs/design/windows-sdk-audit.md#6-outcome); do not infer guarantees from the shared store contract.

The copied snapshot clock is a CAS dependency, not fresh time authority.
`advance_and_check` durably advances monotone H; rollback or an out-of-domain
sample latches unsafe state, and catch-up does not clear it. `check_snapshot_clock`
also checks the exact expected snapshot without suppressing clock advancement.
`compare_and_swap` validates the whole extension and compares both exact snapshot
and current guard, replacing only the snapshot record. A decoded page or a
successful primitive file write is not an authenticated refresh or trust ACK.

The callback and synchronous I/O must be bounded; the SDK does not preempt a
stalled callback. Rust's mutable owner API serializes safe access; a callback
panic leaves the owner busy and its dirty epoch/marker intact. Callback errors
are sanitized. Callers own lifecycle: only explicit healthy `close` writes clean
state and releases the marker; dropping an owner never silently performs close.
Any uncertain mutation fails closed with retained artifacts and no retry/reset.
The 16MiB bound is logical,
not a physical-volume or power-loss guarantee; checksums detect accidental
corruption and are not a MAC or rollback oracle.

### Candidate ordinary-response controller

`RotationController::new(&mut store)` performs an initial exact-snapshot clock
gate and borrows the store exclusively for the controller's scope. After the
controller is dropped, the caller can inspect or explicitly close the store.
`RotationResponse` owns the actual status, raw response-auth header values,
exact request signature, and buffered response body. Its signature field binds
the concrete signed request, not a JSON-RPC ID or a request-header substitute.
The caller remains responsible for URL/TLS/redirect/deadline and transport bounds.

`verify_response` rejects an unknown outer key before a clock callback or body
verification, checks the exact signed bytes using the existing carrier verifier,
and then requires both authoritative and final snapshot/clock/freshness/interval
gates. Known cutoff equality is refused at both signed time and final authority.
Only bounded interval/capacity arithmetic follows the final authoritative sample.
The returned body is owned and opaque: ordinary responses are not decoded as
rotation announcements, and failures return no body. Errors are local sanitized
JackError values with http_status0. Static credentials and clients are unchanged.

### Explicit single-page refresh

`accept_refresh(response, expected_id, cursor)` accepts one caller-requested native
`jack.server.key` result. The ID is the expected raw JSON scalar; the cursor is
the currently ACKed terminal, not an unverified server-declared head. Known outer
authentication and an authoritative gate precede strict result decoding. The
controller binds current metadata to that carrier, verifies publication times,
both proofs, full-record hashes, framing, contiguous extension, adjacent
publication order, and retained-key nonreuse. It then checks the exact snapshot,
a fresh guard and the strict first-bridge deadline, performs one exact CAS,
and applies a final gate.

`RotationRefreshResult` distinguishes declared `head` from ACKed `terminal` and
reports complete/committed/revision. Empty or duplicate pages are no-ops and do
not increment trust revision. A late final error can follow a confirmed durable
ACK: an error does not mean that trust stayed unchanged, and the SDK never
rolls back that ACK. The error type, `RotationRefreshError`, tells the two apart:
`Committed { error, result }` carries the committed revision and cursors (the
response is still refused), `NotConfirmed(error)` means no ACK was confirmed. An
uncertain CAS returns no ACK, retains the dirty/owner gates, and is not retried
or automatically recovered. `?` into `JackError` drops the committed outcome, so
check `committed()` first:

```rust,ignore
let result = controller
    .accept_refresh(response, expected_id, &cursor)
    .map_err(|error| {
        if let Some(committed) = error.committed() {
            record_trust_change(committed); // the application's own bookkeeping
        }
        JackError::from(error)
    })?;
```

There is no automatic refresh, hidden key discovery, retry, or pagination.
The caller explicitly requests any next page; the explicit HTTP sender is
`RotationHttpClient` (see the next section). Server-side signing integration is
documented separately.

### Candidate rotation HTTP refresh client (`client-http`)

With the `client-http` feature,
`mcp_jack::client::RotationHttpClient` (module
`mcp_jack::client::rotation_http`) pairs the candidate ordinary-response controller
with one explicit POST. Its platform gate is gone; it is available on every
platform profile behind the `client-http` feature. Each call reads the caller-owned
`RotationTrustStore`, requests exactly one
`jack.server.key` page after the store's ACKed head cursor, and feeds the raw signed response
to `RotationController::accept_refresh` with the expected id `"1"`. There is still no automatic
refresh, hidden retry, pagination, fallback key, proxy, or reset on this path.

Construction takes the same caller-pinned, out-of-band profile as the store (`OwnedBinding`,
window, `Checkpoint` — never adopted from a file or a response), a `Signer`, and a deadline
bounded to 1..=30 seconds; zero or more than 30 seconds, a window outside 1..=120, and an
endpoint that fails the client URL policy are refused up front with `rotation_state_unknown`.
The shared `HttpTransport` is built once in the constructor, outside the refresh deadline, so
the TLS policy (rustls with certificate validation, no insecure mode), no-proxy, no-redirect,
DNS-snapshot, and origin-form-target properties are exactly the ordinary client's. That build
snapshots system DNS, hosts, and certificate roots and can fail for environmental reasons
(`rotation_state_unknown`).

`refresh(&mut store)` takes the store by `&mut`; no borrow is held between calls. It verifies
that the store snapshot still matches the pinned profile (drift is `rotation_state_unknown`,
mirroring the Go client's pinned-state check), samples the durable ClockGuard for the signing
timestamp, runs a pre-send capacity check, signs with a fresh nonce, and re-checks the guard
after signing: a sample that moved more than the window from the signed timestamp is
`timestamp_out_of_window`. Exactly one POST follows. Statuses 300..=399 are refused as
`rotation_redirect_refused` (the transport never follows redirects); a `Content-Encoding`
response or a body above the 256 KiB `MAX_RESULT_BODY_BYTES` cap is `rotation_result_invalid`.
Transport-level failures — DNS, connect, TLS, non-UTF-8 headers, a truncated or stalled body —
are `rotation_request_unavailable`; the streaming-content-type refusal is
`rotation_result_invalid`, because a stream cannot be fully read and hence cannot be verified.
Neither is ever a trust outcome. Response `Jack-Auth` values are collected in order, and a
non-200 page is refused by the controller with `rotation_result_invalid`.

Every client-produced failure is a sanitized local `JackError` with http_status 0 and a fixed
rotation code (`rotation_state_unknown`, `rotation_state_changed`, `rotation_clock_unavailable`,
`rotation_result_invalid`, `rotation_redirect_refused`, `rotation_request_unavailable`,
`timestamp_out_of_window`); controller and store failures keep their existing sanitized codes.
No URL, header, or body bytes appear in an error. `refresh_response(&mut store)` returns only
the wire half: the owned `RotationResponse` (status, response-auth header values, exact request
signature, body) in the shape `RotationController` already consumes, plus the cursor that was
requested — for callers that own their controller handling.

```rust,ignore
use std::sync::Arc;
use std::time::Duration;
use mcp_jack::client::RotationHttpClient;

// `binding` and `checkpoint` are pinned out of band, exactly as for the store.
let mut store = /* open the trust store as documented above */;
let client = RotationHttpClient::new(
    binding,
    window,
    checkpoint,
    Arc::new(signer),
    Duration::from_secs(15),
)?;
let result = client.refresh(&mut store)?;
// RotationRefreshResult reports declared `head`, ACKed `terminal`, complete,
// committed and revision. An empty or duplicate page is a no-op and does not
// extend trust.
```

The deadline is the configured transport timeout: an asynchronous round-trip budget, not exact
wall-clock return. DNS, hosts, and roots are snapshotted at construction, and the loopback
http/loopback-only URL policy applies as documented earlier in this README. Nothing here is a
verified-runtime claim. Server-side integration is described under "Candidate server rotation provider" below.

### Candidate server ring state and `jack.server.key` page service

This state/codec logic is platform-independent; the stateful store and serving
provider are available on all three profiles (Linux strict, Windows, portable)
as described in the next two
sections. The former Linux+Windows-only gates on the store/provider APIs are
gone; no platform is refused as unsupported.

`validate_server_snapshot`, `validate_server_publication`,
`encode_server_snapshot` and `decode_server_snapshot` model the protected server
snapshot: the same whole public `TrustSnapshot` as the client plus exactly one
opaque `SignerReference` (at most 1024 UTF-8 bytes, never a key authority) per
retained key. References never enter the public trust encoding. A publication is
exactly one adjacent transition with revision + 1, byte-identical retained
records and references, no fence on either side, monotone clock compatibility and
fixed `P` equal to the new key's activation minus 48 hours; it is a validator,
not authorization. The strict map-only codec rejects duplicate/unknown/missing
members and non-canonical numbers, ignores object order, and preserves
fence/unsafe flags instead of repairing them. Failures are sanitized to
`rotation_state_unavailable`.

`decode_server_key_arguments` accepts only the exact `{after_ordinal, after_hash}`
object (integer literal 0..2^53-1 where the literal `-0` is zero, `-` only at
ordinal 0, canonical unpadded base64url SHA-256 otherwise) and reports every other shape as `invalid_params`.
`server_key_page(snapshot, cursor, signer_public_key)` builds the same owned
`DecodedResult` that the client decoder returns, from one validated snapshot: at
most 16 records from the exact cursor, the selected signer as `current`, and
`complete` only when the page reaches the head. A cursor outside the retained
ring or with a wrong hash is `rotation_checkpoint_unavailable`; a signer outside
the ring is `rotation_state_unavailable`. Callers must still perform the
authoritative clock check and signer-eligibility selection before building a page
and the final emission guard after it.

### Candidate server ring store (Linux, Windows and portable)

`RotationServerStore` keeps the protected
`ServerSnapshot` using the same cross-platform private-file protocol described
for the client trust store: an exclusive owner marker, bounded same-directory
temporary-file replacement, flushed file contents, and a checksum seal for
accidental corruption only. The platform privacy/durability profiles
differ as described above; no stronger Windows rename or power-loss guarantee is
implied, and the portable profile adds no privacy checks. A separate file domain ensures a client file and a server file are never
interchangeable. `RotationServerStore` and `RotationServerStoreOptions` are
exported by `mcp_jack::rotation` on every platform; the former
`#[cfg(any(target_os = "linux", windows))]` gate is gone and there is no
unsupported-platform refusal.
`initialize_unused` takes `RotationServerStoreOptions` (independent endpoint/audience,
window, checkpoint and the opaque `anchor_reference` of the anchor key) and never
replaces an existing file; `open` acquires the exclusive owner, marks the dirty
serving epoch before the first clock sample and refuses dirty, fenced or unsafe
state without clearing it. The server ClockGuard is separate from the nonce store
and from client trust: `advance_and_check` and `check_snapshot_clock` are the only
operations that move the monotone high-water mark, and a rollback or invalid sample
latches `unsafe`. `compare_and_swap(expected, desired, captured)` writes exactly one
validated fixed-P publication when the stored ring and guard still equal the
captured values; it never rewrites the ClockGuard, and an uncertain outcome fences
the owner and reports `rotation_state_unknown` without retry. `acquire_serving_lease`
returns a `ServingLease` that holds the dirty epoch until dropped; `close` refuses
new operations at once but only completes after every lease is dropped. Drop never
cleans the store. Signer selection and response authorization are provided by the rotation provider (next section); there is no recovery of dirty/fenced/unsafe state.

### Candidate server rotation provider, `jack.server.key` tool and rotating response signing

On every platform profile (Linux strict, Windows, portable),
`mcp_jack::rotation` exports `RotationServerProvider<C>`,
`RotationServerKey`, `PinnedRotationSigner` and `RotationPublication` over the
`RotationServerStore` of the previous section (the same clock shape
`C: FnMut() -> Result<u64, RotationError>`). Their former
`#[cfg(any(target_os = "linux", windows))]` gates are gone, and the
`server::durable` and
`server::server_key` modules in `server/mod.rs` are no longer platform-gated
either. The provider
binds one concrete
store, shared as `Arc<Mutex<RotationServerStore<C>>>`, to an out-of-band signer
inventory of caller-owned `{reference, signer}` handles. Construction pins each
inventory entry's public key exactly once (the kid is derived from that copy, so
later signer callbacks cannot change the identity), accepts 1..=`MAX_RETAINED_KEYS`
entries, refuses duplicate `(reference, kid)` identities, and then refuses
construction entirely unless the ring is ready to serve: a committed snapshot, a
fresh ClockGuard check, and inventory handles for ALL pending keys and the
current signer; retired handles are optional.

`select_signer` is a pure function with no store or lock access: it picks the
greatest eligible ordinal under strict cutoffs (`not_before <= high_water` and
any `known_cutoff` still in the future) and never falls back — a missing
handle, a pinned-key/committed-key mismatch, or a pending/retired limit
overflow refuses with `rotation_state_unavailable`.

`announce(reference, kid)` performs one explicit fixed-P publication through the
store's `compare_and_swap`. It takes exactly one fresh clock sample and refuses
reentrancy (an announce already in progress), an unknown inventory handle
(checked before the store and before any clock sample), a duplicate kid or
public key in the ring, a full ring, or a concurrent ring/clock change; the
store's `rotation_state_changed` error passes through verbatim and fences
nothing. There is no automatic retry or recovery. The returned
`RotationPublication` — the published record and the new trust revision — is
produced only after the exact durable ACK of that single CAS.

`RotationServerProvider` implements
`mcp_jack::server::response_keys::ResponseKeys`, and
`RotatingHandlerBuilder` replaces the static key for every
verified answer, including signed rejections. The signer is selected before the
signature is computed, and a fresh completion-sample final gate re-confirms
eligibility: a key retired or a ring/head changed meanwhile discards the
computed signature and the response fails with the UNSIGNED 503
`rotation_state_unavailable` — never another key, never a retry. The HTTP
adapter re-verifies the signature under the pinned public key before the final
gate runs. A `jack.server.key` 200 answer additionally carries a parity gate
against the committed snapshot: current kid and public key, head, and the exact
contiguous records. The static-key path is byte-for-byte unchanged
(`HandlerBuilder`).

`mcp_jack::server::server_key::ServerKeyTool` implements the candidate native
tool `jack.server.key`; it is not part of the closed 11-name current-v1
allowlist (`is_native_tool` stays false), never forwards, and the verifier
denies the route (403, no audit event) unless a handler is registered. It is
reachable only through `VerifierBuilder::server_keys`, and the gateway must pair
that verifier with the rotating handler profile: Go enforces the pairing at
NewHandler, the Rust builders make mixing unrepresentable, but the library
cannot cross-check the verifier and the layer. The check order is audience,
cursor, fresh server ClockGuard, then signer. Refusals are exactly 403
`operation_denied`, 400 `invalid_params`, 409 `rotation_checkpoint_unavailable`
and 503 `rotation_state_unavailable`, all with the same opaque message; storage
and signer details never leak. One serving lease is held for the whole call.

Signer callbacks must be bounded and non-reentrant: an announce issued from
within a callback is refused, and other reentrant store operations deadlock
exactly as in Go. Announce never holds the store lock across signing, so a
callback may itself move the committed clock. A provider callback panic
propagates, where Go recovers it into a sanitized error — a deliberate
divergence. Go's single-use Final/release-idempotence discipline is enforced by
the `FnOnce` release plus the RAII release guard at the HTTP layer.

Not provided: no key generation and no storage of private keys (inventory
handles are caller-owned), no reset or recovery of dirty/fenced/unsafe state,
no automatic publication, refresh scheduling, pagination beyond the explicit
cursor, or HTTP delivery guarantees; announce is explicit and single-shot.
Gateway wiring (Go `internal/cli`) remains external composition.

