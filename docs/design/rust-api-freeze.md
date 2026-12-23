# Rust API: target shape before the first release

## Premise and scope

`mcp-jack` is unpublished (`rust/Cargo.toml:1-5`); there are no external users or semver promise to preserve yet (task premise). Make breaking public-API changes within unpublished 0.1.0 to reduce avoidable breaks after first release. This is an API-shape document only: no wire-format, signature-byte, fixture, or protocol changes. Task #300 concerns server-side input/config builders; task #301 covers RPC client and stream-verifier builders; task #303 completes the public enum/output evolution audit and applies selected annotations. The six selected server-side records are `server::verify::Config`, `HandlerConfig`, `RotatingHandlerConfig`, `StreamConfig`, `RotatingStreamConfig`, and `StreamPipeConfig`. Other input, output, enum, and implementor-trait recommendations below are separate recommendations, not work claimed by #300/#301; #303 decisions are recorded in the task-specific inventory below.

## Compatibility classes and inventory

A declaration's visibility does not alone prove default-feature/root-export reachability. The following declaration audit summarizes relevant public consumers and implementors observed in Rust source; feature/export completeness is **UNVERIFIED**. Input means callers construct/configure it; SDK output means SDK returns it; enums are matched; traits are implemented by downstream code.

| Class | Examples and source locations | Compatibility rule to target |
|---|---|---|
| Input/config struct | The six selected server-side structs in the next table. Other examples: `NativeCall`/`NativeResult` (`rust/src/server/verify/mod.rs`), `StreamVerifierBuilder` (`rust/src/stream/verifier.rs`), `RpcClientBuilder` (`rust/src/client/rpc.rs`), and webhook `SenderBuilder`, `ReceiverBuilder`, `JackConfigBuilder`. | Private-field builders prevent public struct literals; these builders are now implemented for the listed webhook configurations. |
| SDK output struct | `VerifyResult` (`rust/src/server/verify/mod.rs:668`), `PendingRequest` (`rust/src/server/verify/pending.rs:40`), `VerifiedIdentity` (`rust/src/server/identity.rs:22`), `HttpResponse` (`rust/src/client/transport.rs:70`), `ToolCatalog` (`rust/src/client/modern/projection.rs:222`), `DurableReceipt` (`rust/src/server/durable/durable_format.rs:76`). | Non-exhaustive output prevents downstream exhaustive destructuring; expose accessors, not an assumption all output values are non-constructible. Per-item annotations still require confirming actual consumption/export. |
| Matched enum | `Authentication`, `Profile`, `RefusalReason`, `ModernOutcome` (`rust/src/server/verify/pending.rs:17`; `rust/src/server/modern/mod.rs:15,76,211`); `PipeStop` (`rust/src/server/stream/pipe.rs:20`); `ClientError` (`rust/src/client/error.rs:197`); `StreamCode` (`rust/src/stream/mod.rs:60`). | A downstream exhaustive match can break on a new variant. `#[non_exhaustive]` requires wildcard matches and must be chosen per enum now; it does not prevent constructing existing variants. |
| Implementor trait | `NativeTools` (`rust/src/server/verify/mod.rs:139-141`), `StateStore` (`rust/src/server/registry/state.rs:166-189`), `Transport` (`rust/src/client/transport.rs:203-220`), `Signer` (`rust/src/client/request_signing/signer.rs:18-27`), `ResponseKeys` (`rust/src/server/response_keys.rs:86`), `AuditSink` (`rust/src/server/audit.rs:41`). | Adding a required method breaks implementors. Use a semantically sound default method or companion trait; sealing forecloses downstream implementations and is a deliberate policy choice, not a blanket fix. Preserve object safety where trait objects are used. |

The active construction recommendations for tasks #300/#301 and the webhook builders are implemented: the six selected server-side input/config structs, RPC client, stream verifier, and three webhook configurations use builders. Other output/enum/implementor-trait recommendations remain historical recommendations, not implementation claimed here.

| Input type | Declaration / scope | Option B construction |
|---|---|---|
| `server::verify::Config` | `rust/src/server/verify/mod.rs`; six selected server-side types | `VerifierBuilder::new(aud, state) ... try_build()`; config is internal |
| `HandlerConfig` | `rust/src/server/http/mod.rs`; static signing profile | `HandlerBuilder::new(verifier, server_key)...build() -> JackLayer` |
| `RotatingHandlerConfig` | `rust/src/server/http/mod.rs`; rotating signing profile remains distinct | `RotatingHandlerBuilder::new(verifier, response_keys)...build() -> JackLayer` |
| `StreamConfig` | `rust/src/server/http/stream_layer.rs`; static signing profile | `StreamLayerBuilder::new(...).build() -> StreamLayer` |
| `RotatingStreamConfig` | `rust/src/server/http/stream_layer.rs`; rotating signing profile remains distinct | `StreamLayerBuilder::rotating(...).build() -> StreamLayer` |
| `StreamPipeConfig` | `rust/src/server/stream/pipe.rs`; low-level pipe settings | `StreamPipeBuilder::new(..., limits: StreamLimits, ...)...build() -> StreamPipe`; construct limits with `StreamLimits::new(frame_max_bytes, max_concurrent_streams, max_stream_duration_ms, heartbeat_ms)` |
| `client::rpc::RpcClientBuilder` | `rust/src/client/rpc.rs`; request signer and pinned server key | `RpcClientBuilder::new(base_url, aud, signer, server_key, transport).clock(...).nonce_source(...).response_window(...).try_build() -> Result<Client, ClientError>` |
| `StreamVerifierBuilder` | `rust/src/stream/verifier.rs`; trusted keys and request signature | `StreamVerifierBuilder::new(keys, request_sig)` / `::pinned(kid, key, request_sig)`, options `.window_seconds(...)`, `.frame_max_bytes(...)`, `.stream_idle_ms(...)`, `.consumer(...)`, `.clock(...)`, `.build() -> StreamVerifier` |
| `SenderBuilder` | `rust/src/webhook/http/sender.rs`; required transport/resolver/clock/gate | `SenderBuilder::new(...).allowed_ranges(...).max_body_bytes(...).verification_ttl_ms(...).build() -> Sender` |
| `ReceiverBuilder` | `rust/src/webhook/receiver/config.rs`; defaulted receiver config | `ReceiverBuilder::new().window(...).max_body(...).keys(...).secrets(...).try_build() -> Result<Receiver, WebhookError>` |
| `JackConfigBuilder` | `rust/src/webhook/receiver/config.rs`; defaulted Jack auth config | `JackConfigBuilder::new().audience(...).window(...).callback_urls(...).build() -> JackConfig` |

`StreamVerifierBuilder` and `RpcClientBuilder` are implemented; the three webhook configuration builders are also implemented: `SenderBuilder` constructs `Sender`, `ReceiverBuilder::try_build` validates and constructs `Receiver`, and `JackConfigBuilder` builds Jack authentication settings. Their defaults and constraints are documented with the source API. The former public client/stream configuration records and webhook sender/receiver config construction APIs were replaced in this unpublished crate.

### Implemented builder surface

These are the observed public construction entry points (omitted fields/methods are not implied). Defaults and static/rotating distinctions remain as implemented.

```rust
VerifierBuilder::new(aud, state)
    .nonces(...).audit(...).native_tools(...).window_seconds(...).now(...)
    .with_server_keys(...).with_webhook_keys(...)
    // Linux only:
    .with_durable_nonces(...)
    .try_build() -> Result<Verifier, VerifierConfigError>

HandlerBuilder::new(verifier, server_key)
    .max_body_bytes(...).max_response_bytes(...).with_profile(...).build() -> JackLayer
RotatingHandlerBuilder::new(verifier, response_keys)
    .max_body_bytes(...).max_response_bytes(...).with_profile(...).build() -> JackLayer

StreamLayerBuilder::new(verifier, server_key)       // static
StreamLayerBuilder::rotating(verifier, response_keys) // rotating
    .max_body_bytes(...).max_response_bytes(...).streams(...).with_profile(...)
    .build() -> StreamLayer

RpcClientBuilder::new(base_url, aud, signer, server_key, transport)
    .clock(...).nonce_source(...).response_window(...)
    .try_build() -> Result<Client, ClientError>

// Any MCP method; returns the verified `result` member
Client::call(&self, method: &str, params: Option<&serde_json::Value>)
    -> Result<serde_json::Value, ClientError>

StreamVerifierBuilder::new(keys, request_sig) // or ::pinned(kid, key, request_sig)
    .window_seconds(...).frame_max_bytes(...).stream_idle_ms(...)
    .consumer(...).clock(...).build() -> StreamVerifier

SenderBuilder::new(transport, resolver, clock, gate)
    .allowed_ranges(...).max_body_bytes(...).verification_ttl_ms(...).build() -> Sender
ReceiverBuilder::new()
    .window(...).max_body(...).keys(...).secrets(...).try_build() -> Result<Receiver, WebhookError>
JackConfigBuilder::new()
    .audience(...).window(...).callback_urls(...).build() -> JackConfig
```

`StreamLayerBuilder` has `profile` as an alias for `with_profile`; handler builders expose `with_profile`. The records produced/consumed internally are not public construction surfaces. The old `Verifier::new(config)` and layer/config-record construction APIs were replaced in the unpublished crate. The prior document was server-only; its claimed #301 design sketch was absent, so the signatures and invariants here record the post-implementation target instead.

Task #303 adds construction routes for the six selected non-exhaustive inputs, alongside the existing builder APIs and the mixed constructible output `DurableReceipt`:

| Input | Current construction API |
|---|---|
| `NativeCall` | `NativeCall::new(tool, arguments, caller, kid, ts, now, aud, state)`; `target` starts empty for the handler to set. |
| `NativeResult` | `NativeResult::new(structured)` |
| `NativeOptions` | `NativeOptions::default()` and `.with_random_bytes(...)` |
| `DurableStoreOptions` | `DurableStoreOptions::new(deployment_id, window)` |
| `StreamOptions` | `StreamOptions::default()` and `.with_frame_max_bytes(...)`, `.with_max_concurrent_streams(...)`, `.with_max_stream_duration_ms(...)`, `.with_heartbeat_ms(...)` |
| `StreamLimits` | `StreamLimits::new(frame_max_bytes, max_concurrent_streams, max_stream_duration_ms, heartbeat_ms)` |
| `DurableReceipt` | `DurableReceipt::new(version, deployment, store_generation, owner_generation, intent_id, operation_id, kid, nonce, signature, request_hash, timestamp, retain_until, high_water)` (13 arguments; string arguments accept `Into<String>` where supported; external fixture migrated via constructor). |

## Per-struct construction-site counts

The required acceptance metric counts baseline legacy construction sites at `HEAD`, grouped by exact requested directories. Literal expressions (including aliases, helper pass-through, and `..Default::default()`) count once; default-then-assignment is counted separately where found. Builder calls are enumerated separately and are not equated with legacy construction counts.

| Original legacy struct literal (baseline HEAD, task #300) | `rust/src` | `rust/tests` | `interop/rust` | `tools/consumer/rust` | `tools/mcp-e2e/rust` | `rust/README.md` | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| `server::verify::Config` (including aliases `VerifierConfig`) | 2 | 15 | 4 | 1 | 0 | 1 | 23 |
| `HandlerConfig` | 1 | 14 | 2 | 1 | 0 | 1 | 19 |
| `RotatingHandlerConfig` | 1 | 1 | 1 | 0 | 0 | 1 | 4 |
| `StreamConfig` | 0 | 1 | 1 | 0 | 0 | 0 | 2 |
| `RotatingStreamConfig` | 0 | 0 | 1 | 0 | 0 | 0 | 1 |
| `StreamPipeConfig` | 2 | 0 | 0 | 0 | 0 | 0 | 2 |

### #301 legacy and webhook construction-site counts

`client::rpc::Config` has 21 baseline legacy literals (distribution below). The baseline stream verifier has no public `StreamVerifierConfig`; its private implementation record `VerifierConfig` has one internal literal in `rust/src/stream/verifier.rs`, not an external caller construction site.

Baseline webhook literals, confirmed against read-only `git show HEAD`/`git grep`: `SenderConfig` 7 (6 in `rust/src`, 1 in `interop/rust`); `ReceiverConfig` 2 (both in `rust/src`); `JackConfig` 2 (1 in `rust/tests`, 1 in `interop/rust`). `ReceiverConfig` also has 3 baseline default-then-assignment sites: `rust/tests/parse_fuzz/receiver.rs`, `rust/tests/webhook_vectors/receiver_family/receiver.rs`, and `interop/rust/src/bin/webhook/receiver.rs`. Literals include `..Default::default()` and aliases/helper pass-through where present; assignment-after-Default is tabulated separately. Imports and declarations are not construction sites.

| Original legacy baseline literal / record construction | `rust/src` | `rust/tests` | `interop/rust` | `tools/consumer/rust` | `tools/mcp-e2e/rust` | `rust/README.md` | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| `client::rpc::Config` | 7 | 4 | 1 | 8 | 0 | 1 | 21 |
| private stream verifier `VerifierConfig` implementation literal (not public legacy config) | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| `SenderConfig` literals | 6 | 0 | 1 | 0 | 0 | 0 | 7 |
| `ReceiverConfig` literals | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| `ReceiverConfig` Default then assignments | 0 | 2 | 1 | 0 | 0 | 0 | 3 |
| `JackConfig` literals | 0 | 1 | 1 | 0 | 0 | 0 | 2 |

The #301 RPC literal distribution was checked against baseline `HEAD`: `rust/src` 7 (`client/rpc.rs` 4, `client/profile.rs` 1, `client/modern/flow/tests.rs` 1, `user_key/transfer.rs` 1); `rust/tests` 4 (`client/tools.rs`, `client/url_policy.rs`, `modern/client/flow.rs`, `modern/client/projection.rs`, one each); `interop/rust` 1 (`scenarios.rs`); `tools/consumer/rust` 8 (`client_http.rs` 1, `main.rs` 2, `server_layer.rs` 5); `tools/mcp-e2e/rust` 0; `rust/README.md` 1. Total: 21. `tools/consumer/rust` was read as source only; its generated manifest was not run. Builder constructors are counted separately below and are not equated to legacy literals. RPC validation order remains URL, empty audience, control characters, then pinned key.

| Current direct builder constructor call | `rust/src` | `rust/tests` | `interop/rust` | `tools/consumer/rust` | `tools/mcp-e2e/rust` | `rust/README.md` | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| `VerifierBuilder::new` | 8 | 18 | 6 | 1 | 0 | 1 | 34 |
| `HandlerBuilder::new` | 1 | 15 | 2 | 1 | 0 | 2 | 21 |
| `RotatingHandlerBuilder::new` | 1 | 1 | 1 | 0 | 0 | 0 | 3 |
| `StreamLayerBuilder::new` | 0 | 1 | 1 | 0 | 0 | 0 | 2 |
| `StreamLayerBuilder::rotating` | 0 | 0 | 1 | 0 | 0 | 0 | 1 |
| `StreamPipeBuilder::new` | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| `RpcClientBuilder::new` | 10 | 4 | 1 | 8 | 0 | 1 | 24 |
| `StreamVerifierBuilder::new` / `::pinned` | 18 | 6 | 2 | 0 | 0 | 0 | 26 |
| `SenderBuilder::new` | 7 | 0 | 1 | 0 | 0 | 1 | 9 |
| `ReceiverBuilder::new` | 13 | 2 | 1 | 0 | 0 | 1 | 17 |
| `JackConfigBuilder::new` | 4 | 1 | 1 | 0 | 0 | 1 | 7 |


The current builder constructor totals above already include webhook rows; the baseline literal/default-assignment tables are the migration metric and must not be read as equivalent invocation counts. Webhook counts are direct constructor expressions only (including unit-test calls in `rust/src`); chained helpers are not additional calls. `JackConfigBuilder::new` has 4/1/1/0/0/1 direct calls (total 7). The current `RpcClientBuilder::new` distribution (10/4/1/8/0/1; total 24) is confirmed. `StreamVerifierBuilder::new` / `::pinned` has 18/6/2/0/0/0 direct calls (total 26).

### Linux-gated candidate inventory

- `rust/tests/rotation/server/signing/mod.rs` — Linux-gated harness builds `VerifierBuilder`, `HandlerBuilder`, and `RotatingHandlerBuilder`; no API imports removed, and its children are contained in the listed module tree.
- `rust/tests/durable_restart.rs` — constructs verifiers with `VerifierBuilder::new`; no selected config literals/imports removed; no child modules.
- `rust/tests/durable_nonce_vectors/main.rs` — constructs a verifier and `.with_durable_nonces(...)`; no selected config imports removed; no child modules.
- `rust/src/server/verify/mod.rs` — verifier builder API and Linux-only durable method changed/relevant; no `use super::*` chain from changed webhook modules; children checked: `tests/mod.rs`, `tests/constructor_and_time.rs`, `tests/request_pipeline.rs`, `tests/two_phase.rs`, `tests/enrollment.rs`, `tests/bodies_and_identity.rs`.
- `rust/src/server/verify/tests/mod.rs` and `rust/src/server/verify/tests/constructor_and_time.rs` — Linux-gated verifier helper/test construction; no webhook imports removed; children checked: request pipeline, two phase, enrollment, bodies and identity.
- `rust/src/server/verify/pending.rs` — Linux-gated durable cleanup, verifier context only; no selected construction or imports changed; no children.
- `interop/rust/src/bin/interop_server.rs` — Linux durable verifier setup and `HandlerBuilder`; no webhook imports removed; child module declarations checked.
- `interop/rust/src/bin/stream/server.rs` and `interop/rust/src/bin/stream/mod.rs` — stream layer / verifier constructions and Linux durable declarations; no webhook imports removed; `stream/durable.rs` child checked.
- `interop/rust/src/bin/interop/mod.rs` and `interop/rust/src/bin/interop/rotation_server.rs` — Linux module inclusion and rotating builders; no webhook imports removed; nested module checked.

The webhook builder changes are in `rust/src/webhook/http/sender.rs` and `rust/src/webhook/receiver/config.rs`; exact search of `rust/src/webhook` found no `cfg(target_os = "linux")` or `#![cfg(`. Linux gates enumerated across `rust/tests`, `rust/src`, and `interop/rust` were reviewed for changes and `use super::*` ancestry. No changed Linux-gated webhook source file was found. Unrelated Linux-gated files include `rust/tests/server/key_tool.rs`, `rust/tests/rotation_state_vectors/main.rs`, `rust/tests/rotation/property/server.rs`, `interop/rust/src/bin/interop_client.rs`, and `interop/rust/src/bin/interop/durable.rs`; their gating/child paths do not chain into the changed webhook modules. No build or test check is claimed.

### Historical `#[non_exhaustive]` recommendations (not task #300 scope)

This recommendation inventory is historical for task #300. Task #301 implemented the RPC client and stream-verifier builders, and the three webhook configurations now have builders; output/enum/implementor-trait recommendations remain recommendations. Export/feature completeness remains unverified.

The historical #301 client builder records are implementation summaries. The live construction signatures are in the builder inventory above; the table here remains historical input-policy context.

The following table is historical recommendation inventory, not implementation evidence for task #300.

| Item | Class | Source declaration | Historical decision | Rationale |
|---|---|---|---|---|
| `server::verify::Config` | input | `rust/src/server/verify/mod.rs:144` | Now | Evolution room; accompany with builder/constructor. |
| `HandlerConfig` | input | `rust/src/server/http/mod.rs:108` | Now | Can gain fields; replace literals with builder. |
| `RotatingHandlerConfig` | input | `rust/src/server/http/mod.rs:132` | Now | Same evolution need; keep rotating construction distinct. |
| `StreamConfig` | input | `rust/src/server/http/stream_layer.rs:31` | Now | Stream-layer configuration can grow; builder preserves defaults/profile. |
| `RotatingStreamConfig` | input | `rust/src/server/http/stream_layer.rs:41` | Now | Same, without merging static and rotating profiles. |
| `StreamPipeConfig` | input | `rust/src/server/stream/pipe.rs:37` | Now | Coordinated low-level fields; builder enables evolution. |
| `StreamVerifierBuilder` | input | `rust/src/stream/verifier.rs` | Implemented #301 | Builder preserves defaults/options; no public config record remains. |
| `client::rpc::RpcClientBuilder` | input | `rust/src/client/rpc.rs` | Implemented by #301 | Keeps transport, clock, nonce, window and validation surface evolvable. |
| `SenderConfig` | input, internal legacy config | `rust/src/webhook/http/sender.rs` | Implemented: `SenderBuilder` | Limits/policies remain configurable through builder methods; config record is no longer public. |
| `ReceiverConfig` | input, internal legacy config | `rust/src/webhook/receiver/config.rs` | Implemented: `ReceiverBuilder` | Preserves defaults and validates through `try_build`. |
| `JackConfig` | input | `rust/src/webhook/receiver/config.rs` | Implemented: `JackConfigBuilder` | Preserves `Default` via `new` and builder methods. |
| `NativeCall` | input passed to implementor | `rust/src/server/verify/mod.rs:104` | Now | Downstream-provided call data may need fields; literals should not freeze shape. |
| `NativeResult` | implementor-produced result | `rust/src/server/verify/mod.rs:131` | Now | Result may gain metadata; avoid freezing downstream literal construction. |
| `NativeOptions` | input/config struct | `rust/src/server/native/mod.rs:31` | Now | Public configuration-shaped value; provide construction API if downstream-constructible. |
| `DurableStoreOptions` | input/config struct | `rust/src/server/durable/durable_store.rs:45` | Now | Public configuration-shaped value; provide construction API if downstream-constructible. |
| `StreamOptions` | input/options | `rust/src/server/stream/options.rs:16` | Now | Public stream options may grow; annotation requires non-exhaustive construction policy. |
| `StreamLimits` | input/options | `rust/src/server/stream/options.rs:40` | Now | Public limits may grow; annotation requires non-exhaustive construction policy. |
| `VerifyResult` | SDK output | `rust/src/server/verify/mod.rs:681` | Now | Avoid exhaustive field destructuring; expose accessors. |
| `PendingRequest` | SDK output | `rust/src/server/verify/pending.rs:40` | Now | Issued value may gain state; use methods/accessors. |
| `VerifiedIdentity` | SDK output | `rust/src/server/identity.rs:22` | Now | Returned identity may gain claims; avoid exhaustive destructuring. |
| `HttpResponse` | SDK output | `rust/src/client/transport.rs:70` | Now | Transport result may gain metadata; retain accessors. |
| `ToolCatalog` | SDK output | `rust/src/client/modern/projection.rs:222` | Now | Projection output may gain state; avoid exhaustive destructuring. |
| `DurableReceipt` | SDK output | `rust/src/server/durable/durable_format.rs:76` | Now | Lifecycle receipt may gain fields; protect exhaustive patterns. |
| `DurableAdmissionError` | SDK output | `rust/src/server/durable/durable_store.rs:30` | Now | Admission refusal result may gain metadata; preserve public field reads. |
| `AuditEvent` | SDK output | `rust/src/server/audit.rs:18` | Now | Audit record may gain fields; preserve public field reads and serialization. |
| `TransportRequest` | SDK output | `rust/src/webhook/http/transport.rs:90` | Now | Sender-produced request may evolve; preserve caller reads through public fields. |
| `ConnectTarget` | SDK output | `rust/src/webhook/ssrf/delivery.rs:36` | Now | Validated connection target may gain metadata; preserve public field reads. |
| `Authentication` | matched enum | `rust/src/server/verify/pending.rs:17` | Now | New variants should require wildcard handling. |
| `Profile` | matched enum | `rust/src/server/modern/mod.rs:15` | Now | Variants may evolve; require wildcard matches. |
| `RefusalReason` | matched enum | `rust/src/server/modern/mod.rs:76` | Now | Refusal taxonomy can grow; require wildcard matches. |
| `ModernOutcome` | matched enum | `rust/src/server/modern/mod.rs:211` | Now | Outcome variants can evolve; require wildcard matches. |
| `PipeStop` | matched enum | `rust/src/server/stream/pipe.rs:20` | Now | Stop causes can grow; require wildcard matches. |
| `ClientError` | matched enum | `rust/src/client/error.rs:197` | Now | Failure taxonomy can grow; require wildcard matches. |
| `StreamCode` | matched enum | `rust/src/stream/mod.rs:60` | Now | Result codes can grow; require wildcard matches. |
| `NativeTools` | implementor trait | `rust/src/server/verify/mod.rs:139` | Not applicable / do not add | Trait annotation does not solve method compatibility; add semantically sound defaults or a companion trait. |
| `StateStore` | implementor trait | `rust/src/server/registry/state.rs:174` | Not applicable / do not add | Preserve implementations; use sound default/companion methods. |
| `Transport` | implementor trait | `rust/src/client/transport.rs:203` | Not applicable / do not add | Preserve downstream transports; use defaults/companion methods. |
| `Signer` | implementor trait | `rust/src/client/request_signing/signer.rs:18` | Not applicable / do not add | Preserve signer implementations; avoid new required methods. |
| `ResponseKeys` | implementor trait | `rust/src/server/response_keys.rs:86` | Not applicable / do not add | Preserve custom providers; extend via defaults/companion trait. |
| `AuditSink` | implementor trait | `rust/src/server/audit.rs:41` | Not applicable / do not add | Preserve sinks; use default/companion extension. |
| `HostResolver` | implementor trait | `rust/src/webhook/http/transport.rs:57` | Not applicable / do not add | Implementor contract; use defaults/companion methods. |
| `WebhookTransport` | implementor trait | `rust/src/webhook/http/transport.rs:185` | Not applicable / do not add | Implementor contract; use defaults/companion methods. |
| `EndpointVerifier` | implementor trait | `rust/src/webhook/verification/gate.rs:163` | Not applicable / do not add | Implementor contract; use defaults/companion methods. |
| `DocumentFetcher` | implementor trait | `rust/src/webhook/verification/document.rs:193` | Not applicable / do not add | Implementor contract; use defaults/companion methods. |
| `StreamSigner` | implementor trait | `rust/src/stream/signer.rs:18` | Not applicable / do not add | Implementor contract; use defaults/companion methods. |
| `StreamBody` | implementor trait | `rust/src/client/stream/source.rs:24` | Not applicable / do not add | Implementor contract; use defaults/companion methods. |
| `StreamSource` | implementor trait | `rust/src/client/stream/source.rs:32` | Not applicable / do not add | Implementor contract; use defaults/companion methods. |

- **Historical recommendation only:** external input/config structs outside the six-item builder scope and the output/enum/trait recommendations below are unchanged by #300. `NativeOptions` and `DurableStoreOptions` downstream construction/export reachability remains **UNVERIFIED**. This relevant-item inventory is not an exhaustive export/use-site audit; completeness remains **UNVERIFIED**.


## Task #303 enum and output decisions

The source-level audit covers 70 non-exhaustive structs; 62 are SDK-produced/read-only outputs, while `HttpResponse` and `DurableReceipt` are mixed outputs and consumer-constructible (with constructors), for 64 output items total. The remaining six annotated construction inputs are `NativeCall`, `NativeResult`, `NativeOptions`, `DurableStoreOptions`, `StreamOptions`, and `StreamLimits`.

| Enum | Status | Reason |
|---|---|---|
| `Profile` | Done | Profile taxonomy may evolve; require wildcard matches. |
| `RefusalReason` | Done | Refusal taxonomy may grow. |
| `ModernOutcome` | Done | Outcomes may gain variants. |
| `Authentication` | Done | Authentication methods may evolve. |
| `PipeStop` | Done | Stop causes may grow. |
| `ClientError` | Done | Client failure taxonomy may grow. |
| `StreamCode` | Done | Consumers need not exhaust protocol-listed result codes. |
| `ReplyEra` | Done | Reply-era taxonomy may evolve. |
| `ProjectionError` | Done | Projection failures may grow. |
| `TransportError` | Done | SDK-owned transport errors may evolve despite observed exhaustive downstream matches. |
| `DurableStoreError` | Done | Durable-store failure taxonomy may grow. |
| `VerifierConfigError` | Done | Configuration errors may gain cases. |
| `StreamConsumer` | Done | Consumer outcomes may evolve. |
| `SendAction` | Done | SDK-owned send actions may evolve despite observed exhaustive downstream matches. |
| `FailureKind` | Done | Failure categories may grow. |
| `NonceAdmissionError` | Done | Admission failures may gain cases. |
| `DecodeHeaderValueError` | Done | Header decoding failures may grow. |
| `ChunkRead` | Done | Stream chunk-read outcomes may evolve. |
| `MirrorError` | Done | Mirror failures may grow. |
| `EraAction` | Done | SDK-owned era actions may evolve despite observed exhaustive downstream matches. |
| `EraReason` | Done | SDK-owned era reasons may evolve despite observed exhaustive downstream matches. |
| `AnnotationError` | Done | Annotation failures may grow. |
| `ClientEra` | Done | Client-era taxonomy may evolve. |
| `OpenStreamResult` | Left | Retain exhaustive control over stream-open result handling. |
| `VerificationRoute` | Left | Retain exhaustive handling of route choices. |
| `GateAction` | Left | Retain exhaustive handling of gate actions. |
| `TtlInput` | Left | Retain exhaustive handling of TTL input forms. |
| `LastError` | Left | Retain exhaustive handling of delivery error state. |
| `SenderAction` | Left | Retain exhaustive handling of protocol-required sender distinctions. |
| `Scheme` | Left | Retain exhaustive handling of supported schemes. |
| `Decision` | Left | Retain exhaustive handling of protocol-required decisions (R1.7). |
| `DeliveryDecision` | Left | Retain exhaustive handling of protocol-required delivery decisions (R6.5/R6.8). |
| `CidrFamily` | Left | Retain exhaustive handling of address-family cases. |
| `HostKind` | Left | Retain exhaustive handling of host classifications. |
| `MessageKind` | Left | Retain exhaustive handling of message categories. |
| `FrameKind` | Left | Retain exhaustive handling of stream frame kinds. |
| `NonceDecision` | Left | Retain exhaustive handling of admission outcomes. |
| `SeedKind` | Left | Retain exhaustive handling of seed kinds. |
| `Era` | Left | Retain exhaustive handling of defined eras. |
| `NameSource` | Left | Retain exhaustive handling of name sources. |

The retained exhaustive cases `SenderAction`, `Decision`, and `DeliveryDecision` preserve protocol-required consumer distinctions (R1.7/R6.5/R6.8). `StreamCode` is annotated despite being protocol-listed because consumers need not exhaust its cases. External exhaustive-match evidence supported several additions but was not the sole criterion. `TransportError`, `SendAction`, `EraAction`, and `EraReason` are annotated despite observed exhaustive downstream matches: these SDK-owned evolving taxonomies require downstream wildcard handling.

The output-struct audit records 64 SDK-produced values: 62 read-only outputs and two mixed output/consumer-constructible types (`HttpResponse` and `DurableReceipt`, both with constructors). The table gives an explicit decision and rationale for each item. Consumer-produced values remain exhaustive; caller-authored `DecodedResult`, `Record`, and `Mirrors` are not outputs.

| Item | Decision | Rationale |
|---|---|---|
| `VerifyResult` | Done | Verification result may gain fields; avoid exhaustive destructuring. |
| `PendingRequest` | Done | Issued value may gain state; use methods/accessors. |
| `VerifiedIdentity` | Done | Returned identity may gain claims. |
| `HttpResponse` | Done | Mixed response/output and constructible transport value; constructors remain available while shape can evolve. |
| `ToolCatalog` | Done | Projection output may gain state. |
| `DurableReceipt` | Done | Mixed lifecycle output and constructible value; constructors remain available as fields evolve. |
| `StreamStep` | Done | Verified stream step may gain data. |
| `StreamFailure` | Done | Stream failure output may gain details. |
| `RotationRefreshResult` | Done | Refresh result may gain metadata. |
| `FetchedCard` | Done | Discovery output may gain metadata. |
| `AcceptedKeys` | Done | Key-selection output may gain details. |
| `ReceiverSnapshot` | Done | Receiver state output may evolve. |
| `RouteVerdict` | Done | Routing result may gain context. |
| `AddressClass` | Done | Address classification may gain metadata. |
| `AddressVerdict` | Done | Address-check result may gain context. |
| `SenderDecision` | Done | Sender decision output may gain details. |
| `SendOutcome` | Done | Send result may gain metadata. |
| `TtlGrant` | Done | Granted TTL output may gain fields. |
| `Entry` | Done | Client result may gain fields; its public fields stay readable. |
| `DurableAdmissionError` | Done | Admission refusal result may gain metadata. |
| `AuditEvent` | Done | Audit record may gain fields; public field reads and serialization remain. |
| `TransportRequest` | Done | Sender-produced request may evolve; public field reads remain. |
| `ConnectTarget` | Done | Validated connection target may gain metadata. |
| `DecodedSignature` | Done | Decoded signature output may gain details. |
| `WhoAmIResult` | Done | Identity-query result may gain fields. |
| `EnrollResult` | Done | Enrollment result may gain fields. |
| `KidResult` | Done | Key identifier result may gain fields. |
| `InviteCreateResult` | Done | Invite-creation result may gain fields. |
| `InviteListEntry` | Done | Invite listing output may gain fields. |
| `UsedInviteEntry` | Done | Used-invite listing output may gain fields. |
| `EnrollProof` | Done | Produced by `signing::enroll_proof`; may gain fields. |
| `InviteRevokeResult` | Done | Invite-revocation result may gain fields. |
| `EventCatalog` | Done | Event projection may gain entries or metadata. |
| `ToolEntry` | Done | Tool projection entry may gain fields. |
| `EventTypeEntry` | Done | Event-type projection entry may gain fields. |
| `ExcludedTool` | Done | Exclusion projection may gain context. |
| `Annotation` | Done | Parsed annotation output may gain fields. |
| `EraDetection` | Done | Era-detection result may gain evidence. |
| `ReplyError` | Done | Reply failure output may gain details. |
| `SignedRequest` | Done | Signed request output may gain metadata. |
| `RotationCarrier` | Done | Rotation carrier output may evolve. |
| `RotationPublication` | Done | Publication output may gain state. |
| `PageFraming` | Done | Page-framing output may gain details. |
| `NonceStoreInfo` | Done | Store inspection output may gain metadata. |
| `DurableRecoverySnapshot` | Done | Recovery snapshot may gain state. |
| `StreamHeartbeat` | Done | Heartbeat output may gain metadata. |
| `Refusal` | Done | Refusal result may gain details. |
| `SignedFrame` | Done | Signed frame output may gain fields. |
| `SignedOpen` | Done | Signed-open output may gain fields. |
| `JackFrame` | Done | Parsed frame output may gain fields. |
| `JackAccept` | Done | Parsed accept output may gain fields. |
| `SseEvent` | Done | SSE event output may gain metadata. |
| `ImportedCredential` | Done | Imported credential result may gain details. |
| `WebhookInfo` | Done | Webhook discovery output may gain metadata. |
| `AcceptedCidr` | Done | CIDR acceptance result may gain details. |
| `RejectedCidr` | Done | CIDR rejection result may gain details. |
| `CidrList` | Done | CIDR listing output may gain metadata. |
| `KeyRejection` | Done | Key rejection result may gain context. |
| `DeliveryOutcome` | Done | Delivery result may gain details. |
| `ReceiverSecretView` | Done | Secret view output may gain metadata. |
| `PreparedRequest` | Done | Prepared request output may gain fields. |
| `JackHeader` | Done | Parsed header output may gain metadata. |
| `ParsedHost` | Done | Host parsing result may gain details. |
| `UrlParts` | Done | URL parsing output may gain components. |
| `SubscriptionKey` | Done | Subscription key output may gain metadata. |
| `AllowlistEntry` | Done | Allowlist projection entry may gain details. |
| `EchoVerdict` | Left | Consumer-produced webhook input; retain exhaustive construction. |
| `KeySnapshot` | Left | Consumer-produced key-source input; retain exhaustive construction. |
| `CardResponse` | Left | Consumer-produced card-source response; retain exhaustive construction. |

The output audit yields 62 read-only output structs plus mixed `HttpResponse` and `DurableReceipt` (64 output items total). `EchoVerdict`, `KeySnapshot`, and `CardResponse` remain exhaustive because consumers produce them. Caller-authored `DecodedResult`, `Record`, and `Mirrors` are not output values and are excluded. No constructors or accessors were added by this documentation update.

## Nonce admission design

Volatile `NonceStore` uses a mutex for atomic `(kid, nonce)` check/insert; pair is live through equality (`now <= retain_until`), purge removes only `< now`, replay does not extend retention (`rust/src/server/registry/nonce.rs:36-73`). Verifier checks signature before recording (`rust/src/server/verify/mod.rs:365-394,431-453`). The Linux durable store has explicit lifetime ownership, reserve before dispatch, lease/close/fence, and recovery semantics—not a boolean callback (`rust/src/server/durable/durable_store.rs:695-697,835-905`; `docs/design/restart-replay.md:24-48`; `docs/operations.md:215-225`).

Propose a `nonces` option on `VerifierBuilder` replacing the current `Arc<NonceStore>` field in `server::verify::Config` with `Arc<dyn NonceAdmission>` (new breaking API), plus `fn check_and_record(&self, kid: &str, nonce: &str, now: i64, retain_until: i64) -> Result<NonceDecision, NonceAdmissionError>`, where `NonceDecision::{Recorded, Replay}`. This operation must be atomic check-and-insert. Errors distinguish confirmed no-commit/refusal from unknown commit outcome; only a confirmed `Recorded` authorizes dispatch, replay rejects, and any uncertain outcome fails closed and must not dispatch/retry. Preserve inclusive retention, purge semantics, and no replay extension. Proposed error type is typed and non-exhaustive; exact variants/payload and public names require review. **UNVERIFIED:** precise mapping from volatile/durable failures to verifier wire refusal codes.

Options:

1. **Trait only, memory default (recommend):** adapt `NonceStore`; keep durable profile as the existing explicit Linux implementation with its stronger leases and recovery; cost is an adapter/trait and a clear boundary between semantics. Risk: a simple trait cannot represent all durable transaction/recovery lifecycle; never claim it does.
2. **Trait plus rotation/lease store abstraction:** expose reservation receipts, finish/lease, close and recovery through a richer API. Cost and surface grow substantially; risk of misrepresenting current backend-specific recovery rules. Choose only if application-provided durable backends are explicitly required.
3. **Async trait:** permit async I/O stores; requires async verifier/authentication propagation and runtime-facing changes. Cost touches request pipeline; risk of changing scheduling/dispatch contracts. No async requirement found; prefer synchronous initially.

Current verifier/registry/durable calls are synchronous (`rust/src/server/verify/mod.rs:431-453`; durable reservation `rust/src/server/durable/durable_store.rs:888-905`). A synchronous database adapter can block a request executor/thread and needs bounded latency/appropriate integration; async is not free. Linux durable implementation stays opt-in and retains owner exclusion, commit acknowledgment, leases and recovery; it must not be flattened to `NonceAdmission`'s simple boolean-like decision. Default remains in-memory. Footguns: don't record before signature; don't dispatch after failure/unknown outcome; don't renew expiry on replay; don't evict live entries; don't silently recover corrupt/missing/unsafe state as empty; don't imply cluster safety from a mutex.

Go already has an admission abstraction and durable reserve seam (`server/verify.go:90-101`; `server/internal/verify/admission.go:34-77`); TS has synchronous `checkAndRecord` (`ts/src/server/registry/nonce.ts:18`) and a distinct durable admission (`ts/src/server/durable/admission.ts:124`). Recommend semantic parity (atomic admission, retention, fail-closed) but **not** force Rust to mirror Go/TS signatures or storage formats; Rust's richer durable receipt/lease lifecycle needs its own seam. Whether cross-SDK abstraction parity is desired: owner decision.

## Historical verifier error discussion

The source-defined verifier error is unchanged by task #300; this section records prior review context only.

```rust
#[non_exhaustive]
#[derive(Debug)]
pub enum VerifierConfigError {
    EmptyAudience,
    AudienceControlCharacter,
    InvalidWindow,
}
impl std::fmt::Display for VerifierConfigError { /* hand-written stable messages */ }
impl std::error::Error for VerifierConfigError {}
impl Verifier { pub fn new(config: Config) -> Result<Self, VerifierConfigError>; }
```

This section's verifier API examples are historical and superseded by task #300's builder constructor. Error-contract recommendations here are not additional task #300 changes.

## Invariants

This change documents the Rust API-shape recommendations and the completed #300/#301/#303 work. Task #303's selected output annotations are listed above; it does not change wire bytes or protocol behavior. Preserve the existing defaults and zero conventions, including body/response limit zero => 1 MiB and verifier window zero => default. No runtime or fixture checks are claimed here.

## Historical recommendation and review-plan context

The active construction recommendation for task #300 is complete; task #301 and webhook builder migrations are reflected above. Task #303 completed its enum/output audit and selected annotations, recorded above. Other historical recommendation items listed here are not implied to have been implemented by #300/#301.

| Order/task | Files to review/change if approved | Context (historical unless task #300 noted) |
|---|---|---|
| 1. Confirm API/export and counts | `rust/src/**`, `rust/tests/**`, `interop/rust/**`, `tools/consumer/rust/**`, `tools/mcp-e2e/rust/**`, `rust/README.md` | Independently spot-check counts and export coverage; external consumers are unknown. |
| 2. Builder shape (#283 after #286) | The six selected server-side declarations and their call sites | Task #300 implements Option B for `server::verify::Config`, `HandlerConfig`, `RotatingHandlerConfig`, `StreamConfig`, `RotatingStreamConfig`, and `StreamPipeConfig`. The former public configuration-record construction APIs are replaced in this unpublished crate; any equivalent internal records are private. Static and rotating forms remain distinct. |
| 3. Non-exhaustive policy | Public enum/output declarations and selected inputs | Historical recommendations apply per item in the inventory; task #303 applies the selected enum/output annotations and input construction routes listed above. |
| 4. Nonce abstraction (#286 first) | `rust/src/server/verify/mod.rs`, `rust/src/server/registry/nonce.rs`, `rust/src/server/durable/**` | **Historical recommendations / owner questions:** implement atomic admission trait only, leaving rotation/lease stores and durable lifecycle separate (recommend), or include rotation stores/leases in the new abstraction? |
| 5. Execution model/parity | Same Rust nonce files; compare `server/internal/verify/admission.go`, `ts/src/server/**` | **Historical recommendations / owner questions:** synchronous (recommend for the current pipeline) or async? Separately, mirror Go/TS APIs/signatures or match semantics only (recommend)? |
| 6. Error contract | `rust/src/server/verify/mod.rs`, `rust/Cargo.toml` only if dependency proposed | Historical proposal to approve typed variants and hand-written `Display`/`Error`; `thiserror` requires owner approval. |
| 7. Acceptance after implementation | Rust tests, interop/consumer suites, cross-language fixtures, release CI | #286 precedes #283 per task direction; RC re-runs each applicable suite and approved layout lint. Exact RC matrix **UNVERIFIED**. |

## Task #303 completion record

Task #303 completed its 40-enum audit: 23 are annotated and 17 intentionally remain exhaustive, with per-item decisions above. It records 64 SDK-produced output items (62 read-only and two mixed output/consumer-constructible), while preserving exhaustive `EchoVerdict`, `KeySnapshot`, and `CardResponse`; the six selected annotated inputs retain construction routes listed above. Public export/feature completeness remains **UNVERIFIED**. No wire-format, signature-byte, fixture, or protocol behavior changes are claimed. No build, test, package, generator, or check was run for this documentation correction.

## Unverified items

- Export coverage, exact builder names, constructor validation beyond observed verifier behavior, and public error payload details require approval.
- Durable trait-to-wire refusal mapping, async demand, owner preference for Go/TS API/signature parity, and choice of which enums receive `#[non_exhaustive]` are **UNVERIFIED**.
- #286/#283 ordering and overlap are task-provided, not independently checked; exact RC matrix is **UNVERIFIED**.
- Representative output/enum annotation choices and implementor-trait non-annotation decisions are tabulated per item above; export coverage and owner approval remain open.
