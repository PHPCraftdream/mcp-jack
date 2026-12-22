# Third-party implementor conformance kit (design)

Status: design draft, and this document remains the design source; the Go phase-1 kit package (`conformance/`) and its internal test-only self-check suite are implemented as of #343, and its self-checks run in the SDK CI. The Rust (#344), TypeScript (#345), and docs (#346) kits remain pending. It settles the scope and contract for the follow-up tasks #343 (Go), #344 (Rust), #345 (TS), #346 (docs). Every source claim cites repo-relative `file:line` read on 2026-11-30; anything not read is marked UNVERIFIED. Section 11 lists the points that review found still open in the sketches; each SDK task resolves its own points when it compiles the sketch against the real code, and the owner questions in section 10 decide the scope.

Relationship to `docs/cross-language-conformance.md`: that document audits wire-level protocol behavior (signing bytes, header grammar, verify order, error precedence) proven by shared fixtures and the interop matrix. This kit is a different thing: a black-box test kit that a *third-party implementor of the SDK extension slots* (state stores, nonce admission, signers, response-key providers, audit sinks) runs against their own implementation. It does not duplicate any wire check; clause IDs here are disjoint from wire-fixture case IDs.

## 1. Inventory of consumer-implementable extension slots

Legend: **Public-iface** = an external consumer can implement the contract today through only public API. **SDK-only** = implementable only inside the SDK module (types private or concrete). "Wiring" = where the consumer hands the implementation to the SDK.

### 1.1 Go (`github.com/PHPCraftdream/mcp-jack`)

Column key: **Contract location** = the declaration site and where the contract text lives; **Wiring** = where the consumer hands the implementation to the SDK.

| Slot | Contract location (declaration + contract text) | Wiring | Status |
|---|---|---|---|
| `StateStore` (registry/invite) | `server/internal/state/state.go:160` interface; public alias `server/stores_native.go:104` | `Config.State` (`server/internal/verify/verify.go:118`) | Public-iface. All signature types (`StateView`, `StateEdit`, `StateUpdate`, `RegistryEntry`, `InviteRecord`) are public aliases (`server/stores_native.go:80-104`) |
| `AdmissionStateStore` (durable-profile gate) | `server/internal/state/admission.go:6`; alias `server/verify.go:81` | same `Config.State`; the verifier type-asserts `v.cfg.State.(AdmissionStateStore)` (`server/internal/verify/admission.go:179`) | Public-iface. A custom durable-profile store must also implement `WithAdmission`. Type alias of a private package, but interface literal works |
| **Volatile `NonceStore` (reference store, not a slot)** | **Concrete struct** `server/internal/nonce/nonce.go:9`; public alias `server/stores_native.go:69`; contract text in the struct doc (`nonce.go:7-25`) | `Config.Nonces *nonceimpl.NonceStore` (`server/internal/verify/verify.go:120`) | **Not replaceable.** `Config.Nonces` is a pointer to the concrete internal-package struct, not an interface. A consumer cannot supply an alternative volatile nonce store through `Config` without an SDK change. This is a current gap (see §10 findings). The kit tests the reference behavior, not a plug-in seam — the volatile Go lane takes adapter/function-based runner input wrapping the concrete store and is **explicitly not third-party plugin conformance** (§4.1) |
| `DurableNonceStore` | interface `server/internal/verify/admission.go:76` (`Reserve`, `Fence`); alias `server/verify.go:97` | `Config.DurableNonces` (`verify.go:122`) | Public-iface. Signature types `NonceAdmission` (`admission.go:36`), `NonceReceipt` (`admission.go:48`), `NonceLease` (`admission.go:66`) are all public aliases (`server/verify.go:89-98`). **This is the durable third-party slot**: the kit's Go durable factory constructor (`NewDurableNonceStore`, §4.1) hands a `server.DurableNonceStore` to the kit, with an optional per-backend reopen hook for the same durable backend (NA-8/9) |
| `AuditSink` | `server/internal/audit/audit.go:29` (`Record(AuditEvent) error`); alias `server/stores_native.go:37` | `Config.Audit` (`verify.go:124`), optional | Public-iface. `AuditEvent` public alias (`stores_native.go:31`) |
| `ResponseSigner` / `ResponseKeyProvider` | `server/internal/transport/response.go:22` and `:54`; public aliases `server/middleware.go:51` and `:60` | response-signing profile wiring in the HTTP middleware (Go `ResponseKeyProvider` selected explicitly; `ResponseKeyAuthorization` at `response.go:37`) | Public-iface; `ResponseKeyRequest`/`ResponseKeyAuthorization` public (`response.go:28,37`) |
| `client.Signer` | `client/transport.go:399` (`Sign`, `PublicKey`, `KID`) | primary consumer seam: `client.Config.Signer` (`client/rpc.go:115`; NewClient wraps it into the signing transport, `rpc.go:324`). `Transport.Signer` (`client/transport.go:116`) is set by the SDK from that config, and `WithRequestSigner` (`client/transport.go:83-90`) is a per-request override used internally by enrollment/rotation flows — a context-key plumbing function, not the config seam; do not cite `transport.go:83-90` as the wiring site | Public-iface |
| `client.NonceSource` (callback type, census only) | `client/transport.go:461` (`type NonceSource func() ([]byte, error)` — 16 nonce bytes per request) | `client.Config.Nonce` (`client/rpc.go:148`) and `Transport.Nonce` (`client/transport.go:122`); nil ⇒ `RandomNonce` | Public-iface; **out of kit scope** (request-nonce generation is wire behavior, interop territory). Listed here as an inventory gap closure: it is a genuine consumer-implementable callback, not just a trait |
| `server.Identity` (NOT a slot) | interface `server/internal/verify/identity.go:11`; public alias `server/middleware.go:26` | none — the SDK constructs it and returns it in verify results (`server/internal/verify/verify.go:255`) | **SDK-produced, read-only.** `Identity` appears in consumer-visible results but consumers do not implement it; it is deliberately not inventoried as an implementor slot |
| `client/internal/stream` `Signer` | `client/internal/stream/stream.go:38` — under `internal/` | stream profile | **SDK-only** (internal); out of scope |
| `rotationclient.ClientTrustState` | `client/rotation/trust_state.go:47` (4 methods); reference impl `*durable.TrustStore` (`durable/internal/rotationstore/trust.go:337`, alias `durable/store.go:647`) | rotation client controller constructor | Public-iface (package `client/rotation`, importable) |
| `userkey.Signer` | `userkey/key.go:28` (same shape as `client.Signer` minus `KID`? no — identical 3-method shape) | userkey APIs | Public-iface |
| `rotation.Signer` | `rotation/record.go:161` (2 methods: `PublicKey`, `Sign`; contract doc `record.go:160`) | `rotation.CreateRecord` (`record.go:169`) | Public-iface |
| `NativeTools` | `server/internal/verify/verify.go:108`; alias `server/verify.go:43` | `Config.Native` / `ServerKeys` / `WebhookKeys` (`verify.go:126-130`) | Public-iface, but **out of scope** for the kit: covered by spec 03 fixtures and interop, not a storage/policy slot |
| Transport / HTTP adapters | `client/transport.go`, `server/middleware.go` | — | SDK-only; out of scope (wire checks live in the interop matrix) |
| Webhook receiver/verifier (census, out of scope) | the webhook *interfaces* live under `webhook/internal/…` (e.g. `EnqueueFunc` is declared `webhook/internal/receiver/receiver.go:45`, with only a public type alias `webhook/receiver.go:31`; `ReceiverConfig`, `Gate` and friends are likewise aliases of internal types, `webhook/receiver.go:18-49`, `webhook/verifier.go:9-33`) | `ReceiverConfig` fields such as `Enqueue` (`webhook/internal/receiver/receiver.go:58`) | **SDK-only — not public slots.** Most top-level `webhook/` names are aliases of `internal` types, so consumers pass function values like `EnqueueFunc` as configuration callbacks into an SDK-internal subsystem rather than advertised extension slots. **Exception:** `KeySource` (`webhook/discovery.go:24`) is a public type alias of the externally implementable `card.Source` interface (`webhook/internal/card/jwk.go:98`, single method `KeySet() KeySet`), following the same alias pattern as `AdmissionStateStore`; it is a **public-iface** name for the key-supply contract and, like the rest of the webhook surface, **out of scope** for the kit. The other exported webhook types/callbacks are also aliases of `internal` declarations; their individual signatures were not assessed one by one in this sweep and remain inventoried, not contract-verified. Not counted as kit slots |

### 1.2 Rust (`mcp_jack`)

| Slot | Contract location (declaration + contract text) | Wiring | Status |
|---|---|---|---|
| `StateStore` trait | `rust/src/server/registry/state.rs:174` (`view`, `lookup`, `lookup_invite`, `update(&self, &mut dyn FnMut...)`) | `VerifierBuilder::new(aud, Arc<dyn StateStore>)` (`rust/src/server/verify/mod.rs:258` struct, `:270` constructor; builder setters `::nonces` `:287`, `::audit` `:292`) | Public-iface; dyn-compatible, `JackError` callback errors |
| `NonceAdmission` trait | `rust/src/server/registry/nonce.rs:52` (`admit_nonce(kid, nonce, now, retain_until) -> Result<NonceDecision, NonceAdmissionError>`; contract doc `nonce.rs:40-51`) | `VerifierBuilder::nonces(Arc<dyn NonceAdmission>)` (`verify/mod.rs:287`) | Public-iface. The trait is the **volatile lane** only: it has **no `purge` method** — `purge` exists only on the concrete `NonceStore` (`nonce.rs:119`), so NA-10's purge clause cannot run against the trait (see §2.2 note). It also has **no reopen/persistence capability**, so NA-8/9 can never be claimed against a volatile `NonceAdmission` implementation (§4.5). (Go has no volatile equivalent trait — divergence noted above) |
| `AuditSink` trait | `rust/src/server/audit.rs:42` (`record(&self, AuditEvent) -> Result<(), JackError>`) | `VerifierBuilder::audit(Option<Arc<dyn AuditSink>>)` (`verify/mod.rs:292`) | Public-iface |
| `ResponseSigner` / `ResponseKeys` traits | `rust/src/server/response_keys.rs:14` and `:86` (`authorize_response`, optional `successor_activation`) | HTTP response-signing profile | Public-iface; `ResponseKeyRequest`/`ResponseKeyAuthorization`/`FinalGate`/`Release`/`ReleaseGuard` public (`response_keys.rs:24-64`) |
| client `Signer` trait | `rust/src/client/request_signing/signer.rs:18` | client | Public-iface |
| client `Clock` / `NonceSource` (callback aliases, census only) | `rust/src/client/transport.rs:45` (`pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>`) and `:50` (`NonceSource = Arc<dyn Fn() -> Result<Vec<u8>, ClientError> …>`) | `ClientBuilder::nonce_source` (`rust/src/client/rpc.rs:54`); clock analogously on the builder/config | Public-iface; **out of kit scope** (request signing inputs are wire behavior). Inventoried here as consumer-implementable callbacks distinct from the trait rows above |
| verifier `Clock` (callback alias, census only) | `rust/src/server/verify/mod.rs:100` | verifier builder clock injection (§1.4) | Public-iface; kit precondition, not a clause target |
| Other public implementor traits (out of scope for the kit) | `NativeTools` `rust/src/server/verify/mod.rs:177`; `WebhookTransport` `rust/src/webhook/http/transport.rs:187`; `HostResolver` `:57`; `ChallengeSender`/`EndpointVerifier` `rust/src/webhook/verification/gate.rs:154,163`; `DocumentFetcher` `rust/src/webhook/verification/document.rs:193`; `ServerKey` `rust/src/webhook/signatures.rs:311`; `CardTransport` `rust/src/webhook/card/source.rs:73`; `KeySource` `rust/src/webhook/card/keys.rs:44`; `Clock` `rust/src/webhook/http/sender.rs:283`; `StreamSigner` `rust/src/stream/signer.rs:17`; `Transport` `rust/src/client/transport.rs:217`; `StreamSource`/`StreamBody` `rust/src/client/stream/source.rs:25,33`; `ModernExchange` `rust/src/client/modern/resync.rs:38` | various | Public, out of scope (transport/webhook/stream; wire behavior is interop territory) |
| Durable nonce store (reference store, not a slot) | **Concrete generic struct** `DurableNonceStore<C>` `rust/src/server/durable/durable_store.rs:628`; concrete alias `SharedDurableNonceStore`; config field `durable: Option<Arc<SharedDurableNonceStore>>` `rust/src/server/verify/mod.rs:239` | `VerifierBuilder::with_durable_nonces(Arc<SharedDurableNonceStore>)` (`mod.rs:332`) | **Not pluggable — reference-only.** The wiring takes the concrete `Arc<SharedDurableNonceStore>`, not a trait, so a Rust consumer cannot supply an alternative durable backend. Contrast Go `DurableNonceStore` interface and TS `DurableAdmission` interface. Kit tests it as a reference implementation (reopen semantics), never as an implementor slot (gap G-2): the kit's Rust durable lane is a **public reference conformance runner over the actual concrete `SharedDurableNonceStore` type, run in SDK CI only**; no third party may implement a durable slot or return one as `dyn NonceAdmission` (§4.2) |

All traits named above are `pub` and reachable from the crate root re-exports (`rust/src/server/mod.rs:17` re-exports the durable modules; trait visibility OBSERVED at the cited paths). Whether every trait is re-exported flat from `lib.rs` was not exhaustively checked — UNVERIFIED for flat re-export completeness.

### 1.3 TypeScript (`mcp-jack`)

| Slot | Contract location (declaration + contract text) | Wiring | Status |
|---|---|---|---|
| `StateStore` interface | `ts/src/server/registry/state.ts:90` (`view`, `lookup`, `lookupInvite`, `update(fn: (edit) => void): void` — throws on failure, no error return) | `VerifierConfig.state` (`ts/src/server/verify.ts:239`) | Public-iface; `StateView`, `StateEdit`, `RegistryEntry`, `InviteRecord` exported from the same module |
| Volatile `NonceStore` (reference store, not a slot) | **Concrete class** `ts/src/server/registry/nonce.ts:7` (`checkAndRecord`, `purge`; contract doc `nonce.ts:2-16`) | `VerifierConfig.nonces?: NonceStore` (`verify.ts:240` — typed as the concrete class, not an interface) | **Not replaceable — reference-only.** `VerifierConfig.nonces` is the concrete class, so a TS consumer cannot supply an alternative volatile store. Same gap shape as Go (G-1). The kit tests reference behavior through the public methods only |
| `DurableAdmission` interface | `ts/src/server/durable/admission.ts:50` (`reserveForVerify(DurableAdmissionRequest) -> DurableAdmissionOutcome`) | `VerifierConfig.durable?: DurableAdmission` (`verify.ts:249`) | Public-iface (the TS analog of Go `DurableNonceStore`). **But the concrete `DurableNonceStore` class** (`ts/src/server/durable/store.ts:207`, `static open` `:264`**) is reference-only** — it is not itself a plug-in seam; the seam is the `DurableAdmission` interface, and the SDK adapter (`admission.ts:116-127`) binds the concrete store. A third party may implement `DurableAdmission`; they may not subclass/replace `DurableNonceStore` as an SDK type |
| `AuditSink` interface | `ts/src/server/audit.ts:26` (`record(event): void` — throws instead of returning an error) | `VerifierConfig.audit` (`verify.ts:251`) | Public-iface |
| `RotationTrustStore` / `RotationController` (rotation client trust storage) | **Concrete classes** `ts/src/rotation/trust-store/store.ts:27` and `controller.ts:72`; exported at `ts/src/rotation/index.ts:9` (`export { RotationTrustStore } …`, with `RotationStoreOptions` type at `:10`) and `:11` (`export { RotationController, RotationRefreshCommittedError } …`, types at `:12`) | controller constructor takes the concrete store | **No consumer-implementable trust-state interface** — unlike Go's `ClientTrustState` interface, TS ships only concrete reference classes. Out of scope as an implementor slot; see G-5 |
| `ResponseKeyProvider` interface | `ts/src/server/http/fetch.ts:30` | fetch adapter `rotationKeys` (`fetch.ts:57`) | Public-iface |
| client `Signer` interface | `ts/src/client/signing/signer.ts:10` (`sign` returns `Uint8Array`, throws on failure) | client | Public-iface |
| `RotationSigner` | `ts/src/rotation/wire/sign.ts:10` — `export type RotationSigner = Pick<Signer, "publicKey" | "sign">` (public key + signing capability only, no private export); re-exported from the package index via `export * from "./wire/record.js"`-style wildcard `ts/src/rotation/index.ts:4` (`./wire/sign.js`) | rotation server provider: consumer `RotationServerKey` callbacks are pinned into `PinnedRotationSigner` (`ts/src/rotation/server/provider.ts:38`, `pin` at `:68`), consumed by `RotationServerProvider` (`provider.ts:87` area) | Public-iface; **out of kit scope** as such (rotation wire signing is interop territory) but inventoried here because it is the TS counterpart of Go `rotation.Signer` (2-method shape, no KID — see §2.4) |
| client `Clock` / `NonceSource` (callback types, census only) | `ts/src/client/signing/auth.ts:11` (`Clock = () => number`) and `:14` (`NonceSource = () => Uint8Array | Promise<Uint8Array>`) | `ClientConfig.clock` / `nonceSource` (`ts/src/client/rpc.ts:34-35`); transport options `clock` / `nonceSource` (`ts/src/client/transport/transport.ts:68,70`) | Public-iface; **out of kit scope** (wire). Inventoried to close the census gap: these are genuine consumer-injectable callbacks |
| `SigningFetch` (callback type, census only) | `ts/src/client/transport/transport.ts:102` (`export type SigningFetch`) | `ClientConfig` fetch plumbing (`ts/src/client/rpc.ts:100,136`, `createSigningFetch`) | Public-iface; **out of kit scope** (transport). Listed because it is a consumer-supplied function hook, not a trait |
| `NativeTools` / `serverKeys` / `webhookKey` callbacks | `VerifierConfig` `verify.ts:253-264` | — | Public, out of scope |
| TS webhook implementor callbacks (census, out of scope) | `VerificationTransport` interface (`ts/src/webhook/verification/routes.ts:163`, `request(url, HardenedRequest) -> Promise<HardenedOutcome>`); `ChallengeSigner` callback type (`routes.ts:150`); `HardenedDialer` callback type (`ts/src/webhook/ssrf/client.ts:59`); `WebhookResolver` interface (`client.ts:17`); `EnqueueDelivered` callback type (`ts/src/webhook/receiver/core.ts:79`) | plumb through `HardenedTransportOptions` (`client.ts:64-75`: `resolver?`, `dialer?`), verification/receiver config | Public-iface; **out of scope** (webhook wire behavior is interop territory). These are genuine consumer-injectable implementor slots, correcting the earlier claim that no dialer/transport equivalent to Rust's `WebhookTransport`/`KeySource` exists |
| TS webhook DTO/result types (not implementor slots) | `ServerCardKeys` (`ts/src/webhook/card/source.ts:23`), `DocumentFetchOutcome` (`routes.ts:156`), `ReceiverDocFetch` (`ts/src/webhook/verification/document.ts:46`), `HardenedRequest`/`HardenedResponse`/`HardenedOutcome` | result/config shapes | **DTOs, not slots** — data shapes consumed/produced by the SDK, not contracts a third party implements |
| TS webhook concrete key classes | `ServerCardKeySource` concrete class (`ts/src/webhook/card/source.ts:34`) | card key surface | Concrete reference class, not a plug-in seam; out of scope |
| Everything else (transport, stream) | `ts/src/…` | — | Out of scope. Private/internal stream and cutoff interfaces, where they exist, are SDK-only and are deliberately NOT listed as public names

`VerifierConfig` exact types confirmed (`ts/src/server/verify.ts:237-273`): `aud: string` (required), `state: StateStore` (required), `nonces?: NonceStore`, `durable?: DurableAdmission` (exactly one of `nonces`/`durable`, enforced `verify.ts:344-346`), `audit?`, `native?`, `serverKeys?`, `webhookKey?`, `window?: number` (0 or 1..120), `now: () => number` **required** (`verify.ts:272`).

### 1.4 Clock injection (kit precondition)

- Go: `Config.Now func() int64`, nil ⇒ wall clock (`server/internal/verify/verify.go:133-137`); durable profile also takes `Options.Now` (`durable/store.go:50`, defaults to wall clock `durable/store.go:73-75`).
- Rust: verifier clock injectable, default `system_clock()` (`rust/src/server/verify/mod.rs:98,187,307`); durable store takes its own clock (`DurableNonceStore<C: FnMut() -> i64>`, `durable_store.rs:628`).
- TS: `now` is **required** (`verify.ts:268-272`); the verifier never reads the wall clock; durable admission takes `now` in `DurableNonceAdmissionOptions` (`admission.ts:55-58`).

## 2. Black-box clause catalog

Contract sources: `spec/01-authentication.md` §4 (nonce rules, lines 79-90), the reference model (`spec/tools/reference-verifier.mjs:730-734`), the generated request-vector cases (`spec/tools/gen/requests.mjs:45,90-92`, published in `spec/fixtures/request-vectors.json`, listed in `spec/tests/CASES.md:27,62-64`), the Go/Rust/TS implementations cited in §1, and the candidate durable model (`spec/tools/candidate/model/durable-nonce-model.mjs`, scenarios in `spec/tests/candidate/CASES.md:33-54`). Clause IDs are language-neutral; the same ID means the same assertion in every SDK. Severity tags: **M** mandatory (all profiles), **P** persistent-profile only (store selected for durability; ordinary reopen tests only — no power-loss claim), **C** concurrency (must hold under concurrent calls). A clause applies to the durable profile only when tagged P; everything else applies to the volatile profile.

### 2.1 StateStore (phase 1, family `SS`)

Surface per language: Go `(StateStore interface, *jack.Error)`, Rust `(dyn StateStore, Result<_, JackError>)`, TS `(StateStore, throws)`. Return/error expectation is given as the observable outcome; per-language translation is listed where it differs.

| ID | Sev | Clause (observable expectation) | Evidence |
|---|---|---|---|
| SS-1 | M | A fresh factory yields an empty store: `View()` returns zero keys and zero invites; sorted. | `server/internal/state/state.go:198-206` (View deep copy, sorted); `rust/src/server/registry/state.rs:210-216`; `ts/src/server/registry/state.ts:146-149` |
| SS-2 | M | `Lookup(kid)` of an unknown kid returns "absent" — Go `(RegistryEntry{}, false)`, Rust `None`, TS `undefined` — and never a panic/throw. | Go `state.go:209-213`; Rust `state.rs:220-222`; TS `state.ts:92-93` |
| SS-3 | M | `Lookup` returns a copy: mutating the returned `RegistryEntry` (e.g. `Name`) does not change a subsequent `Lookup` result. | Go doc `state.go:162-164` ("returns a copy"); clone semantics in all three |
| SS-4 | M | `LookupInvite(inviteID)` of an unknown id returns absent (same per-language shapes as SS-2); read-only, never consumes the invite. | Go `state.go:166-168`; Rust `state.rs:181-183`; TS `state.ts:94-95` |
| SS-5 | M | A successful `Update` is visible afterwards: an edit adding one key yields exactly one key via `Lookup` and `View`, sorted by kid. | `state.go:154-170`; `state.rs:184-189`; `state.ts:96-97` |
| SS-6 | M | A failing `Update` (callback returns error / throws) rolls back atomically: the store is byte-for-byte logically unchanged afterwards, and the error propagates (Go: returned unchanged; Rust: `Err(JackError)` returned; TS: thrown unchanged). | Go rollback doc `stores_native.go:106-110`, `state.go:172-175`; Rust `state.rs:184-189`; TS `state.ts:96` |
| SS-7 | M | `View()` returns a deep copy: mutating the returned view does not affect the store. | `stores_native.go:88-91`; `state.rs:175-176` |
| SS-8 | C | Concurrent `Update` calls serialize (Go and Rust only): with N concurrent updates each appending a distinct key, the final store holds all N keys and no update is lost. **TS is N/A for this clause**: its `StateStore.update` is synchronous and JS execution is single-threaded (`ts/src/server/registry/state.ts:89-98,278-307`), so overlapping calls cannot occur; TS asserts the synchronous atomic update through SS-5/SS-6 instead and makes no overlapping-call concurrency claim. | Go: update under mutex (`state.go:172-175`); Rust: `&self` + internal Mutex (`state.rs:171-173`); TS `state.ts:89-98,278-307` (synchronous `update`, single-threaded — N/A) |
| SS-9 | M | `Update` callbacks observe a consistent snapshot: a callback never observes a half-applied edit (it sees either pre- or post-state, never mixed). TS applicability note: `StateStore.update` is synchronous and JS execution is single-threaded (`ts/src/server/registry/state.ts:89-98,278-307`), so TS asserts this snapshot property sequentially via SS-5/SS-6 and makes no overlapping-call claim; the race-sensitive concurrent claim is SS-8, Go/Rust only. | Copy-commit semantics documented at `server/stores_native.go:106-110` (update runs on a deep copy under the mutex and is swapped in only on success); `rust/src/server/registry/state.rs:184-186` |
| SS-10 | P | Persistent store: using the state-store reopen hook (§4.4.3), after closing and reopening the store at the same path, all keys/invites committed before close are present; committed-but-uncommitted-at-close content guarantees are NOT asserted (see gaps G-3). | Go `FileState` atomic write doc `stores_native.go:124-128`; Rust/TS file stores `rust/src/server/registry/state_file.rs` (UNVERIFIED line), `ts/src/server/registry/state-file.ts:316-317` |
| SS-12 | M | Update does not call back into the store and the callback runs exactly once per successful `Update`. | `state.go:154-156` ("must not call back into the store and must not block") |

**Retired ID — SS-11** (missing/corrupt state-file open errors): SS-11 is retired from the kit and reserved, never reused. The reason is narrow: the *implementor slot* is a ready `StateStore` with no open-at-path method, so the kit has no seam through which a third-party implementor could be driven into a missing/corrupt open. The SDK's own file backends do expose open, and their file-backend tests cover missing/corrupt open behavior directly; absence of the file returning an empty store is a separate observed behavior, not a clause here.

### 2.2 Nonce admission (phase 1, family `NA`)

The kit drives the admission primitive directly (not through the whole verifier), because the spec-visible surface is the pair check. **Lanes per language:**

- **Go volatile** — no pluggable volatile seam exists (G-1): the kit drives the concrete `*server.NonceStore.CheckAndRecord` (`nonce.go:26` — signature `CheckAndRecord(kid, nonce string, now, retainUntil int64) bool`; the nonce is a Go `string`, never a byte slice) as **reference behavior** through an adapter/function-based runner input (§4.1). This lane is explicitly **not third-party plugin conformance** and a Go SDK reference volatile store is not asserted to conform to any implementor kit, because there is no implementor seam to conform to.
- **Go durable** — the public `DurableNonceStore.Reserve` seam (`admission.go:76`): a genuine third-party slot with a factory constructor and optional reopen (§4.1).
- **Rust volatile** — the public `NonceAdmission::admit_nonce` trait (`nonce.rs:52-59` — `kid: &str, nonce: &str, now: i64, retain_until: i64`; the nonce is an `&str`, never a byte slice), a genuine implementor slot for volatile admission.
- **Rust durable** — the concrete `SharedDurableNonceStore` (G-2, non-pluggable): a reference conformance runner over the actual concrete type, run in SDK CI only (§4.2).
- **TS volatile** — concrete `NonceStore.checkAndRecord` (`nonce.ts:18` — signature `checkAndRecord(kid: string, nonce: string, now: number, retainUntil: number): boolean`; the nonce is a `string`, never a `Uint8Array`) as reference behavior through the runner input of §4.3 (G-1, no volatile slot).
- **TS durable** — the `DurableAdmission.reserveForVerify` interface (`admission.ts:50`): a genuine third-party slot with a factory constructor and optional reopen (§4.3).

Spec-visible behavior comes from `spec/01-authentication.md:79,85-90` and `spec/tests/CASES.md:62-64`.

#### nonce parameter type (all languages)

Every nonce admission sketch and description in this document uses the nonce parameter exactly as the cited source declares it: Go `string` (`nonce.go:26`), TS `string` (`nonce.ts:18`), Rust `&str` (`nonce.rs:52-59`). No kit sketch passes a nonce as `[]byte`/`Uint8Array`/`Vec<u8>`; byte-typed nonce values exist only in the client request-nonce census rows of §1, which are out of kit scope (wire behavior).

| ID | Sev | Clause | Evidence |
|---|---|---|---|
| NA-1 | M | First use of a `(kid, nonce)` pair at `now` with `retainUntil = now + W` records fresh: success polarity is Go/Rust/TS volatile `false` ("not a replay") / `Recorded` / `false`; durable profile: accepted result with `nonceRecorded` semantics per SDK seam. | `nonce.go:26-48`; `nonce.rs:52-59`; `nonce.ts:18-44`; `spec/tests/CASES.md` (accept cases) |
| NA-2 | M | Same live pair at `now2 <= retainUntil` is a replay: volatile `true` / `Replay` / `true`; durable: refused `401 replayed_nonce` — Go: `replayLookup` returns `admissionError(401, jack.CodeReplayedNonce)` at the actual store replay site (`durable/store.go:559-565`; the verifier then converts it to `*jack.Error{HTTPStatus:401, Code:"replayed_nonce"}`, `admission.go:166-168`); Rust durable: cited at the actual replay production sites — `admission_error(401, "replayed_nonce")` at `rust/src/server/durable/durable_store.rs:386` (`replay_lookup`) and `:546` (`durable_store.rs:36` is only the generic constructor, not the replay site); TS outcome `{accepted:false, httpStatus:401, code:"replayed_nonce"}`, `admission.ts:45-47`). | `spec/01-authentication.md:79`; `spec/tests/CASES.md:62` |
| NA-3 | M | Boundary inclusivity: at `now == retainUntil` the pair is still a replay (`replay-at-retain-boundary`); at `now > retainUntil` it is fresh (`accept-expired-cache-entry`). | `spec/tests/CASES.md:62-63,27`; `nonce.go:43` (`now <= until`); `nonce.rs:44-46` (inclusive `retain_until`); `nonce.ts:41` |
| NA-4 | M | A replay does not extend retention: after a replay at `now2`, expiry still happens at the original `retainUntil`, not `now2 + W`. | `nonce.go:23-25` ("a replay must not extend retention"); `nonce.rs:45-46`; `nonce.ts:12-14` |
| NA-5 | M | kid scoping: the same nonce under two different kids does not collide — each kid records independently. | `spec/01-authentication.md:89`; key is `(kid, nonce)` in all three (`nonce.go:42`, `nonce.rs:69-71`, `nonce.ts:40`) |
| NA-6 | C | Atomicity under concurrency: two concurrent admissions of the same pair — exactly one is fresh, the other is a replay (or, for the serialized durable model, one `committed` and one `401 replayed_nonce`). | `spec/tests/candidate/CASES.md:35-36` (`concurrent-same-pair`, `concurrent-different-request-identity`); Go single mutex `nonce.go:27-29` |
| NA-7 | M | Different request identities colliding on the same `(kid, nonce)` cannot both reserve: at most one wins (durable profile; volatile the same pair logic). | `spec/tests/candidate/CASES.md:36`; `docs/design/durable-nonce-backend.md:70` |
| NA-8 | P | Persistent nonce store: via the nonce-admission reopen hook (§4.4.3), after close + reopen, a pair committed before close is still a replay within its retention (`same-second-restart-replay` semantics). Ordinary reopen only — no power-loss claim (G-3). **Scope:** Go/TS third-party durable implementations (reopen hook per actual backend, §4.4.3) and the Rust durable reference lane, which runs in SDK CI only (G-2); this clause is **not runnable on any volatile lane** — a Rust volatile `NonceAdmission` has no reopen input and cannot claim persistence. | `spec/tests/candidate/CASES.md:33`; Go reopen test patterns `durable/store_test.go` (tests exist; kit form is design here) |
| NA-9 | P | After reopen via the nonce-admission reopen hook (§4.4.3) with the stored clock high-water equal to the request timestamp, the pair remains a replay — i.e. the stored high-water is preserved (observable through re-admission outcomes). NA-9 additionally asserts **no new write occurs** only when the backend supplies the optional write-observer hook (Go `Reopenable.WriteCount`, TS `ReopenableInstance.writeCount?`, Rust `run_durable_nonce_reference` `writes` input); without it that half is reported `skipped (no write observer)` and the replay/high-water half is asserted alone. **Scope: as NA-8** — Go/TS durable reopen hooks and the Rust durable reference lane (SDK CI only); not runnable volatile. | `spec/tests/candidate/CASES.md:33-34` |
| NA-10 | M | Expiry purge (volatile reference stores only): `Purge(now)` / `purge(now)` deletes only entries with `retainUntil < now` and returns the deleted count; live entries are never evicted. **Per-language scope:** Go concrete `*server.NonceStore.Purge` (`nonce.go:50-64`) and TS concrete `NonceStore.purge` (`nonce.ts:50`) — public methods of the reference stores, tested as reference behavior (G-1); Rust — `purge` exists only on the concrete `NonceStore` (`rust/src/server/registry/nonce.rs:119`), **not on the `NonceAdmission` trait**, so the Rust trait lane runs the "no live entry may be evicted" half only via the trait doc (`nonce.rs:44-47`) and the count-returning purge half only against the concrete reference store. Durable profile: eviction of a live reservation is a clause failure (never evict) — this durable half of NA-10 is a mandatory durable-lane clause (§4.4.7); the purge-count half stays volatile-reference-only (NA-10 explicitly states durable live entries cannot be evicted). | `nonce.go:50-64`; `nonce.ts:50-60`; `nonce.rs:44-47,119` |
| NA-11 | M | The store never reads a clock: all decisions use caller-supplied `now` (observable: two calls with a backwards `now` behave per supplied times only). Applies to **every lane whose seam takes an injected clock** (all kit lanes, §1.4) — volatile and durable alike: NA-11 is a shared clause ID; its lane applicability follows the seam, not the profile. | `nonce.go:7-8`; `nonce.rs:43-44`; `nonce.ts:2-4` |
| NA-12 | P | Unknown outcome is distinct from refusal (durable profile only; retagged **M → P**: the clause body scopes it to the durable profile, so the previous mandatory tag was a contract inconsistency — a volatile-profile run cannot satisfy a clause it cannot express): an implementation that cannot tell whether it recorded must surface the unknown-outcome error. The two Rust seams differ and are cited separately: the **volatile trait** uses `NonceAdmissionError::OutcomeUnknown` (`nonce.rs:48-51`), while the **durable reference store** reports uncertainty as code `durability_unavailable` (HTTP 503, constructor `rust/src/server/durable/durable_store.rs:41`, documented `:9` and `:334`) — a generic constructor citation would not identify either. Go: the verifier fences on non-definite refusals (`admission.go:211-218`); TS: per-seam outcome. Kit checks only that the documented unknown outcome is distinguishable from a definite refusal. **Scope: durable tier only, gated by the explicit durable capability declaration (§4.5); no volatile lane can express it.** | volatile `nonce.rs:48-51`; durable `durable_store.rs:9,41,334`; `admission.go:155-163` (`definiteStorageRefusal`) |

Volatile/durable profile selection per language is declared by the consumer factory, not guessed by the kit (§4.5). **Per-lane durable clause sets (normative):** a durable lane's applicable ID set is NA-1..7, NA-10 (durable half: no live eviction), NA-11 and NA-12, with NA-8/9 added only when that backend's reopen hook is supplied (NA-8/9 are persistence clauses; without a reopen hook they are skipped while the rest of the durable set still executes). NA-1..7/NA-10/NA-11 are shared IDs that may also execute in a separate volatile lane — a skip/pass verdict is always lane-scoped: a skipped durable-lane ID never blocks or implies a volatile-lane verdict for the same ID. Persistent clauses NA-8/9 run for Go/TS durable implementations via each backend's explicit reopen hook, and for the Rust durable reference lane in SDK CI only; a volatile implementation — including a Rust `NonceAdmission` — can never claim persistence.

### 2.3 Go `ClientTrustState` (phase 1, family `CTS`, Go-only)

Surface: `client/rotation/trust_state.go:47-52` (`Snapshot`, `CheckSnapshotClock`, `RawClock`, `CompareAndSwap`); error type `*rotation.Error` with codes `rotation_state_changed`, `rotation_state_unknown`, `rotation_clock_unavailable`, `rotation_clock_unsafe`. Contract evidence is the interface documentation itself (`trust_state.go:5-46`); reference implementation `*durable.TrustStore` (`durable/internal/rotationstore/trust.go:337`, alias `durable/store.go:647`).

Counterpart status (rechecked in this worktree, 2026-11-30): **Rust** — `rust/src/client/rotation/` contains only `rotation_auth.rs` and `rotation_http.rs` (OBSERVED; no trust-state storage trait or type found in that directory). **TS** — concrete `RotationTrustStore` (`ts/src/rotation/trust-store/store.ts:27`) + `RotationController` (`controller.ts:72`) exist, but there is **no consumer-implementable trust-state interface** — both are concrete reference classes, so TS has a counterpart implementation but not a counterpart *slot*. In the visible source CTS is therefore a Go interface slot; neither Rust nor TS was exhaustively searched beyond the client/rotation and rotation trees, so "no other counterpart anywhere" is NOT claimed (G-5).

| ID | Sev | Clause |
|---|---|---|
| CTS-1 | M | `CompareAndSwap` refuses with `rotation_state_changed` when `desired` does not strictly extend `expected.Records` as an exact prefix, or when the stored snapshot bytes differ from `expected`'s encoding. |
| CTS-2 | M | CAS precondition checks: refuses unless `expected.Revision != rotation.MaxOrdinal`, `desired.Revision == expected.Revision + 1`, neither snapshot Fenced, `desired.Clock == clock`, `rotation.TrustClockCompatible(expected, clock)`, and the stored guard clock equals `clock` and is not Unsafe. |
| CTS-3 | C | Whole-snapshot atomic CAS: concurrent CAS attempts on the same expected snapshot — exactly one succeeds, others get `rotation_state_changed`; the commit happens exactly once. |
| CTS-4 | M | A committed CAS is visible to the next `Snapshot()`. |
| CTS-5 | M | `Snapshot` decodes stored state under the pinned binding/window/checkpoint and fails closed (coded error) on incompatible or corrupt state; it performs no clock operation. |
| CTS-6 | M | `CheckSnapshotClock` compares stored bytes to `expected`'s encoding and samples the guard clock atomically: unavailable guard ⇒ `rotation_clock_unavailable`; Unsafe clock ⇒ `rotation_clock_unsafe`; snapshot mismatch ⇒ `rotation_state_changed` (precedence order as documented). |
| CTS-7 | M | Clock high-water monotonicity: a guard sample below `HighWater`, or outside the valid range, latches `Unsafe`; subsequent operations fail `rotation_clock_unsafe`; `Unsafe` is never auto-cleared; a sample equal to `HighWater` on a non-Unsafe clock changes nothing and needs no revision. |
| CTS-8 | M | Dirty, fenced, unknown-owner and closed state fail closed with `rotation_state_unknown` or `rotation_clock_unavailable`; never auto-cleared; only one live owner (second owner fails closed). |
| CTS-9 | M | Exactly one attempt per call; no internal retry; uncertain outcomes reported as `rotation_state_unknown` / `rotation_clock_unavailable`, never as success. |
| CTS-10 | P | Reopen semantics via the ClientTrustState reopen hook (§4.4.3) — an explicit hook wrapping the actual durable trust-store backend (`*durable.TrustStore`); Go-only: after close + reopen with the same binding, committed records and guard state persist; uncertain-write recovery surfaces `rotation_state_unknown` (no power-loss claim). |

### 2.4 Signer (phase 2, family `SG`) — three distinct interfaces

Do not merge them: `client.Signer` (`client/transport.go:399`), `userkey.Signer` (`userkey/key.go:28`) — both `Sign([]byte) ([]byte, error)` + `PublicKey() []byte` (32) + `KID() string` — and `rotation.Signer` (`rotation/record.go:161`) — `PublicKey()` + `Sign([]byte)` only, no `KID`. Rust: `client/request_signing/signer.rs:18`. TS: `client/signing/signer.ts:10` (sign throws, returns `Uint8Array`) for the 3-method shape, and `ts/src/rotation/wire/sign.ts:10` (`RotationSigner = Pick<Signer, "publicKey" | "sign">`, 2-method rotation shape) wired through `ts/src/rotation/server/provider.ts` (`PinnedRotationSigner` `:38`, `pin` `:68`).

| ID | Sev | Clause | Evidence |
|---|---|---|---|
| SG-1 | M | `PublicKey()` returns exactly 32 bytes. | `client/transport.go:402-403`; Rust `[u8;32]` `signer.rs:22` |
| SG-2 | M | `Sign(message)` returns exactly 64 bytes and the signature verifies under `PublicKey()` over the exact message bytes (Ed25519). | `client/transport.go:391-394` |
| SG-3 | M | `KID()` equals `KeyID(PublicKey())` (client + userkey signers only). | `client/transport.go:404-405`; `userkey/key.go:33-34`; `signer.rs:23-24`; `signer.ts:15-16` |
| SG-4 | M | Signatures over different messages differ in the kit's sample set (sanity, not a cryptographic guarantee statement). | kit-level sanity |
| SG-5 | M | Error surface: a failing sign surfaces an error (Go `error` returned, Rust `Err(ClientError)`, TS throws) and never returns a short/zero signature with nil error. | interface contracts cited above |

### 2.5 ResponseKeys / ResponseKeyProvider (phase 2, family `RK`)

Surfaces: Go `server.ResponseKeyProvider`/`ResponseKeyAuthorization` (`server/internal/transport/response.go:37-56`); Rust `ResponseKeys` (`rust/src/server/response_keys.rs:86-97`); TS `ResponseKeyProvider` (`ts/src/server/http/fetch.ts:30`). Spec basis: `spec/05-signed-streams.md` section 5.1 (cited by `response.go:40-49`); the no-fallback rule is documented in SDK source (`response_keys.rs:1-4,83-85`; `ts/src/rotation/server/provider.ts:87`). The kit drives the provider directly and asserts the authorization struct/gate behavior; full HTTP end-to-end stays in interop.

| ID | Sev | Clause | Evidence |
|---|---|---|---|
| RK-1 | M | `AuthorizeResponse` returns an authorization whose signer's `PublicKey()` is exactly the fixed public key the consumer configured (no key substitution, no fallback to another key when the configured key is unavailable — the provider refuses instead). Scope note: the no-fallback wording is source-documented in Rust (`response_keys.rs:83-85`) and TS (`ts/src/rotation/server/provider.ts:87`); on Go the clause is asserted via the adapter's key-validation refusal (`response.go:62-80`, see RK-6), since a Go-side no-fallback statement is not separately documented. | `response_keys.rs:83-85`; `ts/src/rotation/server/provider.ts:87`; `response.go:62-80` |
| RK-2 | M | The final gate (`Final`/`final_gate`) is single-use: a second invocation is refused or is a no-op that cannot re-authorize; the gate, run after the signature is computed with a fresh clock, refuses when the opening key is no longer the eligible signer. | `response.go:43-49`; `response_keys.rs:35-37` (`FnOnce`), `:54-56` |
| RK-3 | M | `Release` runs on every path — success, error, and (Rust) unwind (`ReleaseGuard`). Observable: the kit's counting release is called exactly once for each completed/failed authorization. | `response.go:36` ("must not lose the lease on panic/error"); `response_keys.rs:39,44-46,62-80` |
| RK-4 | M | Signed output (produced by the SDK HTTP adapter using this authorization) verifies under the fixed public key, and the response signature is bound to the request signature — where this is documented by response vectors. Kit asserts the provider hands the SDK the configured identity key; the wire binding itself is covered by `response-vectors` and is NOT duplicated here. | `response.go:29-33` (`request_signature` binding); `response_keys.rs:29-30` |
| RK-5 | M | `Timestamp` in the authorization is the fresh selection-time sample and `Cutoff`/`successor_activation` semantics follow spec 05 §5.1 where the provider knows a successor (Rust default `None`, `response_keys.rs:92-96`). | `response.go:38-42` |
| RK-6 | M | Signer `PublicKey()` is validated by the adapter: a wrong-length or invalid key is refused (`errResponseSigner`), not silently used. | `response.go:62-80` |

### 2.6 AuditSink (phase 2, family `AS`)

Spec basis: `spec/03-user-management.md` section 8 (fields: time, caller kid and name, tool, target, outcome, failure code; nothing invite-code- or private-key-bearing) as restated in `server/internal/audit/audit.go:15-26`.

| ID | Sev | Clause | Evidence |
|---|---|---|---|
| AS-1 | M | Every reference event set entry is accepted by `Record` without error, and delivery order matches record order (observable only through the optional kit audit readback, §4.4.8: a consumer-supplied function returning the recorded public `AuditEvent` values — the SDK `AuditSink` interface itself has NO readback method). **Scope:** runs only when the audit readback is supplied; without it AS-1 is reported `skipped (no audit readback)`, never passed. | `audit.go:33-61` |
| AS-2 | M | A failing sink surfaces its failure to the caller (Go `error` return; Rust `Err(JackError)`; TS throws). **Requires a consumer-supplied failure injection into the actual sink instance handed to the runner** — the SDK reference sinks have no failure path (e.g. Go `MemoryAuditSink.Record` always returns nil), so a sink method alone cannot trigger one: Go `AuditSinkFixture.Fail` / TS `AuditSinkInstance.failNext?` flip the consumer's own sink into a failing state, Rust `run_audit_sink` takes an explicit `failing_sink` factory. Without the injection AS-2 reports `skipped (no failure injection)`, never passed. The SDK verifiers ignore sink failures (G-6, now OBSERVED); the kit never asserts verdict preservation — that is verifier behavior, out of kit scope. | `audit.go:29-31`; `rust/src/server/audit.rs:42-44`; `ts/src/server/audit.ts:26-29` |
| AS-3 | M | The event shape carries exactly the spec-03 §8 fields **as observable through the public `AuditEvent` values** returned by the audit readback (§4.4.8): the kit asserts the field set and that no extra invite-code-like or key-like field appears among the public fields. The readback returns decoded `AuditEvent` values and cannot reveal extra serialized fields, so NO serialized-bytes claim is made; asserting serialized output would require a consumer-supplied serialized-line observation hook, which the kit does not require. Depends on observed events, so it runs only with the audit readback; without it, reported `skipped (no audit readback)`. | `audit.go:15-26`; `ts/src/server/audit.ts:11-23` |

### 2.7 Undocumented contracts — findings and gaps (NOT clauses)

| ID | Finding | Evidence / status |
|---|---|---|
| G-1 | **Go volatile nonce plug-in gap**: `server.Config.Nonces` is `*nonceimpl.NonceStore` (concrete), `server.NonceStore` is an exported alias of the concrete internal struct (`server/stores_native.go:62-74`, `server/internal/verify/verify.go:120`, `server/internal/nonce/nonce.go:9`). Exporting the concrete type is not a plug-in seam; a consumer cannot substitute a store. Durable profile has no such problem (`DurableNonces` is an interface, `admission.go:76`). Recommendation (design, not current behavior): introduce a `NonceCache` interface (CheckAndRecord/Purge/Len) in a future minor; until then the kit treats the volatile Go/TS stores as SDK-internal references, tested via their public methods as reference behavior (adapter/function runner input, §4.1/§4.3), not as implementor slots, and the kit itself declares NO `NonceCache`-like public SDK interface (§10 Q1). | OBSERVED |
| G-2 | **Rust durable backend is not pluggable**: `Config.durable` takes `Arc<SharedDurableNonceStore>` (concrete, `rust/src/server/verify/mod.rs:239`); no trait. Contrast TS `DurableAdmission` interface and Go `DurableNonceStore` interface. Intentional-or-not is undocumented. | OBSERVED |
| G-3 | **No power-loss guarantee is claimable from reopen tests.** Ordinary reopen (close, reopen same file) proves format persistence, not fsync/ordering. All P-tagged clauses are reopen-level; `docs/design/durable-nonce-backend.md:64` and `docs/design/portable-file-profile.md` §2-3 explicitly reserve crash qualification to separate gates. The kit never labels any clause "power-loss safe". | OBSERVED (docs) |
| G-4 | Rust/TS corrupt-state-file error values (sentinel/type) not read in this pass. **Now moot for the kit: SS-11 (the only clause that needed these values) is retired (§2.1)** — the implementor slot is a ready `StateStore` with no open-at-path method, so the kit has no seam to drive a missing/corrupt open against an implementor; the SDK file backends do expose open and their tests cover it. Retained as a record for #344/#345 source reads. | UNVERIFIED (harmless: no clause consumes it) |
| G-5 | Counterparts of Go `ClientTrustState`: **observed** — Rust `rust/src/client/rotation/` ships only `rotation_auth.rs`/`rotation_http.rs` (no trust-state storage); TS ships concrete `RotationTrustStore`/`RotationController` with no implementable interface (§2.3). **Not exhaustively searched** — the whole `rust/src` and `ts/src` trees were not swept for other trust-storage types, so absence outside those directories is unproven. CTS clauses stay Go-scoped; #344/#345 re-check; a TS reference-behavior CTS variant (concrete classes only) would be a separate, non-slot clause set. | PARTLY OBSERVED / PARTLY UNVERIFIED |
| G-6 | Verifier behavior when `AuditSink.record` fails — now **OBSERVED** (rechecked 2026-11-30): Go discards the returned error (`_ = v.cfg.Audit.Record(*event)`, `server/internal/verify/verify.go:546-547`); Rust documents "a sink error never changes the verdict" (`rust/src/server/verify/mod.rs:735-737`); TS swallows throws with the comment "Go ignores the sink error; so do we" / "sink failures never affect the verdict" (`ts/src/server/verify.ts:737-742`). Recorded as observed behavior; no kit clause asserts verdict preservation (verifier/wire territory). The G-6 references in AS-2 now point at these cites. | OBSERVED |
| G-7 | Rust flat re-export completeness for all §1.2 traits (whether each is reachable as `mcp_jack::X`) not exhaustively checked; #344 must confirm the conformance module can name every trait from the crate root or via full path. | UNVERIFIED |
| G-8 | Whether the durable receipt-rebinding checks (`receiptMatches`, `admission.go:133-141`) are a *consumer-implementor* contract or an SDK-internal defense is deliberately not turned into clauses: a third-party `DurableNonceStore` must satisfy them (Go), but asserting them is part of the SDK's verifier, not the store. Listed here for #343 to optionally add Go-only negative clauses behind the durable tier. | OBSERVED (code), undocumented as a public contract |

## 3. Recommended phase 1 and phase 2 slots

**Phase 1 (state/policy storage):**
- Go: `StateStore` + `AdmissionStateStore` (SS-1..10,12 — SS-11 is retired, §2.1 — incl. the required `WithAdmission` serialization capability; SS-8 (Go/Rust-only) is extended to `WithAdmission` mutual exclusion — OBSERVED at `state/admission.go:11-23`, both reference stores hold the store mutex — and SS-9 is now an M sequential-snapshot clause, §2.1), volatile `NonceStore` **reference-behavior lane** (NA-1..7,10,11 via adapter/function runner input — reference behavior, explicitly not third-party plugin conformance, G-1), the `DurableNonceStore` **durable slot** (durable lane set NA-1..7,10..12; NA-8/9 need that backend's reopen hook, §2.2), and `ClientTrustState` (CTS-*, Go-only). Go is the reference implementation (`docs/versioning.md:8`), and `ClientTrustState` is the only slot with no Rust/TS counterpart, so its kit is Go-only.
- Rust: `StateStore` (SS-*) and the `NonceAdmission` **volatile slot** (NA-1..7,10,11 — NA-10 split per §2.2; no reopen input, so NA-8/9 are not claimable). The Rust durable reference lane (NA-1..7,10..12; NA-8/9 need the reopen input) runs only against the concrete `SharedDurableNonceStore` in SDK CI (G-2).
- TS: `StateStore` (SS-1..7,9,10,12 — SS-8 N/A in TS), volatile `NonceStore` **reference-behavior lane** (NA-1..7,10,11, G-1) and the `DurableAdmission` **durable slot** (durable lane set NA-1..7,10..12; NA-8/9 need the reopen hook).

**Why phase 1:** these slots hold security-critical replay/authorization state, have fully documented observable contracts (spec + reference model + fixtures), and are black-box testable without HTTP.

**Phase 2:** `ResponseKeys`/`ResponseKeyProvider` (RK-*, needs the signed-output harness), `Signer` (SG-*, trivial but only valuable once a consumer ships an OS-keystore signer), `AuditSink` (AS-*, phase 2 kept; AS-1/AS-3 require the optional audit readback of §4.4.8 and AS-2 requires a failure injection into the actual sink, §2.6). Durable-tier NA clauses (durable lane set NA-1..7,10..12) belong to the durable tier (§4.5, §7): they run against third-party Go/TS durable implementations and against the Rust durable reference lane in SDK CI only (G-2) — never phrased as runnable for all NA-1..12 on a lane that does not support them.

**Alternatives considered:** (a) put ClientTrustState in phase 2 — rejected: it is Go-only and self-contained, cheap to kit; (b) kit the `NativeTools` surface — rejected: spec 03 fixtures + interop already cover it; (c) kit webhook/stream traits — rejected: out of scope (§8). **Leftovers** (not scheduled): Go volatile nonce interface extraction (G-1), Rust durable trait extraction (G-2) — SDK API changes requiring separate approval.

## 4. Per-language kit API

### 4.1 Go — public `conformance` package

New package `github.com/PHPCraftdream/mcp-jack/conformance` (module root level, no `internal/` import — verified rule: it may import only public packages `server`, `rotation`, `client/rotation`, `jack` root). API sketch:

```go
package conformance

// Reopenable couples an instance with its restart hook for ONE slot.
// Lifecycle (single close, no double close, no final-handle leak): 1. the kit
// closes the CURRENT Value via Close(Value) (nil = no-op); 2. the kit calls
// Reopen(Value), which receives the JUST-CLOSED handle and returns the NEXT
// live handle onto the SAME backing identity (same path) for a confirmed
// pre-close commit; Reopen closes nothing itself; 3. the kit adopts the
// returned handle as the new Value; final cleanup (t.Cleanup) always closes
// the LAST live Value via Close(lastValue). Close takes the handle as an
// argument because a zero-arg closure cannot know a Value returned later
// (and ClientTrustState has no Close method). On reopen failure the instance
// is considered closed: cleanup still runs, clause fails. Volatile
// implementations must NOT supply a hook (nil *Reopenable). Kit-owned struct
// so func-typed-Close fixtures and ClientTrustState need no Close() method.
type Reopenable[T any] struct {
    Value     T
    Close     func(T) error      // closes the handle passed as argument; nil = no-op
    Reopen    func(T) (T, error) // receives the just-closed handle; returns the NEXT handle; closes nothing
    WriteCount func() int        // optional write observer (NA-9 no-new-write half); nil = that half reported skipped
}

// SkipReport is the PUBLIC skip-reporting channel: a run function calls it
// once per skipped clause ID with the reason. Skips are also mirrored via
// t.Logf, but the callback — not the log — is the API contract; conformance
// claims must be derivable from onSkip callbacks alone.
type SkipReport func(clauseID, reason string)
// StateStoreCloser couples a store instance with optional explicit cleanup;
// the kit registers it via t.Cleanup. Close may be nil (= no-op).
type StateStoreCloser struct {
    Store StateStore          // server.StateStore public alias (§1.1)
    Close func() error        // nil = no-op
}
// VolatileNonceRef is the kit's runner input for the volatile REFERENCE lane.
// The nonce is a Go `string`, exactly matching the reference store's
// CheckAndRecord(kid, nonce string, now, retainUntil int64) bool (nonce.go:26)
// — never a byte slice. NOT a plugin slot and NOT a public SDK interface: the
// kit factory wraps the concrete *server.NonceStore reference store, and a
// consumer's test suite may supply a function-based adapter of this shape if
// useful. Third-party volatile implementations are explicitly not conformance
// targets in Go (G-1 — Config.Nonces takes the concrete type).
type VolatileNonceRef interface {
    CheckAndRecord(kid string, nonce string, now, retainUntil int64) (replay bool, err error)
    Purge(now int64) (deleted int, err error)
}
// AuditSinkFixture couples an AuditSink instance with an OPTIONAL
// consumer-supplied readback of the recorded public AuditEvent values
// (server.AuditEvent alias, stores_native.go:31). Nil Observe = explicit
// no-observer opt-out: AS-1/AS-3 skipped; AS-2 needs the separate Fail
// injection, not the readback. The SDK AuditSink interface has NO readback
// method; the readback is consumer-supplied, never assumed.
type AuditSinkFixture struct {
    Sink    AuditSink           // server.AuditSink public alias
    Observe func() []AuditEvent // nil = no observer; non-nil = readback of recorded events
    Fail    func() error        // consumer-supplied failure injection into the ACTUAL Sink (e.g. flip an internal fail-next flag); nil = AS-2 skipped
    Close   func() error        // nil = no-op
}

// ---------- BASE Factory (required, minimal) ----------
// ONLY the state-store constructor and the clock: a factory embedding only
// this interface is a valid volatile-only kit target.
type Factory interface {
    NewStateStore(t testing.TB) StateStoreCloser

    // The kit's injected clock sample source. Every factory method (fresh
    // instances AND reopen hooks) runs with this clock; Go slots all accept
    // caller-supplied times (§1.4), so the kit drives time explicitly.
    Now() func() int64
}

// ---------- OPTIONAL capability extensions ----------
// Each capability is a separate interface the same Factory value MAY also
// implement; the run functions type-assert for them. This is the durable
// opt-out: a Factory without DurableNonceCap is a declared volatile-only
// implementation; RunNonceDurable then reports every applicable durable-lane
// clause ID (NA-1..7,10,11,12 and NA-8/9) as skipped and NEVER passes any
// durable clause.

// VolatileNonceCap supplies the volatile REFERENCE lane (G-1, reference
// behavior only — not third-party plugin conformance).
type VolatileNonceCap interface {
    NewVolatileNonceReference(t testing.TB) VolatileNonceRef // wraps *server.NonceStore reference
}

// DurableNonceCap supplies the durable nonce slot: a factory constructor
// over the PUBLIC server.DurableNonceStore interface (third-party
// implementable) plus an OPTIONAL reopen hook. A nil hook from
// NewReopenableDurableNonceStore is the explicit reopen opt-out: NA-8/9
// skipped (persistence clauses); NA-1..7,10,11,12 still execute.
type DurableNonceCap interface {
    NewDurableNonceStore(t testing.TB) DurableNonceStoreCloser
    NewReopenableDurableNonceStore(t testing.TB) *Reopenable[DurableNonceStoreCloser] // nil = reopen opt-out; gates NA-8/9 only
}

// DurableNonceStoreCloser couples a durable nonce store with optional
// explicit cleanup (nil Close = no-op). Store is the public durable slot:
// a third party MAY implement server.DurableNonceStore (Reserve/Fence,
// admission.go:76) and hand it here.
type DurableNonceStoreCloser struct {
    Store DurableNonceStore   // server.DurableNonceStore public alias
    Close func() error        // nil = no-op
}

// StateStoreReopenCap gates the state-store reopen clause. Nil = EXPLICIT
// opt-out (`skipped (volatile)`); the kit never infers persistence.
type StateStoreReopenCap interface {
    NewReopenableStateStore(t testing.TB) *Reopenable[StateStoreCloser] // nil = opt-out; gates SS-10 (SS-11 is retired, §2.1)
}

// ClientTrustStateCap gates the Go-only CTS lane.
type ClientTrustStateCap interface {
    NewClientTrustState(t testing.TB) rotationclient.ClientTrustState
    // nil = opt-out; gates CTS-10 (wraps the actual durable.TrustStore
    // backend; Go-only). ClientTrustState has no Close method — the kit
    // closes via the Reopenable struct's Close(handle) callback.
    NewReopenableClientTrustState(t testing.TB) *Reopenable[rotationclient.ClientTrustState]
}

// AuditSinkCap supplies the optional audit sink lane. Its presence plus a
// non-nil Fail on the returned fixture lets AS-2 run; a non-nil Observe
// additionally enables AS-1 and AS-3 (any clause depending on observed
// events).
type AuditSinkCap interface {
    NewAuditSink(t testing.TB) AuditSinkFixture
}

// ---------- Run functions ----------
// Every run function takes onSkip SkipReport (may be nil in ad-hoc runs, but
// conformance claims MUST pass a non-nil one — it is the public skip channel;
// t.Logf mirroring is a convenience, not the contract).
func RunStateStore(t testing.TB, f Factory, onSkip SkipReport)            // SS-1..10,12 (SS-10 needs StateStoreReopenCap; SS-11 retired)
func RunNonceVolatileReference(t testing.TB, f Factory, onSkip SkipReport) // NA-1..7,10,11 reference lane (G-1; NOT plugin conformance) — requires VolatileNonceCap
func RunNonceDurable(t testing.TB, f Factory, onSkip SkipReport)           // durable lane set NA-1..7,10,11,12 — requires DurableNonceCap;
                                                                          // absent cap ⇒ every durable-lane ID (incl. NA-8/9) skipped, none passed;
                                                                          // NA-8/9 need a non-nil reopen hook; NA-9's no-new-write half needs WriteCount
func RunClientTrustState(t testing.TB, f Factory, onSkip SkipReport)       // CTS-* — requires ClientTrustStateCap (CTS-10 needs a non-nil reopen hook)
func RunAuditSink(t testing.TB, f Factory, onSkip SkipReport)              // AS-1..3 — requires AuditSinkCap; nil Observe ⇒ AS-1/AS-3 skipped; nil Fail ⇒ AS-2 skipped
```

- Each check builds a **fresh instance** from the factory; cleanup via `t.Cleanup`.
- Per-slot reopen: the factory declares the slot's reopen hook via its capability interface; the slot's reopen clauses run only when the hook returns a non-nil `*Reopenable` — the kit calls `Close(Value)` (nil = no-op), then `Reopen(Value)` for a fresh handle onto the same backing identity after the confirmed pre-close commit (adopted as the new `Value`); a `Reopen` error fails the clause after cleanup still runs; otherwise reported `skipped (volatile)`. Each hook is its own capability declaration — SS-10 (`StateStoreReopenCap`), NA-8/9 (`DurableNonceCap`), CTS-10 (`ClientTrustStateCap`) — three backends whose persistence support can differ. SS-11 is retired (§2.1), gated by no hook.
- Injected clock: `Factory.Now()` supplies the kit's `now` sample source (visible in the interface above, not merely prose); every factory method — including all reopen hooks — receives/runs with it. Go slot surface is exactly `testing.TB` (idiomatic; no consumer internal import).
- Cleanup: every instance is registered with `t.Cleanup` (the relevant `Close` callback, nil = no-op; reopen cleanup invokes the last live `Reopenable`'s `Close` callback on its final `Value` — the handle-argument design keeps this binding correct).
- Skips: every skipped clause ID goes to the `onSkip SkipReport` callback with a reason (mirrored via `t.Logf`); skipped IDs are part of the run result consumed by §6/§7, never log-only. Failures are reported as `t.Errorf("CLAUSE-ID: …")`; no third-party deps.

### 4.2 Rust — `conformance` module behind `feature = "conformance"`

`rust/Cargo.toml` currently has only `http`/`client-http` features (`rust/Cargo.toml:16-19`); add `conformance = []` (no new dependencies — the kit is dependency-free).

```rust
#[cfg(feature = "conformance")]
pub mod conformance;

// ---- Volatile lane (third-party implementor slot) ----
// The PUBLIC NonceAdmission trait IS the slot (Box<dyn NonceAdmission>). NO
// reopen input — a volatile impl can never claim persistence (NA-8/9 not
// runnable here). No test harness required.
pub fn run_nonce_admission(    now: &mut dyn FnMut() -> i64,               // injected clock, visible in every entry point
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>, // admit_nonce(kid: &str, nonce: &str, now: i64, retain_until: i64) — nonce is an &str, never bytes
    report: &mut dyn FnMut(CheckResult));       // NA-1..7,10(trait half per §2.2),11 only

// ---- Durable lane (SDK CI ONLY; reference, not a slot) ----
// SharedDurableNonceStore is concrete/non-pluggable (G-2): a PUBLIC REFERENCE
// runner over the ACTUAL concrete type, SDK CI only; no third party may
// implement a durable slot or return dyn NonceAdmission. Drop cleanup.
pub struct DurableNonceRef(Arc<SharedDurableNonceStore>); // Drop cleanup; .store() accessor
pub fn run_durable_nonce_reference(
    now: &mut dyn FnMut() -> i64,
    factory: &mut dyn FnMut() -> DurableNonceRef,
    reopen: Option<&mut dyn FnMut() -> Result<DurableNonceRef, JackError>>, // same backing identity; Drop cleanup; None = NA-8/9 reported skipped, NA-1..7,10,11,12 still run
    writes: Option<&mut dyn FnMut() -> u64>, // optional write observer (NA-9 no-new-write half); None = that half reported skipped
    report: &mut dyn FnMut(CheckResult));       // durable lane set NA-1..7,10,11,12; SDK CI only

// ---- Audit sink (phase 2; readback + explicit failing-sink injection) ----
// readback: CONSUMER-SUPPLIED closure returning recorded public AuditEvent
// values (the AuditSink trait has NO readback method). failing_sink:
// CONSUMER-SUPPLIED failing-sink factory (reference sinks have no failure
// path). None failing_sink ⇒ AS-2 skipped; None readback ⇒ AS-1/AS-3 skipped.
pub fn run_audit_sink(
    now: &mut dyn FnMut() -> i64,
    sink_factory: &mut dyn FnMut() -> Box<dyn AuditSink>,
    readback: Option<&mut dyn FnMut() -> Vec<AuditEvent>>,
    failing_sink: Option<&mut dyn FnMut() -> Box<dyn AuditSink>>,
    report: &mut dyn FnMut(CheckResult));       // AS-1..3

// ---- State store reopen trait (SS-10) ----
// reopen CONSUMES (closes) the current instance and returns the reopened one
// onto the SAME backing identity after a confirmed pre-close commit; the kit
// drops the returned instance at cleanup — single close by construction. On
// Err the instance is consumed/closed, Drop cleanup has run, clause fails.
pub trait ReopenableStateStore {
    fn reopen(self) -> Result<Box<dyn StateStore>, JackError>; // closes self by consumption
}
pub fn run_state_store(
    now: &mut dyn FnMut() -> i64,           // injected clock, visible in every entry point
    factory: &mut dyn FnMut() -> Arc<dyn StateStore>,
    reopen: Option<&mut dyn FnMut() -> Box<dyn ReopenableStateStore>>,
    report: &mut dyn FnMut(CheckResult));
```

Design decisions:
- All phase-1 traits are synchronous (`state.rs:174`, `nonce.rs:52` — `admit_nonce` is documented as synchronous/blocking): no `async` harness, no runtime dependency, no forced test framework — plain functions returning structured `CheckResult { clause_id, outcome, detail }` and/or taking a `report` callback, callable from any test runner. The feature gate keeps `conformance` out of default builds; the SDK's own CI enables it.
- Generic over factories; the state-store reopen capability is declared by passing `Some(reopen_factory)` (`ReopenableStateStore` for SS-10 — SS-11 is retired, §2.1); `None` opts out and the reopen clauses report `skipped (volatile)`. The volatile lane takes NO reopen input; the durable lane's base factory closure alone covers NA-1..7,10,11,12 and only `Some(reopen)` enables NA-8/9 — Rust's split entry points express the base/optional-capability split Go/TS express with extension interfaces. CTS has no Rust kit (§2.3, G-5).

### 4.3 TypeScript — subpath export `mcp-jack/conformance`

`ts/package.json` exports only `"."` today (`ts/package.json:9-14`); add `"./conformance"` mapping to `dist/conformance/index.js` (implementation task #345 adds the export + build entry; design here).

```ts
export interface ConformanceAssert { equal(actual: unknown, expected: unknown, msg?: string): void;
  ok(value: unknown, msg?: string): void; fail(msg: string): never; }
// Instance types are the public kit-facing instance shapes: each is the
// documented public instance of its slot plus explicit `dispose()` cleanup.
export type StateStoreInstance = StateStore & { dispose(): void | Promise<void> };
// Volatile nonce lane: runner input wrapping the CONCRETE NonceStore reference
// class (nonce.ts:7) — NOT a plugin slot and NOT a public SDK interface; TS
// volatile implementations are not conformance targets (G-1:
// VerifierConfig.nonces is the concrete class). nonce is a `string`, exactly
// matching NonceStore.checkAndRecord (nonce.ts:18) — never a Uint8Array.
export type NonceReferenceInstance = {
  checkAndRecord(kid: string, nonce: string, now: number, retainUntil: number): boolean | Promise<boolean>;
  purge(now: number): number | Promise<number>;
  dispose(): void | Promise<void>;
};
// `DurableAdmissionInstance` is the durable nonce-lane SLOT instance: the
// public `DurableAdmission` interface (`ts/src/server/durable/admission.ts:50`,
// passed to `VerifierConfig.durable`, `verify.ts:249`; third-party
// implementable) plus explicit `dispose()` cleanup.
export type DurableAdmissionInstance = DurableAdmission & {
  dispose(): void | Promise<void>;
};
// ReopenableInstance<S> is the TS restart hook for one slot. Lifecycle (single
// dispose): the KIT calls `dispose()` on the current instance first, then
// `reopen()` — which MUST NOT dispose anything itself — and adopts the
// returned instance (SAME backing identity, confirmed pre-close commit);
// final cleanup disposes the LAST returned instance; on rejection the
// instance is already disposed. Volatile implementations must NOT provide it;
// the factory method is both capability declaration and hook.
// Audit fixture (phase 2): `events` is an OPTIONAL consumer-supplied readback
// of recorded public AuditEvent values (the SDK AuditSink interface has NO
// readback method); `failNext` is the OPTIONAL consumer-supplied failure
// injection into THIS sink instance (AS-2 needs it — reference sinks have no
// failure path, §2.6).
export type AuditSinkInstance = AuditSink & {
  events?(): AuditEvent[];   // absent ⇒ AS-1/AS-3 skipped
  failNext?(): void;         // absent ⇒ AS-2 skipped
  dispose(): void | Promise<void>;
};
export type ReopenableInstance<S extends object> = S & {
  reopen(): Promise<S>;
  writeCount?(): number; // optional write observer (NA-9 no-new-write half); absent ⇒ that half reported skipped
};
// BASE Factory: only newStateStore is required; the rest are OPTIONAL
// capability properties. Absent newDurableAdmission ⇒ runNonceDurable skips
// every durable-lane ID (NA-1..7,10,11,12 and NA-8/9), never passes; present
// without newReopenableDurableAdmission ⇒ NA-8/9 skipped (persistence),
// NA-1..7,10,11,12 still execute.
export interface Factory {
  newStateStore(clock: () => number): StateStoreInstance;
  newNonceReference?(clock: () => number): NonceReferenceInstance; // wraps concrete NonceStore (reference lane)
  newDurableAdmission?(clock: () => number): DurableAdmissionInstance; // third-party DurableAdmission slot
  newAuditSink?(clock: () => number): AuditSinkInstance;  // optional sink lane; absent ⇒ no AS clause runs; AS-1/AS-3 need events, AS-2 needs failNext
  // Per-slot reopen hooks (each also that slot's capability declaration;
  // omitting opts that slot's reopen clauses out, volatile):
  //   newReopenableStateStore gates SS-10 (SS-11 is retired, §2.1)
  //   newReopenableDurableAdmission gates NA-8/9; CTS has no TS kit (§2.3, G-5)
  newReopenableStateStore?(clock: () => number): ReopenableInstance<StateStoreInstance>;
  newReopenableDurableAdmission?(clock: () => number): ReopenableInstance<DurableAdmissionInstance>;
}
// opts is required and carries the PUBLIC skip-reporting channel: onSkip is
// called once per skipped clause ID with a reason (t-log mirroring is only a
// convenience); conformance claims MUST pass a non-nil onSkip. `only` filters.
export type RunOptions = { only?: string[] | "all"; onSkip?: (clauseID: string, reason: string) => void };
export function runStateStore(f: Factory, t: ConformanceAssert, opts: RunOptions): void; // SS-1..7,9,10,12 (SS-8 N/A in TS, §2.1; SS-10 needs newReopenableStateStore)
export function runNonceVolatileReference(f: Factory, t: ConformanceAssert, opts: RunOptions): void; // NA-1..7,10,11 (reference lane, G-1; needs newNonceReference)
export function runNonceDurable(f: Factory, t: ConformanceAssert, opts: RunOptions): void;           // durable lane set NA-1..7,10,11,12; absent newDurableAdmission ⇒ every durable-lane ID (incl. NA-8/9) skipped
export function runAuditSink(f: Factory, t: ConformanceAssert, opts: RunOptions): void;              // AS-1..3 (phase 2; needs newAuditSink; AS-1/AS-3 need events, AS-2 needs failNext)
```

- **Runner-agnostic**: the kit depends on no runner; it takes a tiny assert callback interface, so `node:test`, `vitest` and `jest` adapters are three two-line wrappers (`t: ConformanceAssert` from `node:assert` or `expect`). No runner import in `dist/`.
- Fresh instance per check via the factory; `dispose()` on the instance for cleanup (`try/finally`). Reopen clauses run per slot (lifecycle per the `ReopenableInstance` comment: kit disposes, `reopen()` returns the fresh instance backed by the SAME backing identity); a rejection fails the clause after cleanup still runs; otherwise that slot's reopen clauses report `skipped (volatile)`.
- Injected clock is mandatory in TS (matches `verify.ts:272`): every factory method — including all reopen hooks — takes `clock: () => number` (visible in the interface above), and the kit passes its own clock; the kit never lets an implementation read a wall clock. A failing check throws through the consumer's assert (their runner formats it); the thrown error message begins with the clause ID.

### 4.4 Common kit mechanics (all languages)

1. Fresh instance per clause (no cross-clause state).
2. Cleanup always runs (Go `t.Cleanup`, Rust `Drop`, TS `try/finally` + `dispose`).
3. Reopen per slot, only when the factory supplies that slot's language reopen hook of §4.1–4.3 (`NewReopenableStateStore`/`ReopenableStateStore`/`newReopenableStateStore` gates SS-10 — SS-11 is retired (§2.1); `NewReopenableDurableNonceStore`/`newReopenableDurableAdmission` — over the durable backend's own reopen hook — gates NA-8/9, with the Rust durable reference lane run in SDK CI only; `NewReopenableClientTrustState` gates CTS-10, Go-only). The kit drives that hook — confirmed pre-close commit, close (`Close(handle)`/consume-self `reopen`/`dispose`-then-`reopen`), reopen — asserting the closed and reopened handles address the same backing identity, with final cleanup bound to the LAST returned handle; otherwise that slot's reopen clauses report `skipped (volatile)` — the per-slot hook is the durable-only opt-out/capability declaration. No volatile lane has a reopen input at all.
4. Injected clock everywhere; the kit never lets an implementation read a wall clock.
5. Every failure names the clause ID; every run can emit a summary of executed/skipped clause IDs (the evidence format for §6). Skips are reported through the PUBLIC skip channel of each kit API — Go the `SkipReport` callback on every run function (mirrored via `t.Logf` as a convenience only), TS `opts.onSkip`, Rust the `report`/`CheckResult` callback — never through prose or logs alone.
6. Durable-tier gating is explicit: NA-8/9 run only when the nonce durable backend's reopen hook is supplied (§4.4 item 3 — Go `NewReopenableDurableNonceStore`, TS `newReopenableDurableAdmission`; the Rust durable reference lane's reopen input, SDK CI only); NA-12 and NA-10's durable half (no live eviction) and NA-11 run with the declared durable capability — NA-12 is not a reopen clause and needs no reopen hook.
7. **Durable opt-out (stated once here; §4.1–4.3 and §4.5 align exactly):** the base Factory in every language contains NO durable constructor; durable nonce support is an optional capability (Go `DurableNonceCap`; TS optional `newDurableAdmission`; Rust the separate `run_durable_nonce_reference` entry point). The **per-lane durable clause set** is NA-1..7, NA-10 (durable half), NA-11, NA-12, plus NA-8/9 as persistence clauses. Capability absent ⇒ `RunNonceDurable`/`runNonceDurable` reports **every durable-lane ID — NA-1..7,10,11,12 AND NA-8/9 — as skipped, never passed** (shared IDs may still execute in a separate volatile lane; every verdict is lane-scoped). Capability present but reopen hook absent ⇒ NA-8/9 skipped, NA-1..7,10,11,12 still execute. An opted-out factory never accumulates durable passes.
8. **Audit readback and failure injection (stated once here; §2.6 and §4.1–4.3 align exactly):** observed events are visible only through an optional, consumer-supplied readback (Go `AuditSinkFixture.Observe`, nil = explicit no-observer opt-out; Rust `run_audit_sink(readback: Option<...>)`; TS optional `AuditSinkInstance.events?()`). AS-1 and AS-3 run only when the readback is present and are otherwise reported skipped with their IDs. AS-2 additionally requires a consumer-supplied failure injection into the actual sink handed to the runner (Go `AuditSinkFixture.Fail`, TS `failNext?()`, Rust the `failing_sink` factory) because the reference sinks have no failure path (Go `MemoryAuditSink.Record` always returns nil); without it AS-2 reports `skipped (no failure injection)`, never passed. The SDK `AuditSink` interface itself has NO readback method, and no kit clause assumes one.

### 4.5 Volatile vs durable profile selection

The factory, not the kit, chooses the profile, and the kit never infers persistence from behavior. **Volatile lanes:** Go/TS drive the concrete reference stores as reference behavior through adapter/function runner input (§4.1/§4.3) — explicitly NOT third-party plugin conformance, and a Go/TS SDK reference volatile store is not asserted to conform to any implementor kit (no volatile seam exists, G-1); Rust drives the public `NonceAdmission` trait. Volatile lanes run NA-1..7, NA-10 (per its per-language scope, §2.2) and NA-11 only; no volatile lane has a reopen input, so a volatile `NonceAdmission` cannot claim persistence. **Durable lanes:** Go `DurableNonceStore` and TS `DurableAdmission` factories run the durable lane set NA-1..7,10,11,12 — only when the optional durable capability is declared (§4.4 item 7); an opted-out factory skips every durable-lane ID, NA-8/9 included; a declared one additionally runs NA-8/9 when that backend's reopen hook is supplied (§4.4.3). NA-10's durable half (a live reservation is never evicted) and NA-11 (caller-clock contract, applicable wherever the seam has an injected clock, §1.4) are part of the durable set; NA-1..7/NA-10/NA-11 are shared IDs that may also execute in a separate volatile lane — all verdicts are lane-scoped. The Rust durable lane is the concrete reference runner (G-2): `run_durable_nonce_reference` runs the durable lane set (NA-8/9 with the reopen input) in SDK CI only over `SharedDurableNonceStore`; no third party may implement or return a Rust durable slot.

## 5. Cross-language parity

- The clause table in §2 is **normative** and lives in this document — no new fixture file format. Adding or changing a clause edits this table; the kit versions carry it (§7).
- Parity rule: for every clause not tagged Go-only (CTS), language-scoped (SS-8), or P/durable-tier, all three kits run the same ID with the same meaning; SS-11 is retired and excluded from parity (§2.1); SS-9 now runs in all three languages as a sequential snapshot-consistency clause (TS: synchronous single-threaded update, §2.1); per-language error surfaces differ as stated per clause (e.g. NA-2: `*jack.Error` code vs `DurableAdmissionError` vs outcome object — same HTTP status 401 + code `replayed_nonce`). **Language-scoped applicability is parity, not divergence:** SS-8 is a concurrency clause applicable only where overlapping calls can occur — Go and Rust (TS is N/A, §2.1; only Go/Rust have an SS-8 mutant, §6). The same scoping principle covers the audit lane: AS-1/AS-3 run only where the optional readback hook (§4.4.8) is present, and AS-2 only where a failure injection is supplied, in every language alike.
- Relationship to `docs/cross-language-conformance.md`: that document and its fixture/interop lanes remain the authority for wire behavior (signing bytes, verify order, error precedence on the wire, `nonce_recorded` vector fields). This kit never re-asserts a wire-level check; where a clause touches a spec-visible code (NA-2), it asserts the *store/admission seam's* outcome, and the wire translation stays with the existing fixtures.

## 6. Evidence: reference implementations and mutants (non-vacuous)

The kit is non-vacuous two ways:

**(a) SDK CI runs the kit against the SDK reference implementations.** At least: Go memory + file + durable (bbolt) state/nonce stores and `durable.TrustStore` for CTS; Rust memory + file state, the `NonceAdmission` volatile lane, and the durable reference lane (`run_durable_nonce_reference`, SDK CI only, G-2); TS memory + file state, the volatile nonce reference lane + `DurableAdmission` durable lane. A kit run that skips a reference implementation fails CI; the Rust durable reference lane is SDK-CI-only by construction and is never presented as third-party conformance.

**(b) Per-clause deliberate mutants.** One faulty behavior per clause ID, kept strictly in **test-only sources** (Go `*_test.go` files, Rust `#[cfg(test)]`, TS `ts/test/`), never part of the compiled/shipped public API of any SDK package: a mutant type may live in a `*_test.go` file inside the `conformance` package (compiled only by `go test`, invisible to `go build` and to published module consumers) — it must NOT be a non-test source file, and no `testdata_internal` directory is needed. Distinction maintained explicitly: test sources are not shipped code; the published public API surface is unchanged by any mutant.
- Go: mutants declared in `conformance/mutants_test.go` itself (in-package `*_test.go`, so they cannot be imported by any consumer and are excluded from `go build ./...` artifacts); the same file runs the kit against each mutant and asserts the matching clause FAILS.
- Rust: `#[cfg(all(test, feature = "conformance"))] mod mutants` inside the conformance module.
- TS: `ts/test/conformance/mutants.test.ts` (test tree only; `files` in `ts/package.json:15-20` ships only `dist/`).

Mutant mapping (minimum: one distinct mutant per clause ID, and each mutant makes the public kit test for that clause FAIL; no claim is made that a mutant breaks only that clause — a broken snapshot copy, for example, can legitimately fail more than one check, and the kit asserts failure of the mapped clause, not exclusivity):

| Clause | Mutant |
|---|---|
| SS-1 | factory seeds one key in the "empty" store |
| SS-2 | `Lookup` returns a default entry with `found=true` (Rust `Some`, TS an object) |
| SS-3 | `Lookup` returns the live entry (no copy) |
| SS-4 | `LookupInvite` consumes (deletes) the invite |
| SS-5 | `Update` drops the last appended key |
| SS-6 | failed `Update` still commits the edit |
| SS-7 | `View` returns live references |
| SS-8 | updates run without locking (interleave to lose one) — Go/Rust only; TS has no SS-8 mutant (SS-8 is N/A there, §2.1) |
| SS-9 | callback is shown an inconsistent view: it observes the live store mid-edit (some of the edit's keys already applied), so the pre/post-only snapshot check fails — distinct from SS-12, this breaks snapshot consistency, not invocation count |
| SS-10 | close discards pending state (skip final write) |
| SS-12 | the update callback is invoked exactly twice for one successful `Update` — the exactly-once invocation check fails (separate from SS-9's consistency mutant; the re-entry/no-callback-into-store rule stays a documented contract, not a separate observable mutant, since re-entry detection is not reliably observable in single-threaded TS) |
| NA-1 | first use reported as replay |
| NA-2 | replay reported as fresh |
| NA-3 | boundary compare `now < retainUntil` (exclusive) |
| NA-4 | replay refreshes retention to `now + W` |
| NA-5 | key is nonce only (no kid scoping) |
| NA-6 | admission without lock (both "win") |
| NA-7 | different-identity collision allowed through |
| NA-8 | reopen forgets live entries (durable lanes only: Go durable reopen hook, TS durable reopen hook, Rust durable reference lane — SDK CI only; no volatile-lane mutant exists since NA-8 does not run volatile) |
| NA-9 | reopen resets high-water to 0, observable as the re-presented pair being accepted fresh after reopen (same lane scope as NA-8); a separate no-new-write mutant (extra write on reopen) is detectable only where the optional write observer is supplied — without it that mutant is not kit-observable and is not asserted |
| NA-10 | purge deletes live entries (Go/TS concrete reference stores and Rust concrete `NonceStore` only — the Rust `NonceAdmission` trait has no purge method, so no trait-lane mutant exists) |
| NA-11 | store reads a wall clock on one path |
| NA-12 | unknown outcome reported as definite refusal (`state_changed`) (durable tier only, gated by the durable capability declaration, §4.5) |
| CTS-1..10 | one mutant each: prefix check skipped; revision precondition skipped; CAS not atomic (double commit); commit invisible to Snapshot; Snapshot performs a clock op; CheckSnapshotClock splits compare+sample; Unsafe auto-cleared; dirty state auto-cleared; internal retry once; reopen loses guard state |
| SG-1..5 | return 31-byte key; return 63-byte signature; `KID()` = `"static"`; all messages sign to same bytes; return nil error with truncated signature |
| RK-1 | provider falls back to a second configured key (Rust/TS: no-fallback is source-documented, `response_keys.rs:83-85`, `ts/src/rotation/server/provider.ts:87`; Go: the clause asserts the adapter's refusal on an invalid/unavailable configured key, `response.go:62-80` — Go-side fallback wording is not separately documented, so the Go mutant targets the refusal path only) |
| RK-2 | gate reusable |
| RK-3 | release skipped on error path |
| RK-4 | authorization carries a different key |
| RK-5 | timestamp = 0 |
| RK-6 | invalid key accepted |
| AS-1 | events dropped silently (mutant visible only through the optional audit readback, §4.4.8 — without it AS-1 is skipped and the mutant is unused for it) |
| AS-2 | failure swallowed to success (requires the consumer-supplied failure injection into the actual sink handed to the runner — Go `AuditSinkFixture.Fail`, TS `failNext?()`, Rust `failing_sink`; without it AS-2 is skipped and the mutant is unused for it) |
| AS-3 | an extra public field added to the returned `AuditEvent` values (audit readback required, same as AS-1; no serialized-bytes claim — see §2.6) |

Mutant runs assert kit-verdict failure (clause ID reported), proving the kit detects the fault; they never run in consumer CI, only in the SDK's own.

## 7. Versioning of the kit contract

Concrete model (chosen): **kit contract v1.0, independent of SDK package versions.**
- Every kit run reports `kit_contract = "1.0"` and the executed tier (`core`, `durable`, `response`, `signer`, `audit`) plus executed/skipped clause IDs (§4.4.5). Consumers embed this in their conformance claim.
- Tiers are opt-in capability declarations (§4.4/4.5): a consumer claims only the tiers it runs. Tier additions are **minor** contract versions (additive); clause additions inside an existing tier that are *newly mandatory for new claims* land as minor + a new contract level the consumer must opt into (e.g. `1.1` adds clause X at level `core-v1.1`; a consumer claiming `core-v1.0` keeps passing). Turning an existing optional clause mandatory, or changing a clause's meaning, is a **major** contract bump (2.0) — no silent breakage; old claims state their version so graders can see staleness.
- Kit contract versions are orthogonal to SDK SemVer (`docs/versioning.md:21` pre-1.0 SDK policy unchanged); the kit is test-surface only and ships with the SDK module but is not itself published independently (§8).
- A new mandatory clause path: propose in this doc's table → minor contract version + opt-in level → owner decision to promote to mandatory at the next major. This is the recommendation; current behavior is "no kit exists".

## 8. Non-goals

- Wire fixtures and the shared-vector runner (`docs/cross-language-conformance.md` lanes) — unchanged.
- The `jack` CLI, publishing, release-candidate artifacts, version bumps — untouched (`docs/versioning.md` guards remain).
- Implementing the kit itself (this task is design only; #343-#345 implement, #346 documents).
- Kit for `NativeTools`, transport, webhook and stream traits (§1, §3).
- Any power-loss/crash qualification (G-3).

## 9. Work breakdown

| Task | New files (proposed) | Acceptance (proposed CI commands — not run here) |
|---|---|---|
| #343 Go | `conformance/doc.go`, `conformance/kit.go` (clause engine + IDs), `conformance/state.go`, `conformance/nonce.go`, `conformance/truststate.go`, `conformance/mutants_test.go` (mutant types + failure assertions, test-only `*_test.go`) | `go build ./...`; `go test ./conformance/...`; `go vet ./conformance/...` (matches existing CI invocations `.github/workflows/ci.yml:32,64-65,84`; proposed, not run here) |
| #344 Rust | `rust/src/conformance/mod.rs`, `rust/src/conformance/state.rs`, `rust/src/conformance/nonce.rs`, `rust/src/conformance/mutants.rs` (cfg(test)), `Cargo.toml` feature line | `cargo build -p mcp-jack --features conformance`; `cargo test -p mcp-jack --features conformance`; `cargo clippy -p mcp-jack --features conformance` (package name `mcp-jack` per `rust/Cargo.toml:2`; proposed, not run here) |
| #345 TS | `ts/src/conformance/index.ts`, `ts/src/conformance/state.ts`, `ts/src/conformance/nonce.ts`, `ts/src/conformance/clauses.ts`, `ts/test/conformance/kit.test.ts`, `ts/test/conformance/mutants.test.ts`, `ts/package.json` export entry | `npm run typecheck`; `npm run build`; `npm test` (exact scripts from `ts/package.json:31-36`, run within `ts/`; proposed, not run here) |
| #346 docs | `docs/conformance-kit.md` (user-facing kit guide ONLY; the design record for this work is `docs/design/conformance-kit.md` — this very document — and #346 must NOT edit or move it, nor touch any other existing Markdown: no README.md, SECURITY.md, CHANGELOG.md, docs/operations.md, docs/threat-model.md, rust/README.md, ts/README.md, or any existing file) | layout/tools checks as parent runs them |

Cross-cutting acceptance for all: every clause ID in §2 has at least one kit check; reference implementations pass; every mutant in §6 fails its clause; kit output reports contract version + tiers + clause IDs. None of these commands has been executed in this task.

## 10. Owner questions

**Decisions (2026-12-22, made by the maintainers on the owner's instruction to settle the open questions).**

- Question 1 (G-1): option (a). The volatile nonce stores of Go and TypeScript stay concrete in 0.1.0. The durable slot is already an interface, and a volatile interface can be added later as a new option without changing the existing field.
- Question 2 (G-2): option (a). The Rust durable backend is intentionally concrete in 0.1.0; a trait is considered when a consumer asks for one.
- Questions 3 to 6 were settled by the implementation of phase 1 (section 11).
- Phase 2 (section 3) is not part of 0.1.0. It starts when a third party has an implementation of one of its slots to check.

1. **Should the Go volatile nonce store become pluggable (G-1)?**
   Context: `server.Config.Nonces` is a pointer to a concrete internal struct (`server/internal/verify/verify.go:120`), so third parties cannot supply a volatile nonce store; the durable seam already is an interface. Options: (a) keep concrete, kit tests the reference only; (b) add a `NonceCache` interface in a future SDK minor and kit it as an implementor slot. Recommendation: (a) for this kit cycle; file the interface extraction as a separate owner-approved API change.

2. **Is the Rust durable backend intentionally non-pluggable (G-2)?**
   Context: Rust `Config.durable` takes the concrete `SharedDurableNonceStore` while Go/TS expose interfaces. Options: (a) intentional, kit treats it as reference-only; (b) oversight, add a trait later. Recommendation: (a) now; revisit only if a consumer asks.

3. **Phase-1 scope confirmation: include Go `ClientTrustState` (CTS) in phase 1?**
   Context: it is Go-only and has no Rust/TS counterpart (G-5). Options: (a) include now as designed; (b) defer to phase 2. Recommendation: (a) — it is self-contained and security-critical.

4. **Kit contract versioning model (§7) — approve "v1.0 + opt-in levels, major bump for mandatory promotions"?**
   Options: (a) as recommended; (b) every new clause is a major bump; (c) no versioning, kit tracks SDK SemVer. Recommendation: (a).

5. **TS kit assert-callback interface vs a thrown-only API?**
   Context: §4.3 proposes an assert callback so vitest/jest/node:test all work without runner imports. Options: (a) assert callback as designed; (b) throw-only (simpler, less idiomatic output). Recommendation: (a).

6. **Where do Rust/TS durable nonce clauses get their exact durable nonce/replay and unknown-outcome expectations?**
   Context: replay/unknown errors were initially cited to a generic constructor; corrected cites: `durable_store.rs:386,546` (replay), `durable_store.rs:41` (`durability_unavailable`). Options: (a) #344/#345 pin them from source before implementing NA-8/NA-12 (SS-11 retired, §2.1); (b) mark those clauses Rust/TS-pending until pinned. Recommendation: (a), with #346 documenting the pinned values.

## 11. Known open points (resolved by #343-#345, not by this design)

The last independent review of this draft found the following points still open in the sketches. They concern API detail that only compiling against the SDKs settles; none changes the scope or the owner questions above.

1. Durable lane coverage: section 2 says the durable lane applies to the `P` clauses only, while the runners also include `M` and `C` clauses; NA-10 appears only in the volatile mutant list (`Purge` does not exist on the durable interfaces). Fix the catalogue and the mutant table together.
2. TypeScript `SS-9`: the sequential scenario checks state after `update` returns, not visibility during the callback; `MemoryState.update` has no re-entrancy guard (`ts/src/server/registry/state.ts:303`), and Go forbids calling back into the store from the callback (`server/internal/state/state.go:154`), so no common observation method exists. Decide the TypeScript form (or restrict `SS-9`) when writing #345.
3. `AS-3` (recorded event content): Go and Rust `AuditEvent` are fixed SDK types, so a mutant sink cannot add a field to them; decide whether `AS-3` checks only the fields the contract names. `AS-2` (sink failure): the Rust factory must build the same implementation with failure injected; the JSONL sinks return write errors in Go and Rust, the TypeScript one does not catch a throwing `write`.
4. Lifecycle: the TypeScript runners are declared `void` while `reopen` and `dispose` may be asynchronous; the Rust sketch promises `Drop` but a clean reopen needs an explicit successful `close()`; an admission lease must be released before closing (Go `Close` waits for it, TypeScript `close` refuses with an active lease). `NA-9` (no record written) needs a write observer that the TypeScript seam does not return.

### 11.1 Go resolutions (#343)

Implemented in `conformance/` (public kit) and `conformance/internal/mutants` (test-only self-checks, not importable by consumers).

1. Durable lane: NA-1..7, NA-10 (never-evict half only; the durable interface has no `Purge`), NA-11, and NA-8/9 gated on the reopen hook. NA-12 is always skipped: no public fault-injection seam yields an unknown outcome.
2. SS-9 in Go: the callback edit equals the committed pre-state plus its own edits. The TypeScript form is decided in #345.
3. AS clauses: not in Go phase 1.
4. Lifecycle: the kit owns reopen (`Reopenable[T]` and `reopenSession`); a handle is closed once on success (a failed close is retried once at cleanup) and leases are released before close. NA-9 checks the persisted high-water through the optional `ReopenAt` hook: reserve a pair at `base`, reopen the same backing identity with startup sample `base-1`; a conforming store refuses (the hook maps `durable.ErrRecoveryRequired` to `503 clock_unsafe`) or, if it opens, answers the backward probe with `503 clock_unsafe`. A plain same-base reopen cannot detect a lost high-water because the reference store re-derives it from the startup sample (`durable/store.go:188-197`). A failed `Close` is never accepted as that refusal. The no-write half of NA-9 is never executable (no write-observation seam) and is reported skipped under NA-9; without `ReopenAt` the whole check is skipped.
5. `ClientTrustState`: the fixture is a deterministic baseline (`TrustProfile`); CTS-1 uses a valid two-record alternate chain. Executed: CTS-1, CTS-3, CTS-4, CTS-6 (mismatch half), CTS-7 (equal-high-water half), CTS-10 (reopen persistence), CTS-2 (next-revision, desired-clock equality, fenced desired). Skipped under their IDs: CTS-5, CTS-8, CTS-9, the guard halves of CTS-6, the remaining halves of CTS-7, the uncertain-write half of CTS-10, and the `TrustClockCompatible` half of CTS-2. A reviewer found a fixture that isolates the stored-guard-equality half of CTS-2 (pass the wrong guard clock as the `clock` argument); not applied yet. SS-8: the `WithAdmission` mutual-exclusion half is skipped under SS-8.
6. Self-check: reference runs assert the exact executed and skipped ID sets; a mutant must produce exactly one failure carrying the target clause ID and a pinned reason, so a fixture error cannot count as a rejection. The self-check runs in the SDK CI on Linux, macOS and Windows; durable stores there need a directory owned by the test user with mode 0700 under a 0700 parent (strict Linux profile).

### 11.2 Rust resolutions (#344)

Implemented in `rust/src/conformance/` behind the cargo feature `conformance` (off by default, no new dependency); the mutants and self-checks are test-only (`#[cfg(all(test, feature = "conformance"))]`).

1. Executed: SS-1, SS-2, SS-4, SS-5, SS-6, SS-8, SS-9, SS-12 (exactly-once half only), the optional SS-10 (skipped under its ID without the reopen hook), NA-1..7, NA-10 (no live entry is evicted; `NonceAdmission` has no purge) and NA-11.
2. Not checkable through the Rust trait: SS-3 and SS-7 (`lookup` and `view` return owned values, so a consumer cannot alias store data) and the no-reentry half of SS-12. SS-11 stays retired.
3. No durable lane: the Rust durable backend is a concrete type (G-2), so NA-8, NA-9, NA-12 and the durable half of NA-10 are not implemented in Rust.
4. API: `run_state_store` and `run_nonce_admission` are synchronous functions taking factories, an injected clock and a report callback; every failure detail starts with its clause ID; `RunSummary` carries the kit contract `1.0` and the executed and skipped IDs.
5. Self-check: reference runs over `MemoryState`, `FileState` (a fresh path per factory call) and `NonceStore`; every implemented clause has a test-only mutant that must be rejected by exactly the targeted clause and reason.

### 11.3 TypeScript resolutions (#345)

Implemented in `ts/src/conformance/` as the subpath export `mcp-jack/conformance` (no test runner is imported; the runners are async and return `Promise<RunSummary>`, skips go through `onSkip`); the self-checks and mutants are test-only, in `ts/test/conformance/kit/`.

1. Executed: SS-1..7, SS-9 (sequential form), SS-12, the optional SS-10 (with the reopen hook); durable lane NA-1..5, NA-7, NA-10 (no live eviction), NA-11, and NA-8/9 with the reopen hook.
2. Skipped under their IDs: SS-8 and NA-6 (the synchronous TypeScript interfaces admit no overlapping calls), NA-12 (no public seam), the whole durable lane without the durable capability, NA-8/9 without the reopen hook, and the no-write half of NA-9 without `writeCount`. SS-11 stays retired; the volatile `NonceStore` is not a slot.
3. NA-9 uses the optional `reopenAt` hook (a reopen with a lowered startup sample), but after an ordinary same-sample reopen of the same identity, whereas Go uses a separate fresh identity straight after the reservation. A loss at the first reopen can therefore be masked (parity gap, listed below). Optional hooks that are present but incomplete are reported as skips.

### 11.4 Known oracle gaps of the Go kit v1.0

Probe facts and remaining gaps of the Go kit v1.0. A pass means these probes found no violation; it does not prove conformance.

Verified closed (one-line probe summary):

1. NA-10 volatile, purge deletion: re-admission of a purged entry at a PRE-EXPIRY supplied time (a kept-but-counted entry answers replay there, where the old post-expiry re-admission was indistinguishable).
2. NA-10 volatile, inclusive boundary: the `retainUntil == purgeNow` entry is replayed live at `now == retainUntil` BEFORE the later live probe whose opportunistic sweep may legitimately drop it; the deleted-count assertion runs after both proofs.
3. NA-10 durable, evicted reservations: EVERY interleaved live reservation is rechecked after the writes, not only the oldest.
4. NA-5 durable, lost record: kid A's original `(kid, nonce)` pair is rechecked after kid B's reservation commits.
5. NA-11, backward-now clamping: volatile uses a second pair whose retention deadline lies strictly between the two supplied samples (at the deadline itself clamped and supplied samples agree); durable lowers `Now` alone with `Timestamp` kept on a DEDICATED fresh identity seeded at `(Timestamp=base, Now=base)`, which isolates caller-clock rollback from timestamp changes — lowering both fields instead hits the durable high-water check before the timestamp-window check (`durable/store.go:463-487`). Both self-check mutants model these defects (volatile clamp mutant; durable Now-only-rollback mutant that answers fresh without consulting a clock).
6. NA-1, receipt envelope: `Version`, `DeploymentID`, store/owner generations, `Signature` echo, `RequestHash` and `IntentID` binding are validated exactly as the SDK verifier does (`server/internal/verify/admission.go:133-141`).
7. CTS-1, comparator shapes: (a) a same-length, non-extending desired chain built from the STORED records with `Revision = stored.Revision+1` — identical records, so prefix bytes cannot refuse it and only a record-count/extension predicate can; (b) a separate alternate-byte same-revision expected probe (`expected=alt1, desired=alt2`, canonical bytes differ at the current revision) that only a stored-bytes-vs-expected-encoding comparison refuses. Both are refused.
8. CTS-3, lost commit: the post-CAS `Snapshot` is compared canonically (`EncodeTrustSnapshot` byte equality) with the fully committed desired snapshot, and the guard clock with the pre-CAS tuple — replies alone no longer suffice.
9. CTS-4, dropped key/clock: the committed snapshot is compared canonically (Keys and clock included); a received snapshot that fails canonical encoding is reported under the same `Snapshot does not canonically equal` reason so mutant pinning stays exact.
10. CTS-6, stale-only probe: the mismatch half uses a same-length different-bytes snapshot (`alt1`), so a revision-only comparator fails.
11. NA-9, lost high-water: on a fresh identity, reserve at `base+10`, then `ReopenAt base+5` — strictly between the startup and post-reserve high-water. A conforming reference store refuses the reopen at `base+5` with a hook-translated 503 `clock_unsafe`; a defective lost-high-water model that ACCEPTS the open is rejected because its backward probe (Now reduced alone) returns replay/fresh, not 503 `clock_unsafe`. With `base = 0` the probe executes (reserve at `0+10`, reopen at `0+5`, valid bounds); it skip-reports only for a negative `Factory.Now()` sample.
12. CTS-10, guard halves: through the optional `kit.TrustClockControl` the probe performs TWO strictly increasing guard advances (`+5`, then `+10`), asserting each exact tuple (`HighWater` = the fresh sample, `Revision` = previous+1) and verifying the snapshot stays canonically unchanged across them; a mutant that resets the guard to the snapshot plus a SINGLE startup advance can reproduce one tuple but not two. The reopened guard is then compared with the pre-close guard. Where the capability is absent the guard-advance half is skip-reported; the committed-reopen and guard-persistence halves still execute.
13. SS-5, exact sorted multikey set; SS-8, exact set and order; SS-9, full metadata-bearing key/invite callback view; SS-12, callback invocation counters for mutating concurrent updates plus a test-only repeat mutant (an actual commit conflict is not guaranteed to be reproduced) — each with a specific mutant the probe alone rejects.
14. Fixed zero clock: with an injected clock of 0, NA-8 runs; the NA-11 forward half runs and the backward half skip-reports; NA-9 executes (item 11); no false failures.
15. Lifecycle, nil `Reopen`: a nil `Reopen` is not an error; `hookless` (`conformance/kit.go:247-253`) opens a plain session, the clause skip-reports, and the session still owns the supplied handle's cleanup close.
16. Lifecycle, failed `Close`: a failed `Close` is intentionally retried once at cleanup per the lifecycle contract (owner-releases-ownership, retry at teardown); the successful-close path closes exactly once. This is distinct from duplicate close of two independently owned handles, which the kit never performs.

TypeScript strengthened probes (one-line summary; probes in `ts/src/conformance/nonce.ts` / `ts/src/conformance/state.ts`, test-only mutants in `ts/test/conformance/kit/mutants.ts`):

1. SS-5: three keys in ONE edit in an unsorted insertion order; each key is read back by `lookup` (kid and name) and the view must be the exact sorted set with no omissions or duplicates (`SS-5-dup-view` duplicate-view mutant).
2. SS-9: full metadata-bearing key/invite callback view, compared field by field regardless of property order against arrays sorted by `kid` (`SS-9-metadata` metadata-stripping mutant).
3. SS-10: reopen generation serves the same records with metadata intact (`SS-10` abandon-fresh-file and `SS-10-metadata-loss` mutants).
4. SS-12: callback invocation counters pin mutating update callbacks (the TS probe is deliberately sequential; no concurrency claim) (`SS-12-mutating` repeat-callback mutant).
5. NA-3 (`nonce.ts:266-280`): past `retainUntil` the ORIGINAL `(kid, nonce)` pair is re-presented by cloning the original request with only `Timestamp` changed (signature, signingBytes, kid, nonce, window, caller unchanged), so only an entry-level re-reservability fault passes.
6. NA-5 (`nonce.ts:317-344`): kid A's original pair is rechecked after kid B commits on the shared nonce — this recheck ALREADY existed in the old TS probe; the targeted `NA-5-lost-A` mutant pins and re-tests that existing check, it is not a newly closed previously missed TS defect.
7. NA-9 (`nonce.ts:505-660`): the lowered-startup-sample half is a DIRECT path on a fresh dedicated identity — `reserve` at `base+10` (Timestamp = Now), ONE strict close, then `reopenAt(base+5)` with NO ordinary reopen on that identity; the separate first identity keeps the ordinary replay/write-observer half, and NA-8 remains its own fixture. `NA-9-advance-loss` mutant (accepts the lowered reopen) fails.
8. NA-10 (`nonce.ts:376-408`): later interleaved live reservations (second, third) are re-represented at one in-window point together with the first pair, so loss among interleaved entries is observed (`NA-10-interleaved` mutant).
9. NA-11 (`nonce.ts:410-446`): durable-only lowered-`now` with `Timestamp` kept is closed — the backward half re-presents the SAME pair with only the injected now decreased and requires 503 `clock_unsafe`. The Go volatile clamp case is NOT APPLICABLE: TypeScript has no volatile plugin lane.
10. NA-1 observability disposition: the receipt envelope is NOT observable — the public `DurableAdmissionOutcome` exposes no envelope fields, and the envelope half is explicitly skip-reported with a stable reason; no mutant is claimed and none exists.
11. Fixed clock zero: with an injected clock of 0, NA-8 and NA-9 (including the direct `reopenAt` path) execute, NA-11's forward half runs while its backward half explicitly skip-reports (no nonnegative lower sample); no false failures.

Still open (with reasons):

1. Volatile NA-1 executed-summary accuracy: `conformance/nonce.go:44` calls `checkAndRecord` and still runs `r.pass("NA-1")` when the result is false, while `checkAndRecord` (`conformance/nonce.go:264-270`) reports `CheckAndRecord` errors only via `t.Errorf` and then returns the replay flag. So when an adapter returns `(false, err)`, the clause fails via `t.Errorf` yet the public summary still reports NA-1 as a passed volatile check — the executed summary does not match observed behavior. Remains uncorrected (no code change here); the public summary may still include a failed volatile NA-1.
2. NA-9 no-write half: the public `server.DurableNonceStore` interface exposes no write-observation seam (counting successful `Reserve` results is not a write observer — refused calls may write internally); always reported skipped under NA-9.
3. CTS-10, uncertain-write half: no public fault-injection seam yields an uncertain write outcome; and CTS-10 remains skip-reported where the optional `TrustClockControl` capability is absent.
4. NA-12: no public fault-injection seam yields an unknown outcome.
5. CTS-5, CTS-8, CTS-9 and the remaining skipped CTS halves (guard-unavailable/unsafe precedence halves of CTS-6, remaining halves of CTS-7, `TrustClockCompatible` half of CTS-2): no public seam injects these states.
6. CTS-2, stored-guard-equality half: the public seam exists (pass a wrong/below-guard clock as the `clock` argument, which trips stored-guard equality identically) and a fixture for it has been drafted, but the fixture is NOT implemented: `conformance/truststate.go:291-301` still skip-reports the half as masked by snapshot validation. Open as fixture-not-implemented, not a missing seam.

TypeScript-only gaps (kit v1.0): no `finish()` outcome handle exists when `reserveForVerify` itself throws — the thrown error propagates without a reservable outcome to finish. (The NA-1 receipt envelope is not observable on the public `DurableAdmissionOutcome` and is skip-reported, and the durable-only NA-11 lowered-`now` case is closed with the volatile clamp case N/A — both are applicability/skipped dispositions listed above, not remaining kit defects.)

Rust kit (`rust/src/conformance/`, feature `conformance`):

Strengthened probes, each with a test-only mutant that the previous probe accepted:

1. SS-5: the exact sorted multikey set is asserted (mutant-specific rejection, including a reversed-view ordering mutant analogous to Go's reversed multi-key view — the old single-key probe could not observe sorting).
2. SS-8: the result of each of the eight concurrent updates and the exact set of their IDs are asserted (mutant-specific rejection).
3. SS-9: the full metadata-bearing callback view — keys and invites — is compared (mutant-specific rejection).
4. SS-12: mutating callback invocation counters are asserted (exactly-once half; the mutant is pinned to exactly two invocations, a skipped callback has its own message).
5. SS-10: every persisted record field is rechecked after reopen (with the reopen hook; skipped under its ID without it).
6. NA-5: kid A's original pair is also rechecked after a REPLAY of kid B's pair (the recheck after B's fresh admission already existed).
7. NA-10: six interleaved live reservations are made and every one is rechecked (no eviction; the previous probe rechecked only the oldest).
8. NA-11: a second pair whose retention deadline lies strictly between the two supplied samples rejects a clamped backward sample.
Already covered before this round: NA-3 rechecks the original pair after expiry, and the reference runs use the injected bases `0` and `7_000_000_000`.

Not applicable / open in Rust:

1. NA-10 purge-count half: N/A — the `NonceAdmission` trait has no purge.
2. Durable lane: not implemented — the Rust durable backend is a concrete reference-only type (G-2), so the NA-1 receipt-envelope check, durable no-eviction, NA-8, NA-9 and NA-12 are out of scope / unimplemented.
3. CTS: N/A — no `ClientTrustState` trait or lane exists in Rust.
4. SS-3 and SS-7: N/A — by-value return types make aliasing unobservable.
5. SS-12 reentry half: not observable through the Rust trait (stays unimplemented).
6. SS-11: retired.
