# Rust security dependency upgrade

**Review baseline:** `42c4256` (as supplied by the parent), 2026-11-09. This note records the narrowly scoped Rust security migration; it is not a release approval, vulnerability acceptance, or claim of a green CI run. It distinguishes observed manifest/source and published upstream metadata from parent-reported CI status and from checks that remain pending. No local build, test, scan, package, or dependency-resolution command was run for this documentation change.

## Task #284 dependency update (2026-11-29)

`rust/Cargo.toml` now declares `ed25519-dalek = 3.0.0` with `fast` and `zeroize` (3.0.0 has no `std` feature), `sha2 = 0.11`, and `hmac = 0.13`. Hickory resolver/net/proto use caret lower bounds `0.26.3`; Linux `rustix` uses caret lower bound `1.1.6`. The exact `time` pin and other existing exact pins were unchanged by that task; the pin later moved from `=0.3.47` to `=0.3.55` (a newer release of the same line, so the 0.3.47 parser fix still applies). Targeted `cargo update` invocations updated `rust/Cargo.lock`, `interop/rust/Cargo.lock`, and `tools/rmcp-embedding/Cargo.lock`; the SDK lock resolves one `curve25519-dalek 5.x` and no 4.1.3. The RUSTSEC-2026-0620 advisory exception and the dev profile override for curve25519-dalek 4.1.3 were removed; the curve25519-dalek 5.x optimization remains.

The SDK `cargo check --all-features` passed after changing the `KeyInit` import to `hmac::digest::KeyInit`. The three specified clippy gates, three fmt checks, and `node tools/layout/check-layout.mjs --root .` passed on Windows. Tests were not run, and Linux-gated code was not compiled.

## Approved scope and historical dependency boundary

The product Rust crate is `rust/Cargo.toml` (there is no repository-root `Cargo.toml` or Cargo workspace). The following dependency boundary describes the 2026-11-09 review baseline; task #284 changes are summarized above. The crate declares Rust 1.88 as its MSRV. Its edition remains 2021, version remains 0.1.0, and `publish = false` remains in force. Default features remain empty. Hickory dependencies were optional and activated only by `client-http`:

- `hickory-resolver = 0.26.1`, with default features disabled and only `tokio` and `system-config` enabled;
- `hickory-net = 0.26.1`, with default features disabled and only `tokio` enabled;
- `hickory-proto = 0.26.1`, with default features disabled.

At that review baseline, these were exact direct versions, not merely compatible minimums. Resolver 0.26.1 itself declared Hickory net and proto with upstream `^0.26.0` ranges. The exact optional direct dependencies selected 0.26.1 in fresh consumer resolutions at that time. No DNSSEC, DNS-over-TLS/HTTPS/QUIC, or other Hickory feature was enabled by that manifest. The development dependency was exact `time = 0.3.47`, with default features disabled and only `std` and `parsing`; test-only `rcgen = "0.13"` was retained. `time` 0.3.47 requires `time-core = 0.1.8`.

At the 2026-11-09 baseline, `rust/Cargo.lock` was the tracked root product crate's lockfile, confirmed by the parent's `git ls-files --error-unmatch rust/Cargo.lock` check. Its then-current contents locked Hickory resolver/proto 0.25.2 and `time` 0.3.45, with `time` reached through development dependencies `rcgen 0.13.2` / `yasna 0.5.2`; task #284 subsequently updated the lockfile as noted above. This is not a repository-root lock or an inactive lock snapshot. A downstream consumer of this library does not use the dependency's lockfile; its resolution is independent.

At the 2026-11-09 baseline, the parent should choose and run the permitted targeted metadata-resolution route, proposed as `cargo +1.88.0 metadata --manifest-path rust/Cargo.toml --all-features --format-version 1` (not run at that checkpoint). Verify that the resolved graph contains exactly Hickory resolver/net/proto 0.26.1, `time` 0.3.47, and `time-core` 0.1.8, while preserving current unrelated versions except changes necessary for the dependency closure. Do not invent hashes, edit the lockfile manually, or bypass an advisory result with an ignore. The consumer graph is separate. Rust 1.88 compatibility beyond declared upstream metadata remains unverified until CI.

## Hickory API port and transport guarantees

The 0.26 migration moves the runtime `Spawn` and `RuntimeProvider` APIs from proto to net. In 0.26.1, the background spawn future's output is unit; resolver construction takes a provider directly, and `build()` returns `Result<Resolver<OwnedRuntime>, NetError>` for this provider. The current implementation maps builder and lookup errors, and separately observes HTTP-driver errors. It does not invent a DNS task error channel: a successful join of the wrapped unit-output DNS future does not prove that a DNS exchange succeeded.

| API surface | Current call/contract and source |
|---|---|
| Runtime spawn/provider | `hickory_resolver::net::runtime::Spawn::spawn_bg` accepts a `Send + 'static` future with `Output = ()`; `RuntimeProvider` supplies the runtime handle and IO types. The implementation owns spawns in its `TaskHandle` and delegates IO to `TokioRuntimeProvider`. [hickory-net 0.26.1 runtime source](https://docs.rs/hickory-net/0.26.1/src/hickory_net/runtime.rs.html) |
| Resolver builder | `Resolver::builder_with_config(dns.config, provider)` receives the provider directly; `.build()` is fallible and maps to a `TransportError`. The resulting type is `Resolver<OwnedRuntime>`. [hickory-resolver 0.26.1 resolver source](https://docs.rs/hickory-resolver/0.26.1/src/hickory_resolver/resolver.rs.html) |
| Test nameserver | `NameServerConfig::udp(peer.ip())` initializes a UDP server entry; the test sets `connections[0].port = peer.port()` to direct DNS to its custom UDP socket. [hickory-resolver 0.26.1 config source](https://docs.rs/hickory-resolver/0.26.1/src/hickory_resolver/config.rs.html) |
| Test DNS message | `Message::new(request.metadata.id, MessageType::Response, OpCode::Query)` carries the request ID; public `queries` and `metadata` are read/set by the test, including recursion flags. [hickory-proto 0.26.1 message source](https://docs.rs/hickory-proto/0.26.1/src/hickory_proto/op/message.rs.html) |

The HTTP transport retains its owned-task lifecycle, absolute 15-second default round-trip deadline, 64-task cap, abort-and-join cleanup, and explicit operation/cleanup error handling. System DNS configuration, hosts, and roots are snapshotted at builder time. There is no detached default Tokio handle, blocking DNS fallback, new unsafe code, crypto-provider change, proxy, retry, connection pool, or public API redesign. TLS continues using rustls with the ring provider and certificate/hostname verification. Cleanup is explicit; it is not delegated to asynchronous `Drop`.

`run_owned` completes the operation, then `drain` closes spawn control, records results from completed tasks, aborts every still-running child, and joins every registered task while collecting its result. Only after `drain` completes does `finish_operation` resolve operation versus cleanup. If cleanup alone fails after a successful operation, that failure is returned. If both fail, a primary `Transport` or `Client` error retains its class and gains the cleanup diagnostic. For primary `Streaming`, `Unauthenticated`, or `Protocol` errors, the exact variant and payload are preserved; because the unchanged `TransportError` enum has no secondary-diagnostic channel, the cleanup diagnostic cannot also be returned and is not logged or stored elsewhere. There is no public API, logging, or dependency change. These are source and test-oracle descriptions, not runtime verification.

## Published provenance and static source review

Published docs.rs Cargo metadata was reviewed for the four pinned crate releases. Each Hickory 0.26.1 crate declares edition 2021, `rust-version = 1.88`, `build = false`, and license `MIT OR Apache-2.0`. Their docs.rs VCS metadata identifies the same upstream commit with crate-specific paths:

| Crate/version | Declared Rust / edition | docs.rs VCS provenance |
|---|---|---|
| `hickory-resolver 0.26.1` | 1.88 / 2021 | `f09321075b1f97902b7bc4ca4ffda7816fcf2971`, `crates/resolver`; [published Cargo.toml](https://docs.rs/crate/hickory-resolver/0.26.1/source/Cargo.toml), [.cargo_vcs_info.json](https://docs.rs/crate/hickory-resolver/0.26.1/source/.cargo_vcs_info.json) |
| `hickory-net 0.26.1` | 1.88 / 2021 | `f09321075b1f97902b7bc4ca4ffda7816fcf2971`, `crates/net`; [published Cargo.toml](https://docs.rs/crate/hickory-net/0.26.1/source/Cargo.toml), [.cargo_vcs_info.json](https://docs.rs/crate/hickory-net/0.26.1/source/.cargo_vcs_info.json) |
| `hickory-proto 0.26.1` | 1.88 / 2021 | `f09321075b1f97902b7bc4ca4ffda7816fcf2971`, `crates/proto`; [published Cargo.toml](https://docs.rs/crate/hickory-proto/0.26.1/source/Cargo.toml), [.cargo_vcs_info.json](https://docs.rs/crate/hickory-proto/0.26.1/source/.cargo_vcs_info.json) |
| `time 0.3.47` | 1.88.0 / 2024 | `d5144cd2874862d46466c900910cd8577d066019`, `time`; [published Cargo.toml](https://docs.rs/crate/time/0.3.47/source/Cargo.toml), [.cargo_vcs_info.json](https://docs.rs/crate/time/0.3.47/source/.cargo_vcs_info.json) |

The `time` upstream crate is edition 2024; this does not change this crate's edition 2021. Published-source observations do not prove the selected target graph builds, that every transitive package is compatible, or that local code is correctly ported.

## Advisory rationale and limits

The upstream RustSec advisory pages and published patched sources were reviewed for the earlier Hickory 0.26.1 and `time` 0.3.47 baseline. The evidence explained the selected lower bounds at that time; it is not dynamic exploit testing or proof that every advisory scanner will return clean.

| Advisory | Published scope and static fix evidence | Feature/reachability and verification limits |
|---|---|---|
| [RUSTSEC-2026-0118](https://rustsec.org/advisories/RUSTSEC-2026-0118.html), NSEC3 closest-encloser loop | The advisory describes a cross-zone NSEC3 closest-encloser loop, historically in proto and migrated to net. Hickory net 0.26.1's [`nsec3.rs`](https://docs.rs/hickory-net/0.26.1/src/hickory_net/dnssec/nsec3.rs.html) initializes encloser candidates only when `soa.zone_of(query.name())`; otherwise iteration begins at `None` (published source around lines 601–611). | RustSec says the vulnerable validator path requires DNSSEC support and runtime validation. This crate's selected Hickory features do not enable `dnssec-ring`/`dnssec-aws-lc-rs`; that alone does not prove every downstream configuration or reachability. No project-specific NSEC3 proof-validation test is claimed. Review the actual CI advisory result; do not suppress findings. |
| [RUSTSEC-2026-0119](https://rustsec.org/advisories/RUSTSEC-2026-0119.html), DNS compression CPU exhaustion | The advisory's affected encoding path is addressed in proto 0.26.1. Published [`encoder.rs`](https://docs.rs/hickory-proto/0.26.1/src/hickory_proto/serialize/binary/encoder.rs.html) still uses a candidate `Vec` and linear lookup, but bounds stored candidates with `COMPRESSION_CANDIDATE_LIMIT = 64`; [`name.rs`](https://docs.rs/hickory-proto/0.26.1/src/hickory_proto/rr/domain/name.rs.html) also defines `COMPRESSED_NAME_LIMIT = 120` for attempts. This is a bounded-candidate mitigation, not a replacement hash map or proof of constant-time encoding. | Live DNS/TLS transport tests do not construct this encoder workload or prove a CPU bound. No performance/timing or version-string oracle is claimed. The pinned proto version is upstream's patched release, subject to full dependency/advisory review. |
| [RUSTSEC-2026-0009](https://rustsec.org/advisories/RUSTSEC-2026-0009.html), RFC 2822 recursive comments in `time` | The advisory affects RFC 2822 parsing; 0.3.47 adds a recursion-depth limit. Published [`rfc2822.rs`](https://docs.rs/time/0.3.47/src/time/parsing/combinator/rfc/rfc2822.rs.html) sets `DEPTH_LIMIT` to 32 and returns `None` at the limit, making excessive nesting a parse failure rather than unbounded recursion. | `rust/tests/server/time.rs` now checks ordinary and shallow valid parses, depth 31 acceptance, and depth 32 rejection. It is an ordinary parse-error regression, not a stack-crash test. The test is written but uncompiled and unrun. |

Advisory metadata, features, and published source establish different facts: a package/version may appear in advisory data even when the vulnerable feature is not selected; a disabled feature is not a universal statement about downstream consumers; and static source inspection is not proof of runtime reachability or exploit resistance. The existing cargo-deny policy had no advisory-ignore authorization for this migration at the 2026-11-09 baseline. Task #284 removed the RUSTSEC-2026-0620 ignore; do not describe an unresolved scanner finding as accepted or eliminated until parent lock reconciliation and CI results.

## Review risks and concrete source anchors

The following anchors refer to the current reviewed source. Line numbers may shift slightly; function/test identifiers are the stable review targets.

- **A1 — provenance, exact pins, and lock:** `rust/Cargo.toml:5` (MSRV), `:18` (feature boundary), and `:57-68` (exact optional Hickory pins and development dependencies at the 2026-11-09 baseline); published Cargo metadata/VCS links above; parent targeted resolution of `rust/Cargo.lock`. The tracked lock was stale against the changed manifest at that historical checkpoint; current task #284 changes are summarized above.
- **B3 — cancellation and terminal deadline:** `checked_deadline` at `rust/src/client/network/http_transport/mod.rs:266-270`, `run_owned` at `:399-436`, and `perform` at `:469-475`; `stalled_dns_obeys_deadline_and_releases_socket` in that module's tests. The single absolute deadline is retained; DNS timeout coverage captures the query and verifies the client-side UDP socket can be rebound after termination.
- **B21 — owned spawn, abort/join, and errors:** `TaskHandle::spawn_bg` at `rust/src/client/network/http_transport/mod.rs:140-157`, `OwnedRuntime` at `:159-187`, `record_task_result` at `:189-199`, `drain` at `:201-233`, and `run`/`perform` at `:440-475`. Unit-output DNS background futures expose no result channel; resolver build and lookup failures are mapped, and the HTTP connection-driver error is collected. `owned_task_error_and_primary_error_survive_cleanup` (module tests, `:756`) and `simulated_resolver_error_mapper_and_cleanup_unit_joins_owned_tasks` (module tests, currently `:940`) cover cleanup/error formatting and an injected mapper call; neither executes a genuine failing resolver build.
- **B22 — no async `Drop`; explicit drain:** `run_owned` explicitly invokes `drain` at `rust/src/client/network/http_transport/mod.rs:399-436`; tests `task_owner_drain_aborts_and_closes_spawn_control` (`:734`) and `closed_spawn_and_task_overflow_are_reported` (`:882`) exercise a started pending task's drop on drain, closure/late spawn, and overflow.
- **C7 — optional/default-free graph and no dev leakage:** `rust/Cargo.toml:14-18` (features), `:57-68` (optional Hickory declarations and `[dev-dependencies]`); confirm with resolved metadata/consumer checks. `time` and `rcgen` are test/development dependencies.
- **F2 — TLS/DNS snapshot and deadline:** `HttpTransportBuilder::build` at `rust/src/client/network/http_transport/mod.rs:72-114`, TLS setup at `:526-545`, and `perform` at `:469-475`; `injected_hosts_snapshot_is_used_when_system_hosts_are_disabled` (`:973`), `stalled_dns_obeys_deadline_and_releases_socket`, and `private_dns_resolves_and_trusted_tls_round_trip_succeeds` (`:1053`) in its unit tests; `tls_positive_path_signed_round_trip`, `unknown_ca_refused_as_transport_error`, and `hostname_san_mismatch_refused_as_transport_error` in `rust/tests/client/http_transport/`. These exercise injected hosts, private DNS with trusted TLS plus unknown-CA and SAN rejection. They are integration regressions, not DNSSEC proof-validation evidence.
- **F3 — owned-resource cleanup and combined failures:** `drain` at `rust/src/client/network/http_transport/mod.rs:201-233`, `append_cleanup_failure` at `:238-248`, `finish_operation` at `:251-261`, and `run_owned` at `:399-436`; `owned_task_error_and_primary_error_survive_cleanup` (module tests, `:756`), `typed_primary_classification_and_payload_survive_cleanup` (currently `:800`), and `run_owned_joins_failed_and_pending_tasks_with_typed_primary` (currently `:841`). The typed oracle asserts exact `Streaming`, `Unauthenticated` payload, and `Protocol` payload/source preservation; it does not accept typed errors flattened to `Transport`. The join oracle supplies a completed failing child and a started pending child; it asserts the typed primary, pending-task drop marker, owner closure, and empty task set. Completed `Err` reporting is covered separately by `owned_task_error_and_primary_error_survive_cleanup`. These are written test expectations, not independently run mutations.

The current files contain the migration and regressions, but every test remains written/uncompiled/unrun and no mutation was executed. Concrete source oracles and counterfactuals:

| Test in current tree | Oracle in source | Mutation/regression caught; limits |
|---|---|---|
| `rfc2822_rejects_nesting_at_the_recursion_guard` (`rust/tests/server/time.rs`) | Depth 31 parses; depth 32 fails. | Removing the parser depth guard should make depth 32 accepted (or otherwise cease to reject at the guard). This is parse-error coverage, not stack-crash testing. |
| `encoder_caps_compression_candidates_and_compression_attempts` (`rust/src/client/network/http_transport/mod.rs:1009`) | Candidate index 63 (64th) is present; index 64 (65th) is absent. For repeated `n0.`, emission 120 is compressed as `[0xc0, 0]`; emission 121 is uncompressed as `[2, b'n', b'0', 0]`. | Removing the candidate cap makes the 65th candidate available. An earlier attempt cutoff makes emission 120 uncompressed; removing the cutoff lets emission 121 compress. This catches a premature cutoff as well as missing enforcement at the upper boundary. Encoder coverage only; the test is uncompiled and unrun, and this is not DNSSEC evidence. |
| `injected_hosts_snapshot_is_used_when_system_hosts_are_disabled` (`rust/src/client/network/http_transport/mod.rs:973`) | Injected `127.0.0.42 hosts-only.test` resolves while system hosts are disabled and resolver upstream configuration is empty. | Losing injected hosts support or requiring an upstream for this lookup breaks the oracle. |
| `task_owner_drain_aborts_and_closes_spawn_control`; `closed_spawn_and_task_overflow_are_reported` (`rust/src/client/network/http_transport/mod.rs:734,882`) | A started pending spawn is dropped by drain and task state empties; closure/late spawn and exceeding 64 admitted tasks are reported, with admitted tasks dropped at drain. | Failure to abort/join, failure to mark closed, or ignoring overflow/late spawn breaks the relevant checks. |
| `owned_task_error_and_primary_error_survive_cleanup` (`rust/src/client/network/http_transport/mod.rs:756`) | A completed `Err(Transport("driver failure"))` survives drain; simultaneous primary transport and cleanup errors retain the primary prefix and include the cleanup diagnostic. The client case asserts both `Err(TransportError::Client(...))` before conversion and the existing `Err(ClientError::Client(...))` after conversion. | Ignoring completed `Ok(Err(_))`, changing the primary transport/client class, or discarding cleanup failure breaks an assertion. |
| `typed_primary_classification_and_payload_survive_cleanup` (`rust/src/client/network/http_transport/mod.rs:800`) | With cleanup failure, exact primary `Streaming`, `Unauthenticated { status: 401 }`, and `Protocol` payloads survive; the protocol `JackError` remains available as the `ClientError` source. | Replacing typed-preserving branches with the former flatten-to-`Transport` behavior breaks the transport-level and `ClientError` assertions, including the protocol source check. Cleanup diagnostics cannot be reported alongside these unchanged enum variants. |
| `run_owned_joins_failed_and_pending_tasks_with_typed_primary` (`rust/src/client/network/http_transport/mod.rs:841`) | Supplies a completed failing child and a started pending child; asserts the typed primary remains `Streaming`, the pending child's drop marker is set, spawn control is closed, and the task set is empty. Completed `Err` reporting is covered separately by `owned_task_error_and_primary_error_survive_cleanup` (`rust/src/client/network/http_transport/mod.rs:756`). | Skipping cleanup breaks the pending marker/closed/empty checks; flattening the typed primary breaks its equality oracle. These are source-level mutation expectations, not executed mutation results. |
| `simulated_resolver_error_mapper_and_cleanup_unit_joins_owned_tasks` (`rust/src/client/network/http_transport/mod.rs:940`) | Injects a simulated `NetError` directly into the mapper within `run_owned`; checks its formatted transport error and that a started pending owned task is dropped. | This is mapper/cleanup **unit** coverage: it checks mapper formatting and cleanup, but deleting the production `.map_err(map_resolver_build_error)` at `http_transport.rs:462` would leave this test green. A genuine failing `Resolver::builder_with_config(...).build()` cannot be injected without broadening the production graph/interface. In published Hickory resolver 0.26.1 [`resolver.rs`](https://docs.rs/hickory-resolver/0.26.1/src/hickory_resolver/resolver.rs.html), lines 495–577 show the only recoverable build error propagation is `TlsConfig::new()?` at line 529, gated by `__tls`; this crate selects `tokio`/`system-config` without resolver TLS or DNSSEC. `builder_with_config` (lines 120–135) does not read system configuration; system config is separately read before resolver construction. `ResolveHosts::Never` constructs empty `Hosts`, while `Always`/`Auto` use `unwrap_or_default` (lines 565–568); provider DNS/network failures occur during lookup. The DNSSEC build branch does not introduce this `Err`. Keep the production fallible mapping boundary for future compatibility/unification; do not treat this unit oracle as production-boundary coverage. |
| `stalled_dns_obeys_deadline_and_releases_socket` (same unit-test module) | Captures and parses the DNS query, checks absolute deadline failure, joins the client, and rebinds the captured local UDP socket. | Regression for bounded stalled DNS and socket release, not DNSSEC proof validation. |
| `private_dns_resolves_and_trusted_tls_round_trip_succeeds` (`rust/src/client/network/http_transport/mod.rs:1053`) | Private UDP DNS response permits a trusted TLS round trip. | A cross-layer private DNS/trusted-TLS regression, not DNSSEC proof validation. |
| `tls_positive_path_signed_round_trip`, `unknown_ca_refused_as_transport_error`, `hostname_san_mismatch_refused_as_transport_error` (`rust/tests/client/http_transport/`) | Retain the signed trusted-TLS success plus unknown-CA and trusted-CA/wrong-SAN rejection cases. | These are certificate-chain/name verification regressions, not DNSSEC proof validation. |

## Validation record and required acceptance

The current task #284 checks and dependency changes are summarized at the top; the validation record and table below preserve their 2026-11-09 acceptance snapshot.

At the 2026-11-09 checkpoint, no local executable commands, builds, tests, mutation runs, scripts, package operations, scans, or dependency resolution were run for the documentation update. Source and tests had landed in the reviewed working tree, but they were uncompiled and unrun. No runtime verification, green CI, eliminated advisory, release authorization, or vulnerability-free claim was made. The only parent status available then was a report that Rust run `42688352991` explicitly found `hickory-proto 0.25.2` for RUSTSEC-2026-0118 and RUSTSEC-2026-0119, and `time 0.3.45` for RUSTSEC-2026-0009; no CI receipt or logs were fetched. Parent-reported Go and npm scan results did not establish Rust acceptance.

In the current `.github/workflows/ci.yml`, the MSRV and Rust consumer lanes are explicitly pinned to 1.88.0. The stable Rust full CI jobs and the other workflow jobs remain unchanged. Required acceptance remains:

| Gate | Required scope | Status |
|---|---|---|
| Targeted product resolution | Parent-owned metadata resolution from `rust/Cargo.toml`; verify Hickory trio 0.26.1, `time` 0.3.47, `time-core` 0.1.8, unrelated versions preserved except necessary closure, and update the root-crate lock through Cargo | Not run here; pending parent resolution |
| Rust formatting, lint, and tests | Formatting check; locked clippy across all targets/features; locked all-feature tests on Linux and Windows | Not run here; parent-reported Rust run failed on old locked packages |
| Core/feature isolation | Linux core tests with no default features; isolated `client-http` library check | Not run here |
| MSRV | Rust 1.88.0 check across all targets and features | Not run here; current CI lane is pinned to 1.88.0 |
| Fresh packaged consumer | Rust 1.88.0 standalone consumer of the `.crate`, with fresh resolution distinct from the product lock; default, `client-http`, and `server-http` paths | Not run here; current consumer lane is pinned to 1.88.0 |
| Cross-SDK interoperability | Existing Go/Rust/TypeScript interoperability and credential-transfer matrices | Not run here |
| Dependency policy | Full all-target resolved metadata, licenses, and online advisory checks under existing policy; no ignores | Not run here; treat resolution/database errors as incomplete, not clean |
| Security regressions | Review and execute the time parser, encoder-bound, owned-task, cleanup, DNS/TLS, and deadline regressions | Written but uncompiled/unrun; no mutation executed |

A locked CI success, fresh-consumer success, advisory result, or cross-platform result must come from actual parent workflow receipts after targeted lock resolution. No green result, release authorization, deployment recommendation, or vulnerability-free claim follows from this source review alone.

## Parent integration receipt — 2026-11-09

The worker-handoff statements above describe its pre-resolution snapshot. Parent confirmed that `rust/Cargo.lock` is tracked, copied the reviewed nine-file package into the foundation integration worktree, and ran `cargo +1.88.0 metadata --manifest-path rust/Cargo.toml --all-features --format-version 1` successfully without compilation or tests. Cargo generated the lock update; no lock entries or checksums were invented. The resolved versions were Hickory resolver/net/proto 0.26.1, `time` 0.3.47, and `time-core` 0.1.8. Existing unrelated package versions remained unchanged; the changed rand/rand_core and num-conv versions and additional packages belong to the new Hickory/time dependency closure. Removed packages are no longer required by that closure.

Resolved Hickory features are resolver `system-config,tokio`, net `tokio`, and proto `access-control,std`; no Hickory TLS or DNSSEC feature is selected. The new platform-specific JNI and SystemConfiguration dependencies appear in all-target metadata; their presence does not mean they activate on every platform. Reviewed published metadata for the selected Hickory/time packages requires Rust 1.88; the inspected new dependency license expressions have permitted MIT/Apache-2.0 alternatives. Metadata is not a passing license-policy scan, build, test, or advisory receipt.

Parent ran `cargo +1.88.0 fmt` and `git diff --check` successfully. Typed-primary precedence and its distinguishing regressions were personally inspected, including preservation through public `ClientError` conversions. The mapper-only resolver test remains explicitly limited. Full exact-head CI, MSRV, cross-platform tests, fresh consumer, licenses and advisories remain pending. These receipts supersede the pre-resolution status only; they do not establish runtime acceptance.

## Historical dependency graph of the client-http integration

Moved from `rust/README.md`.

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

Retained optional TLS/core packages from the prior client-http graph: `rustls@0.23.46` (Apache-2.0 OR ISC OR MIT; 1.71), `rustls-pki-types@1.15.1` (MIT OR Apache-2.0; 1.60), `rustls-webpki@0.103.16` (ISC; 1.71), `webpki-roots@1.0.11` (CDLA-Permissive-2.0; 1.71), `ring@0.17.14` (Apache-2.0 AND ISC; 1.66), and `untrusted@0.9.0` (ISC; undeclared). The separately retained test dependency `tokio-rustls@0.26.6` is MIT OR Apache-2.0 (1.71); test-only `rcgen@0.13.2` declares no MSRV. These figures are solely the historical graph's metadata; they do not establish the current graph's MSRV. The current MSRV is 1.88.

License-policy notes: the existing global allowlist is Apache-2.0, MIT, BSD-3-Clause, Unlicense, and Unicode-3.0. Expressions with OR alternatives are satisfied through their permitted MIT/Apache-2.0 or Unicode-3.0 branches; this is not a claim that BSD-2-Clause, LGPL, or Zlib is allowlisted. The four existing approved, version-bounded exceptions are unchanged: `ring@0.17.x` (ISC), `untrusted@0.9` (ISC), `rustls-webpki@0.103.x` (ISC), and `webpki-roots@1.0.x` (CDLA-Permissive-2.0). The CDLA-licensed WebPKI root data requires retaining its license text when redistributing bundled roots. No license-policy tool or advisory check was run; advisory status is UNKNOWN. This is metadata-based inventory, not legal advice or license-text audit. The existing TLS 1.2/1.3 feature configuration is unchanged.
