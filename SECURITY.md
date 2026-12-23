# Security policy

The protocol ships as v0.1.x with the durable-nonce and server-response-key-rotation profile implemented. It is normative and wire-frozen for the 0.1.x line: the repository owner accepted the freeze on 2026-11-16 at commit `c8ea1a0b37e68ab6dcdfb19fd0e427668cf1f343`, with one amendment accepted on 2026-12-22 before any release (enrollment proves the invite instead of sending it, [spec 03 section 3.2](spec/03-user-management.md)); see the [protocol transition policy](docs/protocol-transition.md). The release has had **no human or third-party audit**: its only reviews besides the maintainers' own are six rounds of AI source review ([record](docs/independent-review.md)). Nothing is published. Source includes Go, Rust and TypeScript SDKs plus the Go CLI, gateway and stdio bridge. See the [threat model](docs/threat-model.md), [versioning and release policy](docs/versioning.md), and [candidate documents](spec/candidate/README.md).

What is implemented now: bbolt-backed durable nonce reservation before authorization, state mutation and dispatch; an unknown durable-write outcome fails closed and is never automatically retried; server-key rotation with one fixed publication time `P` per announced key, activation `A = P + 172800` seconds, both keys valid during the overlap, a strict cutoff at the successor's activation, and explicit single-page client refresh with no hidden retry or reset. All three SDKs ship a durable nonce store, reserved before authorization, state mutation and dispatch; an unknown durable-write outcome fails closed and is never automatically retried. The durable private-file backends run on every platform under three profiles: Linux keeps its strict private-file profile (owner, mode, no symlinks, filesystem allow-list); Windows and the portable profile (macOS and every other platform) enforce the same formats, recovery rules and fail-closed behavior but leave directory privacy to the operator; on macOS, Rust flushes with `F_FULLFSYNC` and fails closed on file systems that reject it, while Go falls back to `fsync` only where the file system answers `ENOTSUP`. Details: [operations](docs/operations.md) and the [portable file profile](docs/design/portable-file-profile.md). The CLI management commands run on Linux, macOS and Windows; the gateway, bridge and events receiver do not run on Windows. Selection is explicit per deployment: the CLI gateway via the optional `durable_nonces` profile, the SDKs via their verifier configuration; when a deployment does not select it, the volatile in-memory nonce store remains the default.

## Known limitations

- Recovery after an abnormal stop (kill, OOM, power loss) is a manual procedure: all three SDKs ship the `nonce-inspect` and `nonce-reconcile-terminal` management commands (`jack` runs the Go ones), each for stores created by the same SDK. A forward clock jump latches the durable stores unsafe permanently, and no command in any SDK clears that latch. Until recovery completes, nonce and ring stores stay dirty/unknown and every entry point refuses to serve ([threat model](docs/threat-model.md), [operations](docs/operations.md)).
- One owner of nonce/ring state per deployment; no cluster or high-availability mode.
- The legacy gateway profile (the default) refuses upstream SSE answers with a signed 501 (the official TypeScript MCP server 2.4.0 answers `initialize` with `text/event-stream` even in JSON mode). The modern-capable profiles (`modern`, `both`) sign the stream when a modern request opted in with `Jack-Accept: s1`, and refuse it otherwise.
- Legacy CLI profile: bounded Streamable HTTP 2025-11-25 entered through stdio, one JSON-RPC object per POST, no sessions, no GET stream.
- Signatures cover only their defined fields and provide no confidentiality; TLS is the transport's job.
- On Windows the management commands run, but the gateway, bridge and events receiver do not (they fail closed). The SDKs are tested on Windows in CI, and their durable stores run there without privacy checks, as do the management commands: the operator runs the server under a dedicated user and protects the store directory.
- Audit delivery is best effort.
- Rust/TypeScript are covered by deterministic property/mutation tests plus a shared corpus, not coverage-guided fuzzing (Go has a bounded fuzz campaign).
- No human or third-party audit has been done; the only other reviews are AI source reviews, the last one on 2026-12-22 ([record](docs/independent-review.md)).

## Reporting a vulnerability

Please do **not** open a public issue. Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Include the affected component (specification section, Go, Rust or TypeScript SDK, CLI), a description, and a reproduction if you have one.

You can expect an acknowledgement within a few days. Fixes are developed privately and disclosed together with the advisory.

## Scope

In scope: authentication and signature validation; nonce, freshness and replay behavior (including restart and durable-backend behavior); server response-key rotation and client pin transitions; enrollment, user-key rotation and protocol-admin checks; parser or serialization differences across SDKs; the `Jack-Auth` header and canonical encoding rules; CLI/gateway/stdio bridge boundaries; and credential handling. Report suspected issues in ordinary MCP authorization too, but note that the protocol does not supply a policy engine: authorization for ordinary MCP operations is application-owned. The protocol's `admin` privilege gates only native administrative tools.

Out of scope as secrets: the deterministic test keys in `spec/fixtures/keys.json`, public keys/vectors, and sample state documents under `spec/fixtures/`. They are public test material and must never be used outside tests. Findings involving their test-only status are not production credential compromise.

No test, build, runtime probe, scan or audit is claimed for this documentation edit; verification happens in the project's CI workflows.
