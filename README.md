# mcp-jack

[![ci](https://github.com/PHPCraftdream/mcp-jack/actions/workflows/ci.yml/badge.svg)](https://github.com/PHPCraftdream/mcp-jack/actions/workflows/ci.yml)

mcp-jack is feature-complete for v0.1.0, its first release line. The code has not been independently audited. This README describes the repository as it is.

Toolchain floors: Go 1.25.0 (`go.mod`), Rust 1.88 (MSRV, `rust/Cargo.toml`), Node >= 20 (TypeScript; CI runs Node 20 and 22).

## What is in the box

| Component | Location | Notes |
|---|---|---|
| Protocol | repository root | Ed25519-signed requests and responses, replay protection with an optional durable nonce store, user management, strict-boolean admin flag, verified caller identity hand-off, audit hooks |
| Go SDK | root, `client/`, `server/`, `userkey/`, `spec/`, `durable/`, `rotation/`, `commands/` | reference implementation, client and server SDKs, embeddable management commands |
| Go CLI | `cmd/jack`, `internal/cli/` | single binary `jack`: the management commands plus gateway, bridge and events receiver |
| Rust SDK | `rust/` | `mcp-jack` crate; client and server SDKs, client HTTP transport, rotation trust store, single-page refresh HTTP client, management commands (feature `commands`) |
| TypeScript SDK | `ts/` | client, Fetch and Node server adapters, rotation trust store, bounded rotation HTTP client, management commands (`mcp-jack/commands`) |
| Spec and fixtures | `spec/` | contract documents and conformance fixtures |
| Interop harnesses | `interop/` | 3x3 request/response matrix, 3x3 rotation matrix, 3x3 encryption matrix, credential-transfer matrix, management-command identity and cross tests |
| MCP end-to-end | `tools/mcp-e2e/` | CI job against official MCP SDK clients and servers |

The repository-root Go package `jack` contains shared protocol primitives only; it is not the client or server SDK. `client/` owns signing/verification transport, connection profiles, and typed native-tool calls. `server/` owns verification, middleware, identity hand-off, nonce/state stores, native tools, and audit sinks. `userkey/` provides role-specific key and transfer utilities independently of the client package. `spec/` supplies fixture loaders and conformance data. `durable/` holds the bbolt-backed durable nonce and ring stores (private-file backend: strict profile on Linux, operator-protected directory on Windows and on the portable profile for macOS and every other platform). `rotation/` holds the rotation record/chain/page codec and the client rotation controller. This separation is intentional.

## Contract

Authenticated ordinary MCP requests pass through unchanged. The application authorizes them using the immutable verified caller identity `{kid, name, admin}` supplied by the server SDK; request headers and bodies cannot supply that identity. The strict-boolean `admin` flag (false by default) gates reserved `jack.admin.*` tools only. Protocol operations are audited by the SDKs through an optional sink; the CLI gateway writes best-effort JSON-lines audit events for audited native calls that reach the tool to process stderr (`Record`/write errors are ignored; capture stderr for retention; see [operations](docs/operations.md)). User `kind`, scopes, and the policy engine are removed; legacy registry/state records containing `kind` or `scopes` are rejected without migration or rewrite.

User-key rotation, server response-key rotation (`spec/candidate/server-key-rotation.md`), and the optional durable nonce profile are implemented. An authenticated session channel is future v0.2 direction.

### Authorization boundaries

1. `admin` protects only the built-in `jack.admin.*` operations. It does not protect application tools: every other method and tool, `tools/list` included, is forwarded for every authenticated key. A tool that is not for everyone must check the verified identity itself and refuse. Behind `jack gateway` the upstream reads that identity from `X-Jack-Kid`, `X-Jack-Name` and `X-Jack-Admin`.
2. `Mcp-Param-*` headers (modern profile) prove nothing about rights or ownership of data. Request headers are not signed, and Jack forwards these without comparing them with the arguments. Decide access from the verified identity and the signed body.
3. The server profile `both` still accepts legacy-era requests, and no mirror-header rule runs on them. Choose `modern` when every request must pass those rules ([spec 04](spec/04-modern-profile.md#3-profile-selection-and-the-era-decision)).

## Why

MCP has a good "tool plus description" model, but the practice around it is weak for privileged operations:

- clients keep tokens and keys in config files and environment variables in plain text;
- the stdio transport has no authorization: access is whoever launched the process;
- common server implementations offer one shared, optional token with no scopes, lifetime or audit trail.

Example: the embedded MCP server of `process-compose` (Apache-2.0) protects its SSE port with Host and Origin checks and an optional shared token (`PC_API_TOKEN`). There are no roles, scopes, TLS or call log. Before version 1.120.0 there was not even a Host check, so any website could drive local processes through DNS rebinding (GHSA-5gm3-9crp-6g3v).

Operations such as restart or a configuration change need more than "whoever reached the port".

## Installation

The owner publishes releases by hand ([release settings](docs/release-settings.md)): the npm package `mcp-jack`, the crate `mcp-jack` and the Go module tag `v0.1.0`. Until a version shows up there, build from source.

- **Go module** `github.com/PHPCraftdream/mcp-jack`: `go get github.com/PHPCraftdream/mcp-jack@v0.1.0`.
- **Rust crate** `mcp-jack`: `cargo add mcp-jack@0.1` ([rust/README.md](rust/README.md)).
- **TypeScript package** `mcp-jack`: `npm install mcp-jack@^0.1.0` ([ts/README.md](ts/README.md)).
- **CLI** `jack`: no binaries are distributed. Use `go install github.com/PHPCraftdream/mcp-jack/cmd/jack@v0.1.0` or `go build ./cmd/jack`.

## Management commands

The three SDKs contain the same 20 commands (keys, bootstrap, enroll, `whoami`, `key-rotate`, users, invites, nonce store, server key) behind one embeddable call: Go `commands.Run`, Rust `mcp_jack::commands::run`, TypeScript `runCommand` from `mcp-jack/commands`. `jack` runs the same Go package. A host chooses the groups it offers: `client` for a program that uses a key, `admin` for one that administers a server, `server` for one that runs a server; no choice means all, as in `jack`. They work on Linux, macOS and Windows. Contract: [spec/07-commands.md](spec/07-commands.md). Operator guide: [docs/operations.md](docs/operations.md#management-commands).

## Quickstart: Go CLI

The full flow needs a gateway and bridge, which do not run on Windows; the management commands do. On Linux and macOS, files must be owner-owned with mode 0600 inside mode 0700 directories; on Windows the operator restricts the directory. The upstream application must listen only on the configured Unix socket.

The first user enrolled with the bootstrap invite is an administrator. Keep that key for administration and give the MCP client a separate ordinary user: whoever can start the bridge can use every tool its key can reach.

```sh
# Provision the directories first; the CLI never creates them.
# 1. Generate the server response-signing key and the administrator key.
jack keygen server --secret /etc/jack/server.seed --public /etc/jack/server.public.json
jack keygen user --secret /etc/jack/admin.seed --public /etc/jack/admin.public.json

# 2. Bootstrap: create the state file and the first administrator invite (valid 900 seconds).
jack bootstrap --state /var/lib/jack/state.json --invite-file /etc/jack/invite.first

# 3. Run the gateway in front of the upstream app's Unix socket. It stays in the foreground.
jack gateway --config /etc/jack/gateway.json

# 4. In another terminal, enroll the administrator against the running gateway.
jack enroll --config /etc/jack/admin.json --invite-file /etc/jack/invite.first --name root

# 5. Create the everyday key and register it as an ordinary (non-admin) user.
jack keygen user --secret /etc/jack/agent.seed --public /etc/jack/agent.public.json
jack user-create --config /etc/jack/admin.json --public /etc/jack/agent.public.json --name agent --admin false

# 6. Check that the new key is known and is not an administrator.
jack whoami --config /etc/jack/bridge.json

# 7. Bridge: the local stdio entry an MCP client spawns.
jack bridge --config /etc/jack/bridge.json
```

Client config of the ordinary user (`/etc/jack/bridge.json`). `server_public_key` and `server_kid` are provisioned out of band from the keygen public file (`/etc/jack/server.public.json`):

```json
{
  "version": 1,
  "endpoint": "http://127.0.0.1:8080/mcp",
  "aud": "jack-gateway",
  "server_public_key": "<base64url server public key>",
  "server_kid": "<server key id>",
  "key_file": "/etc/jack/agent.seed",
  "key_format": "raw-seed",
  "call_timeout_ms": 10000
}
```

The administrator's config (`/etc/jack/admin.json`) is the same except `"key_file": "/etc/jack/admin.seed"`. Outside a trial, keep `admin.seed` where the account that runs the MCP client cannot read it (another OS account or another machine), and generate `agent.seed` where the bridge runs: `user-create` needs only its public file.

Gateway config (`/etc/jack/gateway.json`). `native_admin` lets an administrator run `user-create` through the gateway. This example uses the volatile in-memory nonce store; the optional `durable_nonces` profile needs a store created first with `jack nonce-init-unused` ([operations](docs/operations.md#nonce-store-configuration)):

```json
{
  "version": 1,
  "aud": "jack-gateway",
  "server_seed_file": "/etc/jack/server.seed",
  "state_file": "/var/lib/jack/state.json",
  "listen": "127.0.0.1:8080",
  "upstream_socket": "/var/lib/jack/upstream.sock",
  "upstream_url": "http://upstream/mcp",
  "call_timeout_ms": 10000,
  "max_concurrent": 8,
  "native_admin": true
}
```

Exact schemas and all flags: [docs/design/cli.md](docs/design/cli.md). Operator guide, including recovery after an abnormal stop: [docs/operations.md](docs/operations.md).

## Quickstart: SDK server

`server.NewHandler` wraps an MCP HTTP handler: only signed requests from registered keys reach it, and every answer is signed.

```go
// public, private: the persisted response-signing key; clients pin public.
state := server.NewMemoryState() // lost on restart, like the nonce store below
invite, err := server.BootstrapAdmin(state, time.Now().Unix(), 900, server.NativeOptions{})
// ... hand the invite to the first administrator; do not log it.
verifier, err := server.NewVerifier(server.Config{
    Aud:    "my-server",
    State:  state,
    Nonces: server.NewNonceStore(),
    Native: server.NewNativeTools(server.NativeOptions{}),
})
// ...
mcp := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    caller, ok := server.IdentityFromContext(r.Context())
    // ... authorize caller and answer the MCP request.
})
handler, err := server.NewHandler(server.HandlerConfig{Verifier: verifier, ServerKey: private}, mcp)
// ...
err = http.ListenAndServe("127.0.0.1:8080", handler)
```

The full program is `ExampleNewHandler` in package `server`.

## Quickstart: SDK client

```go
signer, err := userkey.GenerateClientKey()
// ...
c, err := client.NewClient(client.Config{
    BaseURL:   "http://127.0.0.1:8080/mcp",
    Aud:       "my-server", // "jack-gateway" for the gateway example above
    Signer:    signer,
    ServerKey: serverPubKey, // serverPubKey is the independently pinned 32-byte server public key.
})
// ...
// ctx is the caller's context. A new key is registered once with an invite code.
_, err = c.Enroll(ctx, invite, "agent", signer)
// ...
var out struct{ OK bool `json:"ok"` }
err = c.CallTool(ctx, "ping", map[string]any{}, &out)
```

The full program is `ExampleNewClient` in package `client`.

Rust client: see [rust/README.md](rust/README.md). TypeScript client: see [ts/README.md](ts/README.md).

## Server-key rotation

The server can rotate its response-signing key without re-pinning clients. One `jack server-key-announce` publishes exactly one next key with a single fixed publication time P; the successor activates at A = P + 172800 s (48 h). Both keys verify during the overlap; verification cuts over strictly when the successor activates. Clients refresh explicitly by fetching a single page; ordinary traffic never triggers a refresh, and there is no hidden retry or reset. The gateway enables it via the `server_rotation_file` profile and serves the native tool `jack.server.key` (domain `mcp-jack/server-key-rotation/min1`). Runbook: [docs/operations.md](docs/operations.md). Design: [spec/candidate/server-key-rotation.md](spec/candidate/server-key-rotation.md). The Go SDK client (`client/rotation`) accepts the public `rotationclient.ClientTrustState` interface for client trust state. `*durable.TrustStore` is the reference bbolt file-store implementation, available on Linux (strict private-file profile), Windows and the portable profile (macOS and every other platform); outside Linux the operator protects the store directory, so consumers may also supply their own `ClientTrustState` implementation.

## Encrypted sessions

Client and server can encrypt MCP bodies, stream messages and `Mcp-*` headers end to end, inside TLS or without it. Each side has one setting, `encryption`:

| Value | Server | Client |
|---|---|---|
| `off` (default) | does not know encryption | never encrypts |
| `optional` | accepts encrypted and plain requests | encrypts if the server supports it |
| `required` | refuses plain requests | never sends a plain request |

To force encryption, set `required` on both sides. The server's `required` protects its answers; only the client's `required` keeps a request from leaving in the clear. Enrollment and the opening of a session stay unencrypted: they carry no secret, but the name and the public key of a new user are visible. In `gateway.json` and in the client configuration of `jack bridge` and the management commands:

```json
"encryption": "required"
```

In the SDKs it is a field or option of the client and of the server; the wrapped handler can ask how a request arrived. Sessions live in memory: after a restart of the server a client opens a new one by itself. Specification: [spec/candidate/session-encryption.md](spec/candidate/session-encryption.md). The construction has had no independent cryptographic review.

### A port without HTTPS

With `required` on the client, `http` works to any host: the content is encrypted under keys that both sides prove with their own Ed25519 keys. No certificate, domain or certificate authority is needed; the client only has to know the server's public key beforehand.

```json
"listen": "0.0.0.0:8080",
"encryption": "required"
```

in `gateway.json`, and in the client configuration:

```json
"endpoint": "http://192.0.2.10:8080/mcp",
"encryption": "required"
```

Without `required` the gateway refuses such a `listen` address and the client refuses such an `endpoint`. A server built with an SDK listens wherever its program binds it, so set `required` there as well. An observer of the network still sees addresses, the path, sizes, times, `kid`, other HTTP headers and the name and public key of an enrollment. The client therefore refuses to send `Authorization`, `Proxy-Authorization` and `Cookie` over such a connection. Use HTTPS where this metadata matters. No proxy protects such a port from floods: the gateway limits what one address can take, but put a firewall in front of a port open to the Internet. Webhook delivery always needs `https`.

## Limitations

| # | Limitation |
|---|---|
| 1 | Recovery after a process crash or kill (OOM included) is a manual operator procedure: nonce and ring stores stay dirty/unknown and every entry point refuses to serve (fail closed) until it completes. After a power loss or OS crash an older state can come back and open normally where the file system does not keep the latest writes; startup cannot detect it. All three SDKs ship `nonce-inspect` and `nonce-reconcile-terminal`; each works only with a store of its own SDK ([docs/operations.md](docs/operations.md)). |
| 2 | One owner of the nonce/ring state per deployment; no cluster or HA mode. |
| 3 | Legacy gateway profile refuses upstream event-stream answers with signed 501; modern-capable profiles support signed streams only with `Jack-Accept: s1` (see [operations](docs/operations.md)). |
| 4 | Legacy CLI profile: bounded Streamable HTTP 2025-11-25 entered through stdio, one JSON-RPC object per POST, no sessions, no GET stream. |
| 5 | Signatures do not cover arbitrary headers and provide no confidentiality. TLS protects the connection, or encrypted sessions (off by default) do, which also hide MCP content from a component that terminates TLS, but not `kid`, sizes, timing, status or other HTTP headers. |
| 6 | The gateway, bridge and events receiver do not run on Windows; the management commands do. The SDKs are tested on Windows and macOS in CI, and their durable nonce and rotation stores run on Linux (strict profile), on Windows (Windows profile) and on every other platform (portable profile), with no privacy checks outside Linux (the operator protects the store directory). |
| 7 | Audit delivery is best effort. |
| 8 | Rust and TypeScript are covered by deterministic property/mutation tests and a shared corpus, not coverage-guided fuzzing (Go has a bounded fuzz campaign). |
| 9 | The release has had no human or third-party audit. It has had an internal pre-review ([docs/security-review-package.md](docs/security-review-package.md)) and seven rounds of AI source review, three of them multi-reviewer audits and the last one limited to encrypted sessions, none of which built or ran the project ([docs/independent-review.md](docs/independent-review.md)). |
| 10 | All three SDKs ship the durable nonce store (file-backed stores on Linux, Windows and, via the portable profile, macOS and every other platform; explicit opt-in; no privacy checks outside Linux). Operator recovery commands exist in all three SDKs; a store is readable only by the SDK that created it. |
| 11 | A forward clock jump latches the durable stores unsafe for good and no command in any SDK clears the latch, and unauthenticated load is limited only by the gateway's global admission limits; see "Operational limits to plan for" in [docs/operations.md](docs/operations.md). |

See also [docs/operations.md](docs/operations.md) and [docs/threat-model.md](docs/threat-model.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/operations.md](docs/operations.md) | operator guide, recovery runbook, rotation runbook |
| [docs/compatibility.md](docs/compatibility.md) | supported MCP revisions, modern profile and interop evidence scope |
| [docs/threat-model.md](docs/threat-model.md) | threat model |
| [docs/security-review-package.md](docs/security-review-package.md) | internal pre-review findings, SDK divergences and questions for an external reviewer |
| [docs/independent-review.md](docs/independent-review.md) | results of the AI reviews and audits: findings, coverage, dispositions |
| [docs/cross-language-conformance.md](docs/cross-language-conformance.md) | audit of what proves that Go, Rust and TypeScript behave identically: rules, shared vectors, interop coverage, gaps |
| [SECURITY.md](SECURITY.md) | security policy |
| [CHANGELOG.md](CHANGELOG.md) | repository history |
| [docs/conformance-kit.md](docs/conformance-kit.md) | user guide for the public conformance kit (Go `conformance/` package, Rust `conformance` Cargo feature, TypeScript `mcp-jack/conformance` subpath): slot coverage, minimal per-language usage and report interpretation for third-party implementors of the SDK's extension slots |
| [docs/versioning.md](docs/versioning.md) | versioning policy |
| [spec/README.md](spec/README.md) | contract specification and fixtures |
| [docs/design/](docs/design/) | historical design documents |
| [interop/README.md](interop/README.md) | interop harnesses and matrices |
| [tools/mcp-e2e/README.md](tools/mcp-e2e/README.md) | official MCP SDK end-to-end job |
| [ts/README.md](ts/README.md) | TypeScript SDK |
| [rust/README.md](rust/README.md) | Rust SDK |

## Modern profile

The MCP 2026-07-28 modern profile adds validated metadata mirrors, optional signed streams, and Events webhooks while preserving the existing v1 request/JSON-response bytes. See [compatibility and profile scope](docs/compatibility.md).

## Checks

Standing CI lanes (`ci.yml`): go (ubuntu, windows, macos), go and Rust compile checks for FreeBSD and Go and Rust tests on FreeBSD, go race, Go CLI binary process qualification, Go CLI native Darwin process qualification, Go CLI portable artifact qualification, fixture freshness, layout lint, release tooling checks, rust (ubuntu, windows, macos), rust 1.88 check, ts (ubuntu, windows, macos at node 20/22), the 3x3 interop, rotation, modern-profile, webhook, stream, durable-nonce and credential-transfer matrices, stream harness self-test, management-command identity tests (Linux and Windows) and cross test, official MCP SDK end-to-end jobs (compat and modern), rmcp embedding (ubuntu, windows), consumer ts/rust/go and placeholder publish dry run. Separate workflows: coverage (go/rust/ts), bounded Go fuzz campaign, licences, spec fixtures, and 13 vulnerability scan jobs (govulncheck in three modes on the root module and on two nested Go modules, cargo-deny advisories on four Cargo graphs, npm audit on four npm graphs). These are configured checks, not claimed results.

## Licence

Licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT licence](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work, as defined in the Apache-2.0 licence, shall be dual licensed as above, without any additional terms or conditions.

## Name

The name `mcp-jack` was checked on 2026-11-05: no package with that name exists on npm, crates.io or PyPI, GitHub has no user or organisation `mcp-jack` and no repository with that exact name, and a web search found no exact match.
