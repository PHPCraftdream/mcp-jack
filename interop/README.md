# mcp-jack interop harness

This document describes the current harness contract and test obligations. The request, rotation and credential-transfer matrices run in CI; historical acceptance receipts for earlier baselines are recorded in [`docs/readiness.md`](../docs/readiness.md) and CHANGELOG.md. The current scenario oracle is [`scenarios.json`](scenarios.json); the independent credential-transfer oracle is `spec/fixtures/user-key-transfer.json`.

Current protocol contract: authenticate the exact request, then forward authenticated ordinary MCP traffic unchanged with the immutable verified identity `{kid, name, admin}` available to the application handler. Protocol `admin` gates reserved `jack.admin.*` tools only; ordinary MCP authorization belongs to the application. Legacy user/state `kind` and `scopes` fields are rejected without migration or rewrite. There is no policy engine or policy-file input. Do not use retired policy/scopes examples as current behavior.

## 1. Purpose

The request matrix checks Go, Rust and TypeScript clients against each server language. It preserves exact signing parity, live freshness and replay checks, independently pinned server-key verification, signatures on authenticated answers, identity forwarding, native admin behavior, and last-active-admin protection. The transfer matrix in section 11 is a separate, local credential import/export contract; it is not a request scenario or network issuance feature.

Normative protocol sources are `spec/01-authentication.md`, `spec/02-authorization.md`, and `spec/03-user-management.md`. This README pins executable harness details; `docs/design/interop.md` records the current boundary and pending status.

## 2. Layout

```text
interop/
  README.md                         this contract
  scenarios.json                    current request scenarios and expected outcomes
  sign-cases.json                   8 exact signing-byte oracle cases
  run.mjs                           request matrix, sign/verify phases, fake self-test
  rotation.mjs                      rotation matrix, self-test, fake driver
  targets.json                      Go, Rust and TypeScript executable argv
  transfer.mjs                      independent credential-transfer matrix
  transfer/{checks,fixtures,matrix,process,self-test,lifecycle-test}.mjs
  transfer/cases/{public,refusals,trust}.mjs
  tools/gen-sign-cases.mjs           signing-vector generator/checker (not run here)
  tools/transfer-child.mjs           transfer lifecycle self-test child
  tools/fakes/fake-{client,server}.mjs  request-harness self-test only; not SDKs
  tools/fakes/rotation-fake.mjs      rotation fake peer (page/page-tamper/old-key)
  tools/fakes/fake-rotation-{server,client}.mjs  rotation self-test fakes; not SDKs
  tools/fakes/fake-durable-{server,client}.mjs   durable self-test fakes; not SDKs
  go/{server,client,transfer}/       Go integration executable sources
  go/{rotationserver,rotationclient}/  Go rotation executable sources
  rust/src/bin/interop*.rs           Rust integration executable sources
  ../ts/src/interop/*.ts             TypeScript integration executable sources
```

`targets.json` maps Go to `interop/bin/go-{server,client,transfer}`, Rust to `interop/rust/target/release/interop-{server,client,transfer}`, and TypeScript to `node ts/dist/interop/{server,client,transfer}.js`. The `rotation_server`/`rotation_client` roles use the same Go, Rust and TypeScript rotation executables (`interop/bin/go-rotation-{server,client}`, the Rust `interop-server`/`interop-client` binaries with `--mode rotation-server|rotation-client` pre-args, and `ts/dist/interop/rotation-{server,client}.js`). These are build/output paths, not claims that binaries currently exist. On Windows, the request harness tries `.exe` for a missing binary path. Target-file relative paths resolve from the repository root; a bare command is resolved on `PATH`.

Build instructions (not executed for this documentation update):

```sh
go build -o interop/bin/go-server ./interop/go/server
go build -o interop/bin/go-client ./interop/go/client
go build -o interop/bin/go-transfer ./interop/go/transfer
go build -o interop/bin/go-rotation-server ./interop/go/rotationserver
go build -o interop/bin/go-rotation-client ./interop/go/rotationclient
cargo build --manifest-path interop/rust/Cargo.toml --locked --release
npm --prefix ts run build
```

The Rust harness is a separate, unpublished crate in `interop/rust/`, not part of the product SDK crate in `rust/`; the product crate has no `interop` feature. Building the harness crate directly produces the server, client, and transfer executables at `interop/rust/target/release/interop-{server,client,transfer}`. The same server/client binaries run the rotation modes listed above. TypeScript output is built from `ts/src/interop/`. Go outputs must be placed where `targets.json` points (or the targets file adjusted). The stream runner explicitly limits only `durable-stream` to Linux; rotation-stream has no platform gate in the runner. These runner facts do not imply that any platform matrix passes.

## 3. Running

Request harness (Node >= 20, no external runtime dependencies):

```sh
node interop/run.mjs [--targets <file>] [--servers <l,l,...>] [--clients <l,l,...>]
                     [--scenario <id>] [--list] [--self-test]
```

- `--targets <file>` selects a targets document; default is `interop/targets.json`.
- `--servers` and `--clients` take comma-separated language names; defaults are all target languages.
- `--scenario <id>` runs just that scenario and skips sign/verify phases.
- `--list` prints current scenario IDs with freshness and expected outcome/code, then the signing-case IDs; it exits 0.
- `--self-test` exercises the harness using bundled fakes. It is not SDK evidence.

Examples (instructions only):

```sh
node interop/run.mjs
node interop/run.mjs --clients go --servers rust
node interop/run.mjs --scenario identity-forward
node interop/run.mjs --self-test
```

The harness starts one shared server per client/server pair for non-fresh scenarios. Fresh state-changing cases and cases with `registry_overrides` receive a dedicated pristine server/state file. Legacy-state rejection cases launch a server directly with a deliberately modified state document. The harness kills only child PIDs it started; it does not kill processes by image name. Captured child output is classified after `close` (pipes drained), not merely `exit`.

Request harness exit codes: `0` all selected scenarios and, when enabled, sign/verify checks pass; `1` a scenario/sign/verify failure; `2` harness/usage/contract error (including unknown language/scenario, invalid contract input, or missing target; the diagnostic identifies the role and resolved target path). A client nonzero exit is a harness failure even if it printed a matching result. Scenario client calls have a 20-second deadline; server readiness is 10 seconds; verify-only calls have a 10-second deadline. Output includes `== pair client=<c> server=<s> ==`, one `PASS`/`FAIL <id>` per case, pair counts, sign/verify phase headings, a matrix table, and a final summary. A `--scenario` run does not run signing parity phases.

The separate transfer harness is described in section 11; its direct entry points are `node interop/transfer.mjs` and `node interop/transfer.mjs --self-test` (instructions only).

## 4. `interop-server` contract

Invocation:

```text
interop-server --aud <aud> --state <file> --server-seed-hex <64 hex>
               [--bootstrap-ttl <seconds>] [--verify-only]
```

There is no `--policy` flag. Required values are the audience, SDK state path, and 32-byte server Ed25519 seed as 64 hex characters. Diagnostics go to stderr; the only normal stdout line is the serve-mode ready object or verify-only verdict. Startup errors exit nonzero and do not emit a partial ready line.

Every live request signs the UTF-8 string of eight LF-separated lines, with no final LF: `mcp-jack/v1/request`, HTTP method, origin-form target, configured audience, client kid, decimal Unix timestamp seconds, canonical base64url nonce, and canonical base64url SHA-256 of the exact body bytes. The nonce is 16 random bytes and fresh per request except controlled replay/fixed vectors. The server's default accepted timestamp skew is 30 seconds. Authentication checks header presence/grammar/version, key lookup and validity, freshness, strict Ed25519 signature, then replay nonce; a valid signature must not be reused.

Every response following successful authentication signs six LF-separated lines without a trailing LF: `mcp-jack/v1/response`, decimal HTTP status, request signature, server kid, response timestamp, and SHA-256 of exact response bytes. The client verifies the configured pinned server key, timestamp and strict signature before acting on a response. The unsigned-allowed 401 family in section 5 is the only exception. For protocol details and error ordering see `spec/01-authentication.md` sections 3–5; exact request-signing oracle cases and verification-phase wiring are section 7.

### Serve mode and readiness

The server binds plain HTTP to `127.0.0.1` on an available port. It prints exactly one newline-terminated JSON object to stdout:

```json
{"ready":true,"port":<n>,"server_public_key":"<b64u>","server_kid":"<kid>"}
```

The server public key and kid are derived from the supplied seed. The harness accepts a complete non-empty JSON line, tolerates preceding blank lines, and waits up to 10 seconds. Stderr may carry diagnostics. In serve mode, SIGTERM/SIGINT or stdin EOF stops the server; normal stop exits 0. A malformed flag, seed, state file, verifier setup, or bind failure is a startup error.

Optional `--bootstrap-ttl` asks the SDK's local `BootstrapAdmin` operation to create an administrator invite; the invite is printed as `{"bootstrap_invite":"<code>"}` to stderr. The `bootstrap-admin` scenario starts its dedicated server with this flag, reads the stderr invite line, and passes the code to the client as `--arg code=<invite>`; other scenarios use protocol-native invite creation instead.

### State file

The server reads the SDK's strict `FileState` document:

```json
{"version":1,"keys":[<registry entries without aud>],"invites":[]}
```

The top-level member set is exactly `version`, `keys`, and `invites`; version is integer 1 and both collections are arrays. Each key entry permits exactly `kid`, `public_key`, `name`, optional `admin`, optional `not_before`, and optional `not_after`. `admin` defaults false when absent and, when present, is only the JSON boolean `true` or `false`; it is not truthy-coerced. Name is unique, 1–64 characters from `[A-Za-z0-9._-]`; public key is canonical base64url for 32 bytes, strictly valid Ed25519, and `kid` must equal base64url(SHA-256(public-key bytes)). Time bounds are nonnegative integer seconds or null, and when both set `not_before < not_after`.

Each invite record permits exactly `invite_id`, optional strict-boolean `admin`, `created_by`, `created_at`, `expires_at`, optional `key_ttl_seconds`, and `used_by` with `used_at` once the invite was used. ID/creator are non-empty strings; timestamps are nonnegative integers with created_at <= expires_at; key TTL is absent or an integer in 1..31536000, never null. Invite IDs are unique. Unknown fields, duplicate key/name/invite IDs, invalid keys/entries, and invalid state are rejected at load; a missing file means an empty store. For ordinary scenarios, the harness builds state from `spec/fixtures/registry.json` and supplies the audience separately via `--aud`.

Legacy rejection applies at the key/invite record level too: any `kind` or `scopes` field causes startup rejection, the error names the offending field, and the harness confirms the state bytes were not rewritten. The two current controls are `legacy-stored-kind` and `legacy-stored-scopes`; neither is migration behavior.

### Fixed MCP handler

As current migrated APIs, the relevant operations are `jack.whoami`, `jack.enroll`, `jack.key.rotate`, `jack.admin.user.list`, `jack.admin.user.get`, `jack.admin.user.create`, `jack.admin.user.set_admin`, `jack.admin.user.revoke`, and `jack.admin.invite.{create,list,revoke}`. User records report `{kid, public_key, name, admin, not_before, not_after}`; `admin` defaults false if omitted in create/invite input and is always present in returned identity. There is no `kind`, `scopes`, `set_scopes`, policy mapping, or policy-derived result. The protocol admin gate applies to `jack.admin.*` only. Native tool arguments and errors follow `spec/03-user-management.md`; in particular `set_admin` requires a strict boolean including explicit false. The scenario matrix checks false, missing, null, string, number, and last-active-admin behavior.

The wrapped ordinary handler is a fixed minimal example, not a protocol policy engine:

| Authenticated input | Handler behavior |
|---|---|
| `ping` | JSON-RPC `result: {}` |
| `tools/list` | JSON-RPC `result: {"tools":[{"name":"echo"}]}`; no broader list shape is pinned |
| `tools/call` `echo` | Returns the `arguments.text` value in one text content item |
| `tools/call` `app.identity` | JSON-RPC result contains one text item `identity`, `structuredContent` `{kid,name,admin,body_b64u,method,target}`, and `isError:false`; forged identity arguments are ignored |
| `tools/call` `svc.config.set` or `config.set` | Fixture identity `bob` receives result content `[{"type":"text","text":"ok"}]`; others receive HTTP 403 `{"error":{"code":"application_permission_denied",...}}` |
| `tools/call` `logs.tail` | Returns result content `[{"type":"text","text":"ok"}]`; it is ordinary MCP, not an admin/policy mapping |
| Other methods/tools | JSON-RPC `-32601`, `method not found` |
| Authenticated GET `/identity` or `/a/../identity` | JSON-RPC result has `id:null` and identity structured content; exercised with `/identity?x=%2F` and `/a/../identity?x=%2F` |
| Authenticated GET `/sse` | Handler offers one finite `data: hello\\n\\n` SSE event; wrapper refuses event-stream with signed HTTP 501 `streaming_unsupported` |
| Other authenticated GET | JSON-RPC `{"jsonrpc":"2.0","id":null,"result":{}}` |

Reserved `jack.*` tools are dispatched by the SDK before the wrapped handler. Defined `jack.admin.*` operations require a verified `admin: true` identity; undefined `jack.` tools are denied with `operation_denied`. This is independent of the example application's `svc.config.set` decision. Every response after successful authentication—including application errors and protocol denials—must be signed. Responses to authentication failures may be unsigned.

### `--verify-only`

This mode does not listen. It reads stdin through EOF as one JSON object with `method`, `target`, `jack_auth`, and `body_b64u` fields, decodes the body, and checks header grammar/version, key lookup in the state, and strict Ed25519 signature against the signing string constructed with configured `--aud`, method, exact target, and exact body bytes. It skips key-validity, timestamp-window, and nonce checks because fixed oracle timestamps include `0` and `999999999999`; it does not replace live freshness/replay tests.

It prints one line, then exits 0 for either verdict:

```json
{"verify":"accept","kid":"<kid>"}
{"verify":"reject","code":"<code>"}
```

Malformed input/setup is a harness/server error; an ordinary signature rejection is a verdict, not a nonzero exit.

## 5. `interop-client` contract

Invocation:

```text
interop-client --url <base-url> --seed-hex <64 hex> --server-public-key <b64u>
               --aud <aud> --scenario <name> [--seeds <file>] [--ts <n>]
               [--nonce <b64u>] [--arg k=v]...
```

`--url`, `--seed-hex`, `--server-public-key`, `--aud`, and `--scenario` are used for live scenarios; `--seeds <file>` supplies fixture identities for multi-step scenarios. Repeatable `--arg k=v` carries scenario inputs (split at the first `=`). `sign-only` uses `--ts <n>`, `--nonce <b64u>`, and `--arg method=...`, `--arg target=...`, optionally `--arg body-b64u=...`; it does no network I/O and ignores URL/server-key values. Timestamp zero is valid when explicitly supplied; empty `body-b64u` denotes an empty byte string. Its `data` contains the complete signing string, `Jack-Auth` value, and kid. For live calls, Go and Rust clients use a 15-second HTTP transport timeout. The TypeScript interop client's raw dot-target request uses Node HTTP with its own explicit, clearable 15-second deadline timer (not an `AbortSignal`); expiration destroys the request/socket, and the deadline spans response headers and body. Its ordinary Fetch path has no explicit transport timeout. The request harness's 20-second per-scenario deadline governs all client calls.

A completed client scenario prints one JSON object as its final non-empty stdout line and exits 0:

```json
{"scenario":"<id>","outcome":"ok|rejected|client_error","http_status":<n|null>,"code":"<string|null>","data":<object|null>}
```

- `ok`: a successful result (HTTP 200 for live cases) with verified response signature; `code` is null and `data` is the JSON-RPC `result` member.
- `rejected`: a wire-level protocol or application rejection; reports wire HTTP status and error code, and null data. A verified non-2xx response remains a rejection; JSON-RPC errors in HTTP 200 are represented as rejected with status 200.
- `client_error`: response trust/verification failed; status and data are null and `code` is the client-side verification code. It must never convert an unsigned/unverifiable response to `ok`.

The only unsigned-allowed responses are HTTP 401 answers to requests that failed authentication, with one of `missing_auth`, `malformed_auth`, `unsupported_version`, `unknown_key`, `key_inactive`, `timestamp_out_of_window`, `bad_signature`, or `replayed_nonce`. If an allowed 401 includes a response signature, clients still verify it. Every other response—including every 2xx and authenticated 400/403/404/409/501 application/protocol error—requires a valid signature from the independently pinned server key. A missing signature outside the allowed family is a client-side `missing_auth` error; a wrong pinned key is `unknown_server_key`.

Exit 1 is reserved for client/harness-level inability to complete (connection, crash, invalid local inputs); diagnostics go to stderr. A failing intermediate step of a multi-step scenario emits `client_error`, the failing step's status/code when on-wire (or its client-side code), and `data: {"step":<zero-based index>}`; it exits 0 as a completed scenario so the harness can compare and fail the pair. If intermediates succeed, the final step is compared to the scenario's declared expectation.

For ordinary requests the wrapper forwards exact body bytes and the verified identity. The Node HTTP adapter captures raw origin-form `req.url` before constructing a Fetch `Request` and attaches it as adapter metadata on the existing exported `RAW_TARGET_SYMBOL`; this metadata is not SDK-private identity storage. The adapter also preserves repeated `Jack-Auth` header values. A pure Fetch `Request` URL is already parsed/normalized: the fallback `pathname + search` cannot recover original wire spelling or dot segments. Therefore exact raw-target claims apply when the Node adapter supplies raw metadata, not to arbitrary Fetch callers. The current `identity-get` scenario pins `/identity?x=%2F`; `identity-dot-target` pins `/a/../identity?x=%2F` through the raw adapter and tests preservation. These cases are not a claim that a pure Fetch handler reconstructs original raw target bytes.

The focused TypeScript raw-path integration controls are in `ts/test/client/transport/interop-raw-path.test.ts` and run automatically through `npm test` in the TypeScript CI job. They cover acceptance of exactly 1 MiB and rejection of the next byte, deadline destruction for no-response and stalled-body peers, truncation and the production incomplete-response finalizer, and literal-path/signature controls. The testable integration-module exports are not public SDK API; the package exports only the SDK root and excludes interop files. These controls are CI-wired, not executed for this documentation update.

## 6. Scenarios

[`scenarios.json`](scenarios.json) is the current scenario source of truth (39 ordered scenario IDs). Expected objects are recursively matched subsets; arrays are exact; `$kid` resolves from `spec/fixtures/keys.json`, and `$base64url` resolves the exact UTF-8 string bytes. The table below reports the current expected outcome/status/code; identity forwarding, application decisions, and administrative controls are distinct:

| Current scenario IDs | Expected result |
|---|---|
| `ping` | `ok`, HTTP 200, result `{}` |
| `echo` | `ok`, HTTP 200; result contains the exact non-ASCII text content |
| `whoami` | Alice reports `{kid,name:"alice",admin:false,not_before:null,not_after:null}` |
| `admin-identity` | Root reports `{kid,name:"root",admin:true,not_before:null,not_after:null}` |
| `identity-forward` | `app.identity` returns Alice's verified identity, exact POST `/mcp`, and exact noncanonical body bytes as base64url; forged identity arguments do not override it |
| `identity-get` | `GET /identity?x=%2F` returns Alice identity, empty body, method and target |
| `identity-dot-target` | `GET /a/../identity?x=%2F` returns Alice identity, empty body, method and exact raw target |
| `target-percent-utf8-post`, `target-percent-utf8-get` | raw-request cases (below): `/mcp?q=%C3%A9` and `/identity?q=%C3%A9` are signed by each client and accepted by each server: `ok`, HTTP 200 |
| `target-raw-utf8` | raw-request case: `/mcp?q=` followed by the raw UTF-8 bytes C3 A9 is refused before verification: `rejected`, HTTP 400 (unsigned; the code is not compared because an HTTP library may answer a bare 400) |
| `target-absolute-form` | raw-request case: `http://svc.example.test/mcp` is refused before verification: `rejected`, HTTP 400 `invalid_request` (unsigned; the response signature is not checked) |
| `target-fragment` | raw-request case: `/mcp#frag` signed over `/mcp`: every server drops the fragment and verifies over `/mcp`: `ok`, HTTP 200 |
| `app-permission-allowed` | `ok`, HTTP 200; app result contains text `ok` |
| `app-permission-denied` | `rejected`, HTTP 403 `application_permission_denied` (signed) |
| `admin-required` | `rejected`, HTTP 403 `admin_required` (signed) |
| `set-admin-false` | `ok`, HTTP 200; Alice's returned structured entry has `admin:false` (fresh scenario starts Alice admin while root remains admin) |
| `set-admin-missing`, `set-admin-null`, `set-admin-string`, `set-admin-number` | `rejected`, HTTP 400 `invalid_params` (signed) |
| `unknown-key` | `rejected`, HTTP 401 `unknown_key` |
| `replay` | `rejected`, HTTP 401 `replayed_nonce` |
| `clock-skew` | `rejected`, HTTP 401 `timestamp_out_of_window` |
| `tampered-body` | `rejected`, HTTP 401 `bad_signature` |
| `bad-server-key` | `client_error`, status null, `unknown_server_key` |
| `expired-key`, `key-not-yet-valid` | `rejected`, HTTP 401 `key_inactive` |
| `stream` | `rejected`, HTTP 501 `streaming_unsupported` (signed) |
| `invalid-request` | `rejected`, HTTP 400 `invalid_request` (signed) |
| `unknown-native-tool` | `rejected`, HTTP 403 `operation_denied` (signed) |
| `enroll` | `ok`, HTTP 200; newly enrolled identity has `admin:false` |
| `enroll-used-invite` | `rejected`, HTTP 401 `unknown_key` (unsigned: a used invite is no longer live) |
| `bootstrap-admin` | dedicated server started with `--bootstrap-ttl 3600`; its stderr invite enrolls `newbie` (`admin:true`, single use); re-enrolling with the consumed code is HTTP 409 `key_exists` (signed, spec 03 section 3.2); final whoami reports `admin:true` |
| `rotate` | `ok`, HTTP 200; new key retains Alice name and `admin:false` |
| `admin-create` | `ok`, HTTP 200; newbie2 key is reported as Dave with `admin:false` |
| `revoke-key` | `rejected`, HTTP 401 `unknown_key` after revocation |
| `last-admin` | `rejected`, HTTP 409 `last_admin` (signed) |
| `legacy-stored-kind`, `legacy-stored-scopes` | startup rejection `state_corrupt`; offending field named and state bytes remain unchanged |

Current coverage includes non-admin and admin identity reports; ordinary MCP forwarding with forged identity arguments and noncanonical body whitespace; authenticated GET identity handoff; app-allowed and app-denied ordinary tool calls; native admin gate; typed `admin=false` plus raw omitted/null/string/number invalid controls; authentication, freshness and replay controls; and enrollment/rotation/revocation/last-admin lifecycle. Do not restore retired scenarios such as policy-based `denied-tool`, `unmapped-tool`, or old `agent-admin` as current cases.

**Raw-request scenarios.** A scenario with a `raw_request` object (`method`, `target`, optional `body` string, optional `sign_target`) is not run through the client's scenario handlers. For each client language the harness invokes the client in `sign-only` mode with the current time, a fresh nonce and the request method, `sign_target` (default: `target`) and body, then writes the request itself over a TCP socket to the pair's shared server: the request line carries `target` verbatim as UTF-8 bytes, so no HTTP library normalises it. The result is the HTTP status and, for non-200 responses, the `error.code` found in the body; `expected.outcome`/`http_status`/`code` are compared (`expected.data` is not used). The refusal scenarios sign the benign target `/mcp` through `sign_target`, so a server that verified before checking the target form would answer 401 `bad_signature` and fail the case. The harness does not verify response signatures for these cases.

State-changing `fresh` cases use a pristine state file. A scenario with `registry_overrides` also gets a dedicated server (the current `key-not-yet-valid` override sets Erin's `not_before` to now + 3600 seconds). Other live scenarios share the pair's server. `replay` signs once, sends the exact same request bytes/header twice, and reports the second response. `clock-skew` signs 120 seconds in the past against the default 30-second server window. `tampered-body` changes the final `}` byte to `|` after signing. `bad-server-key` pins Mallory's key to force a client-side verification error.

Multi-step mechanics are normative through the scenario steps and expected result:

- `enroll`: root creates a default (non-admin) invite; the new identity enrolls with its own key; root's list of used invites names that key; that identity calls `jack.whoami`.
- `enroll-used-invite`: create one default invite, enroll `newbie`, then attempt to enroll `newbie2` with the same code; the final step must be an unsigned `401 unknown_key`.
- `bootstrap-admin`: the harness starts the server with `--bootstrap-ttl 3600` and takes the invite code from the stderr `bootstrap_invite` line; `newbie` enrolls once (admin true), re-enrolling with the same code is `409 key_exists` because the kid is already registered (spec 03 section 3.2), and whoami reports `admin:true`.
- `rotate`: Alice proves possession of the new key; the old Alice key must then be rejected as `unknown_key`; the new key reports Alice's name and non-admin status.
- `admin-create`: root creates a default invite and creates `dave` with `admin` omitted; `newbie` enrolls; the primary fixture key reports the registered name `dave`.
- `revoke-key`: root revokes Bob, then Bob's next request is `unknown_key`.

`set-admin-false` is fresh and starts with Alice already `admin=true` while root remains an active admin; the typed SDK call sets Alice's admin to the actual boolean `false` and confirms the returned entry. The scenario MUST then authenticate again as Alice and assert with a fresh typed `jack.whoami` call that `admin=false`; this is required before the scenario passes. The four malformed controls call `jack.admin.user.set_admin` as root with the member omitted or set to null, string, or number; each must be `invalid_params`. `last-admin` requests demotion of root and must preserve the last-active-admin invariant.

## 7. Byte-exactness phase

`sign-cases.json` pins eight cases across fixture identities Alice, Bob and Carol: `empty-body`, `ascii-body`, `utf8-body`, `nul-newline-body`, `query-target`, `long-target`, `ts-min` (`ts=0`), and `ts-max` (`ts=999999999999`). Each case pins identity, method, exact target, audience, timestamp, nonce, body bytes as base64url, kid, the eight-line signing string, and complete `Jack-Auth` header. Oracle source/provenance is recorded in the file and generated from `interop/tools/gen-sign-cases.mjs`; no generator was run for this documentation change.

For each selected language the sign phase invokes `sign-only` for all eight cases and requires exact oracle equality for `signing_string`, `jack_auth`, and `kid`. The verify phase feeds each signer language's exact header/body to each selected server's `--verify-only`, requiring acceptance and the expected kid. Per signer/server pair it also flips the final ASCII-body byte without changing the header; this control must reject with `bad_signature`. Verification-only vectors deliberately skip live timestamp, key-validity and nonce checks; the ordinary live scenario phase covers those independently.

## 8. Self-test

```sh
node interop/run.mjs --self-test
```

The request self-test currently has 18 assertions. Its expected labels/conditions are:

1. Fake matrix plus sign and verify phases report zero failures.
2. Exactly three servers are spawned: shared plus fresh last-admin plus dedicated key-not-yet-valid override.
3. Sign phase reports one pseudo-language and eight cases.
4. Sign phase performs eight sign-only invocations (one language × eight vectors).
5. Removing the key-not-yet-valid registry override makes that scenario fail.
6. The deliberate deviating-client negative control exits 1.
7. That negative control prints `FAIL`.
8. A client that prints a matching result but exits 2 is treated as failure (harness child exits 1).
9. The exit-2 control prints `FAIL`.
10. A verify-only fake that prints the right verdict but exits 2 makes the harness exit 1.
11. That verify control prints `FAIL verify`.
12. An unsigned authenticated 403 makes the harness exit 1.
13. That response is reported as `client_error`, not pass.
14. Its client error code is `missing_auth`.
15. Blank-line-before-ready mode exits 0.
16. The blank-ready control prints `PASS ping`.
17. Exit-before-drain mode exits 0 when output is written after child exit by a pipe-holding grandchild.
18. That drain-aware control prints `PASS ping`.

The assertions describe what a future invocation checks; they are not results from this documentation work. The two ordinary readiness modes include split-chunk delivery in the in-process fake run and a leading blank line in the subprocess control. The subprocess checks use fakes only; neither proves SDK behavior.

## 9. How to add a language

1. Implement the server, client, and transfer probe against this contract and `spec/01`–`03`; ordinary MCP must pass through and app decisions must use SDK-provided verified identity.
2. Add server/client/transfer argv to `interop/targets.json`. Relative paths resolve from repository root; executable commands may be on `PATH`.
3. Build the language targets using the appropriate instructions in section 2; do not infer a passing result from a successful build.
4. Exercise the request harness self-test, then the selected language pair and signing parity; run the independent transfer self-test and matrix for transfer changes.
5. CI builds language binaries and runs the matrices on every pull request; do not infer a passing result from a successful build.

## 10. Determinism notes

Live request cases use the real clock and fresh random 16-byte nonces, except deliberately fixed or replayed values. All processes share the machine clock; server freshness is the default 30 seconds. `clock-skew` is 120 seconds old. `sign-only` injects timestamp and nonce from the fixed oracle. Ports and temporary state directories are per run. Fixture keys are test-only. The request harness removes its temporary directory and terminates only children it owns. The current `key-not-yet-valid` registry fixture's absolute `not_before` value is historical; the harness overrides it to runtime now + 3600 seconds. Transfer issuance uses fixed fixture seeds only in the test probe; this does not constrain production randomness.

The raw-target fidelity case `identity-dot-target` pins `/a/../identity?x=%2F`; Go and Rust run their supplied raw target in the request transport, and the TypeScript Node adapter must keep the original target alongside the normalized Fetch URL. The Fetch-only fallback cannot recover the dot segment. The case is a cross-language target-preservation expectation, but URL parsing behavior must not be described as recovering raw bytes from a pure Fetch `Request`.

## 11. Credential-transfer matrix

This is independent of the request scenarios and implements the local user-key transfer contract in [`docs/design/user-keys.md`](../docs/design/user-keys.md), with shared fixture inputs at `spec/fixtures/user-key-transfer.json`. Its transfer-envelope `type` discriminator is unrelated to removed user/state `kind`. The contract does not add network issuance, protocol changes, packaging, or fuzzing guarantees. Transfer implementation and fixture expectations are not evidence of parent CI acceptance.

### 11.1 Roles, documents and security boundary

The asymmetric role split is normative:

- Client role may generate locally; import private material from its own credential/backup; import public envelopes as verify-only; import a credential; export public envelopes only. There is no client private-export API, flag, or signer method.
- Server role may import public envelopes and locally issue a new client keypair via a dedicated pure helper. Issuance returns a client credential plus a public identity for normal public-only registration. Registry/state/profile records never store a seed; server signing-key configuration is unchanged and is not exported.
- An imported public key cannot reveal its private seed. Public-only records cannot sign or recover private material; a private/import operation against them returns `not_private`. No escrow or upgrade path exists.

Version-1 public/private envelopes are exact canonical UTF-8 JSON without whitespace, BOM, or newline:

```json
{"crv":"Ed25519","kid":"<KID43>","kty":"OKP","type":"user-key/public","v":1,"x":"<PUB43>"}
{"crv":"Ed25519","d":"<SEED43>","kid":"<KID43>","kty":"OKP","type":"user-key/private","v":1,"x":"<PUB43>"}
```

`x` is the 32-byte Ed25519 public key; private `d` is the 32-byte seed; `kid` is base64url(SHA-256(raw public key)). Base64url is canonical and unpadded. The credential is an exact canonical JSON document with fields `aud`, `client_key` (the exact private-envelope string), `server_kid`, `server_public_key`, `type:"user-key/credential/client"`, `url`, and `v:1`. It contains the server public identity as data, never the server private key. The credential's decoded audience preserves exact UTF-8 bytes; canonical string escaping and field order follow the user-key design. URL policy is applied literally; no normalization, DNS lookup, redirect, or silent pin rewrite is implied.

Imports are strict: maximum document size 4096 bytes; valid UTF-8/JSON object and supported version/type; exact member sets and types; canonical base64url; strict Ed25519 public-key validity; seed/public/kid consistency; nested private-envelope validation for credentials; and byte-for-byte canonical reserialization. The ordered first-failure checks are: size; UTF-8/escape/JSON; object root; version; known and sink-compatible type (including server public-sink private-material refusal); exact member set; envelope literals; string fields/non-empty credential audience; credential URL; base64url lengths/decoding; strict public-key validity; seed/public match; kid match; nested private import; canonical bytes. Credential trust comparison happens only after this pipeline succeeds. Unknown members are not stripped, malformed or alternate spellings are not repaired, and duplicate keys are never accepted (last parsed occurrence is checked normally; a consistent duplicate fails canonical bytes, while an inconsistent last value may fail an earlier semantic check). Error classes are closed and shared: `malformed_json`, `wrong_root_type`, `oversized_envelope`, `unknown_version`, `unknown_type`, `bad_member_set`, `wrong_field_type`, `bad_encoding`, `bad_url`, `invalid_public_key`, `seed_pub_mismatch`, `kid_mismatch`, `non_canonical_bytes`, `wrong_envelope_type`, `private_material_rejected`, `not_private`, `server_identity_mismatch`.

### 11.2 Trust and local API behavior

A credential's server identity is untrusted data, not a trust anchor. Client credential import requires a separately trusted expected tuple `{url, aud, server_public_key, server_kid}` (for example, an existing pin or an out-of-band operator-verified identity). No TOFU, trust-on-first-import, boolean “accept whatever arrived,” or silent pin replacement is permitted. The tuple is compared exactly by decoded UTF-8 values after the document passes structural/cryptographic validation. Missing, null, incomplete, invalid, or conflicting expected identity yields `server_identity_mismatch` and returns no signer/configuration. Existing caller-owned pins/state remain unchanged. HTTPS certificate validation and signed pinned-server response verification are unchanged.

Credential URL validation uses the pure literal URL policy in `docs/design/interop.md`: reject empty values, bytes `<= 0x20`, DEL, non-ASCII, and backslashes; accept only `http://` or `https://`; reject empty/malformed authority, userinfo, percent escapes in authority (including IPv6 zone IDs), malformed/unbracketed IPv6, invalid host characters, and ports outside 1..65535. HTTPS permits any otherwise valid literal host and does no DNS lookup in the policy check. HTTP permits only canonical dotted-decimal `127.x.y.z` IPv4 or bracketed `[::1]`; `localhost`, aliases, abbreviated/alternate numeric IPv4 and other loopback spellings are refused. Path/query percent escapes are allowed and are not rewritten; fragments are not part of the request target. Passing this pure policy is not proof that a platform URL parser or transport will accept/connect to the same string.

The role API obligations are language-neutral: client `importPublicEnvelope`, `importPrivateEnvelope`, `importCredential(bytes, expected)` and public export; server `importPublicEnvelope` and `issueUserKey(config, random_source)`. Issuance is local and pure, does not mutate a registry or persist anything, and deterministic under injected deterministic randomness. Its result has exactly a credential export accessor and `public_identity`; export returns a fresh owned copy on each call, is reusable (not consumed), and the issuance result redacts secret bytes from default display/debug/string/JSON forms. Caller-owned byte arrays/slices cannot mutate SDK/signer state. Client and server APIs do not log or implicitly persist secrets; plaintext credentials are unencrypted and no zeroization guarantee is implied.

### 11.3 Transfer probe IPC and lifecycle

The transfer executable targets are listed alongside request targets in `targets.json`. Probe IPC is exactly one JSON line followed by EOF:

```json
{"operations":[{"id":"...","op":"..."}]}
```

The transfer harness validates target-language entries and requires exactly one JSON response line, strict UTF-8/JSON, and one result per operation in original order. Each result ID must match its operation ID; duplicate/missing/extra IDs and extra output are rejected. A failed operation returns exactly `{"id":"...","ok":false,"class":"<transfer-class>"}`; a success must match that operation's exact result shape and canonical base64url byte fields. Operation input objects also reject unknown members. Missing/null/incomplete expected identity values remain a refusal and are tested at the SDK boundary, not trusted from the credential.

Probe process limits: 2 MiB maximum serialized IPC input and maximum captured stdout, 1024 operations, at most 16 messages with each message at most 4096 bytes, and a 30-second default deadline. The harness uses shell-free child spawn, writes stdin then closes it, drains stderr without displaying it, validates strict UTF-8 and a single newline-terminated JSON output, validates result count/order/shape, and waits for `close` so trailing output is retained. Timeout, malformed/truncated/extra output, invalid UTF-8, child failure, or cleanup deadline are distinct harness failures. Cleanup kills/reaps only children started by the transfer process harness; normal probes do not spawn descendants. Diagnostics use fixed safe labels and do not expose raw secret material. Plaintext test IPC credentials are not a claim about SDK logging or zeroization. The IPC stdout cap is also 2 MiB; each probe operation has exact allowed input members and returned result objects have exact per-operation member sets.

### 11.4 Matrix scope and expected checks

Credential issuance is deterministic under fixture-seeded randomness in these probes (not a claim of deterministic production randomness); each issued credential is checked against independently composed fixture bytes. The shared table has 14 positive cases, 51 negative cases and one structural/trust context case (66 total). Seven issued credentials are `cred-alice`, `cred-bob`, and the five audience controls `cred-aud-html-sensitive`, `cred-aud-codepoints`, `cred-aud-control`, `cred-aud-separators`, and `cred-aud-replacement-char`. The exact message set is empty bytes, ASCII text, UTF-8 text, bytes `00 0a ff`, and 4096 ASCII `a` bytes. The user-key design documents exact JCS-style string escaping (including `<>&`, controls, U+2028/U+2029, replacement character, and surrogate validation), duplicate-member precedence, strict raw UTF-8 handling, and canonical-byte requirements.

- 9 issuer-to-client language pairs and 7 deterministic credential cases (63 handoffs), checking credential issuance, fresh-copy export, cross-language import, matching public key/kid, and signatures over five exact messages.
- 66 shared transfer fixture cases per each of 9 probe pairs (594 case visits), covering positive, negative, and trust-context outcomes.
- 9 client-to-server public-import pairs with 25 public-key records each (225 exports): one OS-generated, three seed-derived, and 21 imported from the seven credential cases per client. Ten signature verdicts per record (five valid, five invalid) produce 2,250 verification checks. The expected key tuple is separately supplied and checked.
The refusal matrix supplies 17 expected-identity variants: wrong URL/audience/server key/kid, substituted server pin, omitted/null/empty/incomplete tuple, invalid HTTP URL, empty audience, malformed public key/kid, and strict-invalid public key; every one must fail `server_identity_mismatch`. Each issuer/client pair also checks a matching tuple, wrong-server context, all credential negative classes at both import and validation sinks, server/client wrong-sink behavior, inner-before-outer version precedence, document-before-trust ordering, exact Unicode audience (no normalization), and exact expected URL comparison.

Fixtures pin seed/public/kid triples independently, include RFC 8032 test material and invalid-public-key vectors, and require exact canonical envelope/credential bytes. Positives check deterministic signature bytes and verification; negative inputs are checked for the named first-failure class. The current scope also checks public-only imports cannot sign, private material is rejected at server public-import sinks, credentials never carry server-private material, and result arrays/identity values are not silently accepted or taken from credential contents.

### 11.5 Transfer self-test and status

```sh
node interop/transfer.mjs --self-test
```

The transfer self-test uses actual SDK probes for positive issuance/import/public verification before running refusal and lifecycle controls. Its expectations include exact fixture credential bytes; signature verification against independently pinned key material; wrong identity, signature, message, envelope, connection, issued bytes, and export-freshness mutations; all-accept/all-reject verifier controls; rejection-class and result-shape controls; and child truncation, extra output, invalid UTF-8, overflow, timeout, spawn failure, secret-safe diagnostics, synthetic post-exit stdout, cleanup timeout, and owned-child accounting. Lifecycle controls specifically expect success for normal and final-chunk output; classify exit-2, truncated, malformed, no-newline, extra-line, invalid-UTF-8, overflow, stderr-secret, timeout, and spawn-failure probes; reject invalid timeout options; retain stdout emitted after `exit` until `close`; and kill/reap the owned PID within bounded cleanup, including reporting `cleanup_timeout` if a synthetic child cannot close. These are specified controls, not reported outcomes; no test was run here. CI builds the language binaries and runs the matrices on every pull request; do not infer a passing result from a successful build.

Transfer design references: [`docs/design/user-keys.md`](../docs/design/user-keys.md) is normative for exact credential canonicalization, import ordering, trust comparison, result redaction, mutability, and language-role API obligations; `spec/fixtures/user-key-transfer.json` is the hand-maintained case source. Transfer envelope `type` is a document discriminator, not legacy user `kind`.

## 12. Rotation matrix

The rotation matrix proves every client language interoperates with every server language on the candidate server-key rotation bytes. [`docs/design/server-key-rotation.md`](../docs/design/server-key-rotation.md) is the sr1 proposal; the implemented candidate contract is `spec/candidate/server-key-rotation.md`, and Go is the reference implementation.

Entry point (Node >= 20, no external runtime dependencies):

```sh
node interop/rotation.mjs [--targets <file>] [--servers <l,l,...>] [--clients <l,l,...>]
                          [--list] [--self-test]
```

Exit codes have the same meaning as section 3: `0` all selected checks pass; `1` a check failure; `2` harness/usage/contract error.

Executable contract, concisely. The rotation server runs with `--aud <aud> --url <url> --state <file> --server-seed-hex <64 hex> --rotation-store <path> --clock-file <file> [--port <n>] [--ring-seed <ref>=<hex>]...`; it prints the usual ready line, and the driver announces a ring reference over stdin with `{"op":"announce","reference":...,"kid":...}`. The announce result line reports `published_at` (the server's own clock sample) and `activates_at` (`published_at + 172800`). The rotation client runs with `--step call|refresh|wire|state --url <url> --aud <aud> --seed-hex <64 hex> [--anchor <b64u>] [--store <path>] --clock-file <file> [--cursor <o>:<h>] [--tool <name>]` and prints one result line `{"scenario":...,"outcome":"ok|rejected|client_error","http_status":...,"code":...,"data":...}`.

Every time sample comes from the `--clock-file` integer, and the driver moves clocks forward monotonically between steps. Clock injection exists only in these interop executables (and the fake peer); it is never new SDK public API.

The matrix pins 19 named checks:

| Check | What it proves |
|---|---|
| `announce` | Fixed P is sampled once and A = P + 172800. |
| `s1-pre-rotation` | K0 signs and verifies before rotation. |
| `s2-refresh-overlap` | An explicit single-page refresh during overlap commits the pending key with a strict cursor. |
| `s3-overlap-old-key` | The old key still signs during overlap. |
| `n1-cursor-beyond-head` | A cursor beyond the head is refused with HTTP 409 `rotation_checkpoint_unavailable`. |
| `n2-cursor-malformed` | A malformed cursor is refused with HTTP 400 `invalid_params`. |
| `n3-ring-lacks-cursor` | A fresh independent ring refuses a foreign cursor with HTTP 409. |
| `n4-wrong-audience` | A wrong audience is refused with HTTP 401 `bad_signature` (existing v1 error ordering). |
| `n5-tampered-page` | The client rejects a signed-but-tampered page with `rotation_record_invalid`. |
| `n5b-tamper-no-commit` | No state mutation follows the tamper failure. |
| `c1-fake-page-accepted` | The driver-built canonical page is accepted; the fake is a harness producer, not an SDK. |
| `s4-cutoff-successor` | At exactly A the successor signs and is accepted. |
| `s5-old-key-after-cutoff` | An old-key response at or after the cutoff is refused with `rotation_key_interval`. |
| `c2-state-stable` | Failed controls never fall back, retry, or mutate trust. |
| `r1-server-rollback-refused` | A server clock below the durable high water latches ClockGuard unsafe and the next response is refused (G9). |
| `r2-server-latch-fail-closed` | The latch persists: with the clock back at the high water the server still refuses. |
| `r3-server-restart-still-latched` | A fresh server process on the latched store fails closed at startup (never ready) in every language. |
| `r4-client-rollback-refused` | A client store clock below its high water latches unsafe; the client refuses (nonzero exit, no JSON line). |
| `r5-client-restart-no-recovery` | A restart on the latched client store still refuses even with the clock moved far forward: no catch-up recovery exists. |

The fake peer `tools/fakes/rotation-fake.mjs` (page, page-tamper, and old-key modes) is driver-owned harness tooling like `tools/fakes/fake-server.mjs` and is never SDK evidence. The self-test fakes exercise driver logic only and are not SDKs.

Limits: single-page refresh only (no pagination); no quarantine/conflict coverage; no capacity/compaction coverage; no concurrent publishers; restart coverage limited to the fail-closed rollback latch above (no recovery/reconcile or fence-clearing flow is exercised — no SDK implements one); no bridge-expired refusal (the client never receives a first-seen record at or after A in this matrix); no Windows/macOS runs; no durable-nonce profile; no fuzzing. Per-language deeper coverage stays in the SDK test suites.

## 13. Durable-nonce restart matrix

Entry point: `node interop/durable.mjs [--targets <file>] [--servers <l,l,...>] [--clients <l,l,...>] [--list] [--self-test]`. Exit codes match section 3 (0 pass, 1 scenario failure, 2 usage/self-test failure).

Normative source: `spec/candidate/durable-nonces.md`. Each SDK implements it through its durable store: Go `durable/`, Rust `rust/src/server/durable/durable_*.rs`, TypeScript `ts/src/server/durable/*.ts`. The durable stores are available via three platform profiles (Linux strict / Windows / portable), but this matrix itself remains Linux-only (CI job `durable-interop`).

Executable flag contract (same names in all three interop servers): `--durable-dir <dir>` admits requests through the language's durable nonce store with store file `<dir>/nonces`; deployment identity comes from `--aud`; store window and verifier window both come from `--durable-window` (default 30, integer 1..120). Absent flags mean unchanged behaviour. `--durable-init` performs the explicit out-of-band store initialization, prints `{"durable_initialized":true}` and exits 0. A dirty store after an unclean stop refuses startup with no ready line.

Checks per client x server pair:

| Check | What it proves |
|---|---|
| `durable-restart-replay` | Signed request accepted; clean restart on the same store; byte-identical replay refused 401 `replayed_nonce` unsigned; fresh nonce accepted. |
| `durable-crash-fail-closed` | SIGKILL after a committed request; restart on the same store must refuse startup with no ready line (the spec's dirty-serving-epoch gate, sections 2-3). |
| `durable-expiry-reuse` | Window 2; the same (kid, nonce) pair is accepted again only after retention expired past a durable high-water advance, and immediately re-refused afterwards. |

Requests are driven raw: the client signs in sign-only mode and the harness writes the exact request bytes over TCP (section 6 raw-request mechanics); responses are not signature-verified (same as raw scenarios).

Limits: real wall clock only (no injected clock in these executables; the expiry scenario uses a short 2-second window instead); no recovery-inspect/reconcile coverage; no capacity or concurrent-owner coverage; the self-test uses bundled fakes and is not SDK evidence; Linux only.

## 14. Modern matrix

The modern matrix runs the MCP 2026-07-28 profile of [`spec/04-modern-profile.md`](../spec/04-modern-profile.md) across every client language against every server language: the era decision, the mirror headers and their refusals, session-header stripping, GET/HEAD refusal and the C9 era detection and fallback. It adds no SDK API and no protocol change. The normative executable contract is [`modern/contract.md`](modern/contract.md); the expected outcomes are [`modern-scenarios.json`](modern-scenarios.json).

Entry point (Node >= 20, no external runtime dependencies):

```sh
node interop/modern.mjs [--targets <file>] [--servers <l,l,...>] [--clients <l,l,...>]
                        [--scenario <id>[,<id>...]] [--list] [--self-test]
```

Exit codes match section 3: `0` every selected scenario passes in every selected pair; `1` a scenario failure; `2` a usage or contract error (unknown language or scenario id, a targets entry without `modern_server`/`modern_client`, a missing target). `--list` prints the scenario ids in order; `--scenario` is repeatable and comma-separated; `--self-test` exercises the harness against the bundled fakes only and is not SDK evidence.

Output conventions match the other matrices: `== pair client=<c> server=<s> ==`, one `PASS <id>` or `FAIL <id> (<reason>)` per scenario (a failure adds a block with `scenario`, `pair`, `run`, `expected`, `actual`, one `reason` line per mismatch, and the server stderr tail), `pair client=<c> server=<s>: <passed>/<total>`, the matrix table, then both summary lines:

```text
modern matrix: all pairs pass
INTEROP-SUMMARY matrix=modern pairs=<cells> checks=<scenarios per cell> passed=<passes> failed=<failures> result=pass|fail
```

```text
interop/modern.mjs                      entry point: CLI, matrix table, summary lines
interop/modern-scenarios.json           the thirteen scenarios and their exact outcomes
interop/modern/contract.md              normative contract for the executables and the fakes
interop/modern/support.mjs              fixtures, subset matching, header predicates, child and port helpers
interop/modern/proxy.mjs                tamper proxy: raw loopback relay that rewrites after signing
interop/modern/matrix.mjs               the per-pair driver and its response verification
interop/modern/selftest.mjs             proxy units, fakes, negative controls
interop/tools/fakes/modern/jack-sign.mjs         self-test signing helpers
interop/tools/fakes/modern/fake-modern-server.mjs self-test server fake (not an SDK)
interop/tools/fakes/modern/fake-modern-client.mjs self-test client fake (not an SDK)
```

Every scenario runs against a dedicated `modern_server` process on a driver-chosen loopback port (two for the scenarios with two runs). Scenarios with a tamper preset additionally start the proxy inside the driver process: a loopback TCP relay that writes the request bytes itself, so repeated header instances and their order survive, and that rewrites a request AFTER the client signed it (`Mcp-Name`, a duplicated `MCP-Protocol-Version`, an added `Mcp-Session-Id` and `Last-Event-ID`, or `Mcp-Method`). The client is then given the proxy's URL. `legacy-both-parity` reuses one port for both server profiles, so even the echoed `Host` header is identical.

The driver does not trust the client's claims about a body: it re-decodes every reported response, re-verifies its `Jack-Auth` against the pinned fixture `svc` key (only the spec 01 section 5 unsigned-allowed 401 family may lack one), re-parses `result`, `error` and `id`, and only then matches the expectation. Expected objects are recursive subsets (arrays: equal length, element-wise subsets); `$kid:<name>` and `$public_key:<name>` resolve from `spec/fixtures/keys.json`; `expected.steps` matches positionally, `header_echo` and `request_headers` use `contains`/`absent`/`counts` predicates (header names case-insensitive, values exact), `absent_paths` asserts absence inside the last result, `server_request_log` compares the served method sequence, and the invariants `identical_request_bytes` and `identical_response_body_across_runs` compare the reported bytes.

### 14.1 Executable contract, concisely

```text
modern_server --profile <legacy|modern|both> --aud <aud> --state <file>
              --server-seed-hex <64 hex> --clock-file <file> --port <n>
              [--request-log <file>] [--supported-versions <csv>]
              [--discover-version-mode <supported|refuse-first|refuse-always>]
```

stdout carries one ready line and nothing else: `{"ready":true,"port":<n>,"server_public_key":"<b64u>","server_kid":"<kid>","profile":"<profile>"}`; with `--request-log` the server appends `{"method":"<method>","http_status":<n>}` per request the wrapped handler answered (never for a wrapper refusal, a GET/HEAD 405, or a native `jack.*` call).

```text
modern_client --url <url> --aud <aud> --seed-hex <64 hex> --anchor <b64u>
              --scenario <id> --era <legacy|modern|auto> --clock-file <file>
              [--probe-version <v>] [--json-id <text>]
```

The client performs the scenario's fixed request sequence and prints one JSON object as its last stdout line: `{"scenario","outcome":"ok|rejected|client_error","http_status","code","data":{"era","steps":[...]}}`. Every step reports the exact request bytes and signature, the response `Jack-Auth`, the response `content-type`, `allow` and `Mcp-Session-Id` headers, and the exact response bytes. `code` is an integer JSON-RPC error code, a string Jack envelope code, or a client code such as `unsupported_version_no_overlap`; `client_error` means no answer was trusted and carries a null status.

Fixed inputs for determinism: both roles read `--clock-file` for every "now" and the driver always writes `1800000000`; request `i` of scenario `<s>` uses `nonce_i = base64url(sha256("mcp-jack-interop-modern/nonce/<s>/<i>")[0..16])`; the client is fixture `alice`, the server fixture `svc`, the audience is `https://svc.example.test`, and the state file is the fixture registry. Two runs of one client language therefore send byte-identical requests, which is what the parity scenario compares.

The wrapped handler is fixed by the contract: `server/discover` answers `resultType: "complete"`, `supportedVersions` from `--supported-versions`, `capabilities: {}` (the events extension is absent) and `serverInfo`; in the `legacy` profile it answers the 0.1.x `405 method_not_allowed` envelope instead, and `--discover-version-mode` makes it answer `400 -32022` with `data.supported`/`data.requested` for the retry scenario. `tools/list` serves one `region.echo` tool whose `region` property carries `x-mcp-header: "Region"`; `tools/call` `region.echo` returns a text result with one `name: value` line per header the handler received, in received order; `initialize` echoes a supported `protocolVersion` (otherwise `2025-11-25`) and assigns `Mcp-Session-Id: sess-1`; `notifications/initialized` answers `202`; anything else `-32601`. Native `jack.*` tools are answered by the SDK before the handler.

### 14.2 Scenarios

| Scenario | Server | Client | Expected |
|---|---|---|---|
| `modern-discover` | `both` | modern | `ok`, 200; `resultType: "complete"`, `supportedVersions: ["2026-07-28","2025-11-25"]`, `capabilities: {}` without `extensions`, pinned `serverInfo` |
| `modern-call-projection` | `both` | modern | `ok`, 200; `tools/list` serves the annotated tool; the echo shows `Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-Region` once each and no session header |
| `modern-mismatch-name` | `both`, proxy rewrites `Mcp-Name` | modern | signed 400 `-32020` `name_header_mismatch`, handler not called; the identical bytes replayed are refused `401 replayed_nonce` (the nonce was consumed) |
| `modern-repeated-version` | `both`, proxy duplicates `MCP-Protocol-Version` | modern | signed 400 `-32020` "a request metadata header appears more than once", handler not called |
| `modern-get-405` | `both` | modern | signed 405, `Allow: POST`, JSON-RPC `-32600` "HTTP method not allowed", handler not called |
| `modern-head-405` | `both` | modern | signed 405 with `Allow: POST` and `Content-Type: application/json` and no body: the signature covers the empty bytes received |
| `modern-session-stripped` | `both`, proxy adds `Mcp-Session-Id` and `Last-Event-ID` | modern | `ok`, 200; the echo shows neither header, the mirrors are still forwarded |
| `era-auto-modern` | `both` | auto | `ok`, 200, era modern; the log is exactly `server/discover`, `tools/call` |
| `era-auto-legacy` | `legacy` | auto | probe answered 405 (legacy signal), then `initialize` without `MCP-Protocol-Version` at `2025-11-25`, then `notifications/initialized` with `MCP-Protocol-Version: 2025-11-25` and `Mcp-Session-Id: sess-1`, then the legacy call; the log pins the four methods |
| `era-retry-version` | two runs: `refuse-first` with `--supported-versions 2025-11-25`, and `refuse-always` with `2026-07-28` | auto, probe `2026-08-01` in the second run | run 1: `-32022` with `data.supported ["2025-11-25"]`, one retry with the older version, handshake, call, `ok`; run 2: `-32022` twice, no second retry, `rejected` 400 `unsupported_version_no_overlap` |
| `legacy-both-parity` | `legacy` and `both`, same port | legacy | `ok`, 200 in both; response bodies and statuses byte-identical |
| `native-era-shape` | `both`, then `legacy` | modern, then legacy | modern: `resultType: "complete"` and `result._meta["io.modelcontextprotocol/serverInfo"]`; legacy: neither. Native calls never appear in the log |
| `refusal-id-forms` | `both` | modern | four signed 400 `-32020` `name_header_missing` refusals echoing the request id: `"abc"`, `7`, `null`, `null` |

### 14.3 Targets and build commands

`targets.json` gains `modern_server` and `modern_client` next to the rotation roles: Go `interop/bin/go-modern-{server,client}`, Rust `interop/rust/target/release/interop-server --mode modern-server` and `interop-client --mode modern-client`, TypeScript `node ts/dist/interop/modern-{server,client}.js`. These are build/output paths, not claims that binaries currently exist.

```sh
go build -o interop/bin/go-modern-server ./interop/go/modernserver
go build -o interop/bin/go-modern-client ./interop/go/modernclient
cargo build --manifest-path interop/rust/Cargo.toml --locked --release
npm --prefix ts run build
```

Limits: no streams, events, tasks, MRTR, webhook or server-card coverage (specs 05 and 06 own those matrices); the modern server never serves a real application; the fakes are harness tooling, never SDK evidence; the matrix runs on Linux in CI. The request, rotation and transfer matrices of sections 1 to 13 are unchanged and share no state with this one.

<!--
CI NOTE for the parent PR (this file's scope stops at documentation; .github/ is not edited here).
Add one job to .github/workflows/ci.yml, modelled on `rotation-interop` (section 282 onwards):

  modern-interop:
    name: modern profile interop matrix (3x3)
    runs-on: ubuntu-latest
    timeout-minutes: 20
    needs: [go, rust, ts, fixtures]

It needs the same setup steps as `rotation-interop` (checkout; actions/setup-go with
go-version-file: go.mod; dtolnay/rust-toolchain stable; Swatinem/rust-cache with workspaces `rust`
and `interop/rust`; actions/setup-node node-version 22) and these build and run steps:

  - name: Build Go modern executables
    run: |
      go build -o interop/bin/go-modern-server ./interop/go/modernserver
      go build -o interop/bin/go-modern-client ./interop/go/modernclient
  - name: Build Rust executables
    working-directory: interop/rust
    run: cargo build --locked --release
  - name: Build TypeScript executables
    working-directory: ts
    run: |
      npm ci --no-audit --no-fund
      npm run build
  - run: node interop/modern.mjs --self-test
  - name: Run the modern matrix
    run: node interop/modern.mjs

The self-test needs no SDK target and is the first gate (it would fail on a harness or contract
defect before any language build is exercised). The matrix itself needs all three languages built,
because interop/targets.json maps every language to its modern_server and modern_client argv. The
job exits 1 on any scenario failure and 2 on a usage or contract error; both are CI failures without
further configuration. No new workflow file, permission or secret is required.
-->

## 15. Webhook matrix

The webhook matrix runs the delivery profile of [`spec/06-webhooks.md`](../spec/06-webhooks.md) across every sender language against every receiver language: the Standard Webhooks `v1` signature, the Jack `w1` signature bound to the audience, the subscription and the callback URL, the `v1a`/`v2a` asymmetric signatures with the keys taken from the Server Card, the endpoint-verification handshake, the receiver's refusals, deduplication, the `gap` and `terminated` control envelopes, the retry schedule, and the SSRF decisions of the sender. It adds no SDK API and no protocol change. The normative executable contract is [`webhook/contract.md`](webhook/contract.md); the expected outcomes are [`webhook-scenarios.json`](webhook-scenarios.json).

Entry point (Node >= 20, no external runtime dependencies; the driver needs the `openssl` CLI to mint its throw-away TLS files):

```sh
node interop/webhook.mjs [--targets <file>] [--senders <l,l,...>] [--receivers <l,l,...>]
                         [--scenario <id>[,<id>...]] [--list] [--self-test]
```

Exit codes match section 3: `0` every selected scenario passes in every selected cell; `1` a scenario failure; `2` a usage or contract error (unknown language or scenario id, a targets entry without `webhook_sender`/`webhook_receiver`, a missing target, missing TLS tooling). `--list` prints the scenario ids in order; `--scenario` is repeatable and comma-separated; `--self-test` exercises the harness against the bundled fakes only and is not SDK evidence.

Output conventions match the other matrices: `== pair sender=<s> receiver=<r> ==`, one `PASS <id>` or `FAIL <id> (<reason>)` per scenario (a failure adds a block with `scenario`, `pair`, `expected`, `actual`, one `reason` line per mismatch, and the sender and receiver stderr tails), `pair sender=<s> receiver=<r>: <passed>/<total>`, a `SKIP <id> (sender=<lang>: <reason>)` line for a cell that a declared SDK gap excludes, the matrix table, then both summary lines:

```text
webhook matrix: all pairs pass
INTEROP-SUMMARY matrix=webhook pairs=<cells> checks=<scenarios per cell> passed=<passes> failed=<failures> skipped=<skips> result=pass|fail
```

CI compares the cells and skips with `tools/matrix-expect/webhook.json`; the only allowed skip is `ssrf-dns-rebinding` for the TypeScript sender.

```text
interop/webhook.mjs                    entry point: CLI, matrix table, summary lines
interop/webhook-scenarios.json         the scenarios, their sender and receiver configuration and exact outcomes
interop/webhook/contract.md            normative contract for the executables and the fakes
interop/webhook/derive.mjs             pinned constants, subscription id and webhook id derivation, body builders, signature verification
interop/webhook/support.mjs            fixtures, placeholders, throw-away TLS generation, clock files, child and target helpers
interop/webhook/relay.mjs              tamper relay: TLS loopback relay that rewrites after signing
interop/webhook/matrix.mjs             the per-cell driver and its independent verification
interop/webhook/evaluate.mjs           the driver's per-delivery views, its own signature checks and the expectation matching
interop/webhook/selftest.mjs           relay units, fakes, negative controls
interop/tools/fakes/webhook/webhook-sign.mjs      self-test signing and derivation helpers
interop/tools/fakes/webhook/fake-webhook-sender.mjs    self-test sender fake (not an SDK)
interop/tools/fakes/webhook/fake-webhook-receiver.mjs  self-test receiver fake (not an SDK)
```

Every scenario runs against a dedicated `webhook_receiver` process on a driver-chosen loopback TLS port, and through the tamper relay where the scenario asks for one. The relay terminates TLS, reads one complete request and rewrites it after the sender signed it: the body, a header value, the declared `Content-Length`, or nothing at all, plus a replay of the exact bytes and a pure `503` answer for the retry scenario. Three scenarios need no receiver (`retry-http-503`) or assert that nothing arrived at it (`ssrf-private-address`, `ssrf-dns-rebinding`).

Determinism: every role reads `--clock-file` for "now" and never the wall clock. The driver writes `1800000000`; the sender's retry waits are virtual, so its clock walks `t0`, `t0 + 30`, `t0 + 270`, `t0 + 870` and every attempt carries the matching `webhook-timestamp`. The delivery secret is the 32 bytes of `SHA-256("mcp-jack-interop-webhook/secret/1")`, the subscription id is the spec 06 R8.4 derivation of the fixed `(alice, callback url, incident.created, {"severity":"P1"})` key (so it changes with the driver-chosen port), the message bodies are fixed byte strings, and the sender derives the `webhook-id` of message `i` from `SHA-256("mcp-jack-interop-webhook/id/<scenario>/<i>")`. The driver does not trust either executable's verdict: it re-verifies every received delivery itself with the independently pinned fixtures (`v1` HMAC over the raw bytes with the derived secret, `v1a`/`v2a`/`w1` over the same bytes with the fixture `newbie` public key), checks the id and timestamp grammars, and takes the attempt evidence from the receiving side (the relay's recorded requests or the receiver's delivery lines).

TLS: the driver mints a throw-away CA and a `DNS:hooks.example.test` leaf with `openssl` in its temporary directory, so no private key is committed. The receiver serves them, the relay terminates them, and each sender trusts the CA through its SDK: `--tls-ca` for TypeScript, `--tls-ca-der` for Rust, and the `SSL_CERT_FILE` environment variable for Go, whose public delivery client exposes no root pool (gap 1 of the contract). Every callback URL uses the name `hooks.example.test`; the driver's injected resolver answers it, so no DNS is consulted and the operator override `--allowed-range 127.0.0.0/8` is the only SSRF relaxation.

Scenario summary (per cell, in order; the exact expectations are in the scenario file):

| Scenario | Expected |
|---|---|
| `deliver-v1` | `v1` over the raw body, 200 `accepted`, one attempt at `t0` |
| `deliver-w1` | `v1` and a `w1` bound to the audience, the subscription and the callback URL, verified against the card key |
| `deliver-asymmetric` | `v1 v1a v2a` in that order, all verified with enforced server identity |
| `refuse-unpublished-signing-key` | 401 `bad_server_signature`: a key the card does not publish never verifies |
| `refuse-jack-server-key` | 401 `webhook_key_is_server_key`: the MCP server key is never a webhook key |
| `verify-challenge` | the receiver holds only a pending secret, so the echoed 22-character nonce is what routes the id before the event is forwarded |
| `verify-challenge-w1` | the same handshake with the challenge itself `w1`-signed |
| `refuse-tampered-body`, `refuse-tampered-header` | 401 `bad_signature` after the relay changed one byte after signing |
| `refuse-stale-timestamp`, `refuse-future-timestamp` | 401 `stale_timestamp` / `future_timestamp`, only after the HMAC verified |
| `refuse-unknown-subscription` | 401 `unknown_subscription` although the HMAC would verify |
| `refuse-unknown-envelope-type`, `refuse-malformed-body` | 400 `unknown_envelope_type` / `malformed_body` |
| `refuse-body-too-large` | 413 `body_too_large` from the declared length alone: the logged body is empty |
| `dedup-repeated-delivery` | 200 `accepted` then 200 `duplicate` for the identical replayed bytes |
| `control-gap`, `control-terminated` | `gap` accepted; `terminated` accepted and every later delivery for that id 410 `subscription_terminated` |
| `retry-http-503` | four signed POSTs recorded by the relay at `t0`, `t0+30`, `t0+270`, `t0+870`, one unchanged `webhook-id`, `http_5xx`, abandoned |
| `retry-enqueue-failed` | 503 `enqueue_failed` then 200 `accepted` for the same id 30 s later |
| `ssrf-private-address` | refused before any request: `ssrf_blocked_address`, zero POSTs, nothing received |
| `ssrf-dns-rebinding` | `ssrf_rebinding_blocked`, final, zero POSTs, nothing received (skipped for the TypeScript sender) |

Targets and build commands. `targets.json` gains `webhook_sender` and `webhook_receiver` next to the other roles: Go `interop/bin/go-webhook-{sender,receiver}`, Rust `interop-client --mode webhook-sender` and `interop-server --mode webhook-receiver`, TypeScript `node ts/dist/interop/webhook-{sender,receiver}.js`. These are build/output paths, not claims that binaries currently exist.

```sh
go build -o interop/bin/go-webhook-sender ./interop/go/webhooksender
go build -o interop/bin/go-webhook-receiver ./interop/go/webhookreceiver
cargo build --manifest-path interop/rust/Cargo.toml --locked --release
npm --prefix ts run build
```

Limits: the matrix runs on Linux only (it needs `openssl` and the loopback alias `127.0.0.2` for the rebinding scenario, and the durable/rotation matrices are Linux-only for the same reason); the Server Card is handed to the receiver as a document, so its HTTP fetch rules are not exercised; secret rotation, `Retry-After`, the well-known verification document, `no_server_keys`, `webhook_key_mismatch`/`webhook_key_missing`, the terminating `410`/`413` sender finality cases other than the ones listed above, and every `malformed_*` header-grammar refusal stay with the SDK suites and the webhook vectors. The sender's `last_error` separates the two SSRF policy refusals (`ssrf_blocked_address`, `ssrf_rebinding_blocked`) from a plain `connection_refused`; the retry schedule and the id stability are read from the receiving side (the relay's recorded requests), never from a sender log; the challenge scenarios use the pending-secret path of R5.6, so the receiver starts with no routed subscription and the handshake routes it: the receiver proves its initial state itself, its ready line reporting whether the subscription was already routed, and in the challenge scenarios it reports that it was not, so the handshake is what routes it; a plain transport failure (`connection_refused`) is not a scenario of this matrix. `ssrf-dns-rebinding` is skipped for the TypeScript sender because the hardened transport has no rebinding seam (contract section 10, gap 2); the fakes are harness tooling, never SDK evidence. The scenarios of sections 1 to 14 are unchanged and share no state with this one.

<!--
CI NOTE for the parent PR (this file's scope stops at documentation; .github/ is not edited here).
Add one job to .github/workflows/ci.yml, modelled on `modern-interop`:

  webhook-interop:
    name: webhook delivery interop matrix (3x3)
    runs-on: ubuntu-latest
    timeout-minutes: 25
    needs: [go, rust, ts, fixtures]

It needs the same setup steps as `modern-interop` (checkout; actions/setup-go with
go-version-file: go.mod; dtolnay/rust-toolchain stable; Swatinem/rust-cache with workspaces `rust`
and `interop/rust`; actions/setup-node node-version 22) and these build and run steps:

  - run: node interop/webhook.mjs --self-test
  - name: Build Go webhook executables
    run: |
      go build -o interop/bin/go-webhook-sender ./interop/go/webhooksender
      go build -o interop/bin/go-webhook-receiver ./interop/go/webhookreceiver
  - name: Build Rust executables
    working-directory: interop/rust
    run: cargo build --locked --release
  - name: Build TypeScript executables
    working-directory: ts
    run: |
      npm ci --no-audit --no-fund
      npm run build
  - name: Run the webhook matrix
    run: node interop/webhook.mjs

The self-test needs no SDK target and no network beyond loopback and `openssl`, and is the first gate:
it would fail on a harness or contract defect before any language build is exercised. The matrix itself
needs all three languages built, because interop/targets.json maps every language to its webhook_sender
and webhook_receiver argv. The job exits 1 on any scenario failure and 2 on a usage or contract error;
both are CI failures without further configuration. No new workflow file, permission or secret is
required. The matrix is Linux-only: it needs the `openssl` CLI, the loopback alias `127.0.0.2`, and
`SSL_CERT_FILE` for the Go sender.
-->

## 16. Signed-stream matrix (contract; implementation status)

Normative source is [`spec/05-signed-streams.md`](../spec/05-signed-streams.md), especially subscriber/event rules §7 and completion §6.3; modern request requirements are [`spec/04-modern-profile.md`](../spec/04-modern-profile.md) S4/S5/S6 and `spec/tests/modern/CASES.md`. [`stream/contract.md`](stream/contract.md) pins exact process flags and JSONL/log schemas; [`stream-scenarios.json`](stream-scenarios.json) is the outcome oracle. The active `matrices.stream` contains exactly fifteen default cases; deferred cases are not listed, counted, or run by default. Run with Node >=20: `node interop/stream.mjs [--matrix stream|rotation-stream|durable-stream] [--targets <file>] [--servers <l,l,...>] [--clients <l,l,...>] [--scenario <id[,id...]>] [--list] [--self-test]`. CI runs the stream self-test, the default stream matrix, and the `rotation-stream` and `durable-stream` matrices. Off Linux, `durable-stream` prints `SKIP` and exits 0. Exits 0/1/2 for pass/scenario failure/usage-contract error.

| `--aud` is the `aud` value from `spec/fixtures/registry.json`, namely `https://svc.example.test`; the selected runner reads this fixture and supplies its audience to server/client argv and request signing. Server argv is `--matrix NAME --scenario ID --aud <registry.aud> --state PATH --server-seed-hex HEX --clock-file PATH --request-log PATH --port 0`, plus `--frame-max-bytes N --max-concurrent-streams N --max-stream-duration-ms N --heartbeat-ms N --rotation-store PATH --durable-dir PATH` where applicable. First nonempty stdout line is `{"ready":true,"port":N,"server_public_key":"B64U","server_kid":"kid"}`; each request-log line is JSON. Client argv is `--matrix NAME --scenario ID --url URL --aud <registry.aud> --clock-file PATH --server-public-key B64U --seed-hex HEX`, with client stream-option flags `--frame-max-bytes N --max-concurrent-streams N --max-stream-duration-ms N --heartbeat-ms N --idle-timeout-ms N` and scenario inputs `--nonce B64U --sid B64U --rotation-store PATH --durable-dir PATH` where applicable. Runner passes `--profile modern` and matrix/scenario/options to server and client. Client args include `--request-body-json`, `--jack-accept`, `--modern-version`, and `--mirror-headers-json`; scenario `idleTimeoutMs` is passed as `--idle-timeout-ms` to both roles. Client JSONL message records include raw request evidence fields `request_method`, `request_target`, `request_body_b64u`, ordered `request_headers`, `request_sig`, and `request_ts`, alongside open/frame evidence. Stderr is diagnostic. A valid protocol result exits 0, local/network failure 1, invalid invocation 2; the driver exits 0 when all selected cases pass, 1 for scenario failure, and 2 for usage/target/harness error.

Each POST is modern: body `params._meta` has `io.modelcontextprotocol/protocolVersion:"2026-07-28"`, `io.modelcontextprotocol/clientCapabilities:{}`, and clientInfo; mirrors include `MCP-Protocol-Version` and `Mcp-Method`. `Mcp-Name` appears only for S6 methods with a `params.name`/`params.uri` source. Active `list-changed` uses modern opt-in `subscriptions/listen`, no `Mcp-Name`, and the `notifications` filter for `notifications/events/list_changed`; it expects acknowledgment, opted-in list_changed, matching final response and signed end. The tools/list notification-last form is deferred. `mcp_complete` is true only when signed end follows a matching final JSON-RPC response. Events stream uses name `demo`; heartbeatMs is 15000 and emitted heartbeat params include that value. v1 request/response and stream open/frame signatures are exact UTF-8 LF-joined lines without trailing LF; refusal evidence binds exact response bytes, status, request signature, server kid and timestamp.

Profile defaults: frameMaxBytes 1048576 (minimum 1024), maxConcurrentStreams 4 per identity, maxStreamDurationMs 3600000, heartbeat 15000ms for 30000ms verification window, idle timeout 90000ms. The runner passes configured idle timeout to both roles. Public API boundaries are language-specific; no shared API is implied.

Active matrix is exactly fifteen cases; `subscriptions/listen` is represented as id `list-changed`, producer `subscriptions-listen`, and the old tools/list notification-last case is deferred. Notification-last with verified end would have `mcp_complete:false`. `rotation-stream` (one row) and `durable-stream` (two rows, Linux only) run separately and never change the default pool. Exact oracle and reasons are in `stream-scenarios.json`.

| Matrix | Exact scenario ID | Required outcome |
|---|---|---|
| `stream` | `progress-final` | Deliver progress notification and final response; verify signed end; `complete`, `mcp_complete:true`. |
| `stream` | `list-changed` | Modern opt-in `subscriptions/listen`: acknowledgment, opted-in list_changed, final response and end; `mcp_complete:true`. |
| `stream` | `events-stream` | Deliver active, event, heartbeat (`heartbeatMs:15000`), terminated; no final response; verified end; `complete`, `mcp_complete:false`. |
| `stream` | `cancel` | Client cancels after first progress notification; request log observes handler cancellation; terminal `cancelled`, `handler_cancelled:true`. |
| `stream` | `max-duration` | Advance shared clock through configured duration after initial `notifications/progress` `{progress:1}`; deliver matching final response and signed end; `complete`, `mcp_complete:true`. |
| `stream` | `opt-in-required` | Without `Jack-Accept: s1`, independently signed v1 HTTP 501 `streaming_unsupported`. |
| `stream` | `relay-drop` | Drop seq 1 after delivering seq 0 progress; detecting seq 2 yields `error` `stream_out_of_order`. |
| `stream` | `relay-edit-data` | Edit a UTF-8 data byte without resigning; deliver no messages; `error` `stream_bad_signature`. |
| `stream` | `relay-truncate` | Remove jack-end after progress and final response; retain those messages; `error` `stream_truncated`. |
| `stream` | `relay-reorder` | Reorder decoded chunked HTTP framing; fail the sequence/signature oracle. |
| `stream` | `relay-splice` | Splice decoded chunked HTTP framing; fail the sequence/signature oracle. |
| `stream` | `relay-replay` | Replay decoded chunked HTTP framing; fail the sequence/signature oracle. |
| `stream` | `oversize` | Suppress too-large message and final; sign canonical `stream_frame_too_large` signal. |
| `stream` | `idle` | Hold connection open with shared clock frozen and emit no frames. |
| `stream` | `concurrency-limit` | Hold first stream, reject distinct second signed request before stream bytes, then complete first on release. |
| Deferred matrix | Deferred scenario ID | Status/reason |
|---|---|---|
| `stream` | `list-changed-tools-list` | Superseded by active opt-in subscription case; old tools/list variant deferred. |

The runner exercises concurrency through the active `concurrency-limit` scenario. `rotation-stream` and `durable-stream` are hard gates in the CI job `stream interop matrix (3x3)` against the real executables; see [`stream/contract.md`](stream/contract.md) for their oracles. Fake peers are not SDK evidence.

Targets and build commands match `targets.json`: Go `interop/bin/go-stream-server` and `interop/bin/go-stream-client`; Rust `interop/rust/target/release/interop-server --mode stream-server` and `interop-client --mode stream-client`; TypeScript `node ts/dist/interop/stream/server.js` and `node ts/dist/interop/stream/client.js`. Future Go source paths `interop/go/streamserver` and `interop/go/streamclient` and TypeScript source paths `ts/src/interop/stream/server.ts` and `ts/src/interop/stream/client.ts` are not present. Rust mode executables are produced by the harness crate build.

```sh
go build -o interop/bin/go-stream-server ./interop/go/streamserver
go build -o interop/bin/go-stream-client ./interop/go/streamclient
cargo build --manifest-path interop/rust/Cargo.toml --locked --release
npm --prefix ts run build
```

<!-- CI NOTE for parent PR only; no workflow edited. Run `node interop/stream.mjs --self-test` then `node interop/stream.mjs`. Build plans above are not evidence; do not represent lifecycle jobs as passing until gaps are resolved. -->

## Encryption matrix

`interop/encryption/matrix.mjs` runs every client against every server in the nine pairs of `encryption` modes, buffered and streamed, in both eras, and then downgrade attempts, server restarts, session eviction, expiry and a replayed envelope. A recorder between them keeps every byte: encrypted traffic must show none of the marker strings, plain traffic must show all of them. It runs in the CI job `encryption interop matrix (3x3)`. Programs, build and scenarios: [encryption/contract.md](encryption/contract.md).

```sh
go build -o interop/bin/go-encryption-server ./interop/go/encryptionserver
go build -o interop/bin/go-encryption-client ./interop/go/encryptionclient
(cd interop/rust && cargo build --locked --release --bin interop-server --bin interop-client)
(cd ts && npm ci && npm run build)
node interop/encryption/matrix.mjs
```

## Management command tests

Spec 07 section 9 has two tests, both in `interop/commands/`. They run in the CI jobs `command identity (go, rust, ts, jack)` (Linux) and `command identity (go, rust, ts; windows)`.

Subjects are one small host per SDK, which only passes its arguments to the SDK call under the label `jack` (`interop/go/commandhost`, the Rust binary `command-host`, `interop/ts/commandhost.mjs`), and the `jack` binary. A host given `--host-names` as its only argument prints the exported command names as JSON, and a leading `--host-program LABEL` sets the program label. A leading `--host-groups a,b`, before or after the label, chooses command groups (spec 07 section 3.1); `--host-names` then prints the names of that choice. `jack` has no choice and skips the `groups/*` and `group-cases/*` scenarios. The Rust call takes an enum, so for an unknown group its host only has to fail (`group-cases/*/inexpressible`).

Build from the repository root, then run:

```sh
go build -o interop/bin/go-command-host ./interop/go/commandhost
go build -o interop/bin/jack ./cmd/jack
go build -o interop/bin/go-server ./interop/go/server
(cd interop/rust && cargo build --locked --release --bin command-host --bin interop-server)
(cd ts && npm ci && npm run build)

node interop/commands/identity.mjs --self-test
node interop/commands/identity.mjs [--subjects go,rust,ts,jack] [--scenario <id prefix>] [--list]
node interop/commands/matrix.mjs [--clients go,rust,ts] [--servers go,rust,ts]
```

On Windows add the `.exe` suffix to the Go outputs.

The identity test runs every scenario through every subject in a new private directory against a scripted server, and compares exit status, both streams, created, changed and deleted files with their modes and contents, and every request byte. Fresh values are first checked for meaning and then replaced by labels. Each observation must equal the expectation of its scenario and the observation of the first subject. A request has exactly the headers of spec 07 section 6, `Connection: close` included and without `User-Agent` or `Accept-Encoding`; names are compared without case and in any order. For `jack` the help text only has to start with the shared text. A failure names the subject, the scenario and the first difference; long tokens are redacted.

The `encryption/*` scenarios run the remote commands with `encryption` on. Their server side is the reference model of `spec/tools/enc1`; the comparison sees the opening request, the decrypted request and the MCP headers that travelled inside.

Scenarios with file modes or symbolic links, and the dirty nonce store (made by killing the durable interop server of the subject's SDK), run on POSIX systems only. The self-test needs no SDK: it checks that a deliberate difference of each kind makes the comparison fail.

The cross test takes the commands of each SDK through one life against the interop server of each SDK, started on the state file that the same SDK bootstrapped.
