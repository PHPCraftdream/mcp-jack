# mcp-jack (TypeScript SDK)

The `mcp-jack` npm package is the TypeScript SDK: it wraps an unmodified MCP endpoint with mcp-jack's authenticated, authorized and audited transport, mirroring the Go `jack` and `server` packages, and also ships the client as the namespaced `client` entry of the root export (mirroring the Go `client` package). It is ESM-only with zero runtime dependencies (only `node:crypto`, `node:fs`, `node:http`) and targets Node >= 20 under TypeScript's strictest settings; install with `npm ci` (the committed `package-lock.json` pins the dev dependencies; CI runs `npm ci --no-audit --no-fund`), build with `npm run build`, type-check with `npm run typecheck`. Conformance tests in `test/` load the normative fixtures from `spec/fixtures/` in place via `npm test` (`node --test`), so a fixture change breaks every SDK at once.

## Conformance kit (`mcp-jack/conformance`)

The subpath export `mcp-jack/conformance` is the public conformance kit for third-party implementors of the SDK's `StateStore` and `DurableAdmission` slots: the runner-agnostic functions `runStateStore(f, t, opts)` and `runNonceDurable(f, t, opts)` take a factory, a three-method `ConformanceAssert` adapter and `RunOptions` (public skip channel `onSkip`); when every checked clause passes they resolve to a `RunSummary` with the kit contract version and the executed/skipped clause IDs, and the first failed clause rejects the promise with `KitFailure` and no summary; capability-gated clauses (SS-10, NA-8/NA-9) are reported skipped with their ID when the reopen hook is absent — never passed. The kit imports no test runner; see [docs/conformance-kit.md](../docs/conformance-kit.md) for the full guide and the Go/Rust counterparts.

## Management commands (`mcp-jack/commands`)

The key, user, invite and store commands of the `jack` binary, for a host program to embed ([spec/07-commands.md](../spec/07-commands.md)):

```ts
import { commandNames, runCommand } from "mcp-jack/commands";

process.exitCode = await runCommand(process.argv.slice(2), { program: "my-tool admin", stdout: process.stdout, stderr: process.stderr });
```

`options.groups` (`"client"`, `"admin"`, `"server"`, type `CommandGroup`) limits the commands to the side the program is on; absent or empty means all. `commandNamesFor(groups)` lists the names of a choice. An unknown group is an error of the host: every call fails with `usage` and the list is empty.

The promise resolves to `0` or `1` and never rejects; `commandNames` lets a host detect a name collision with its own commands. The package root does not load this module. The commands run on Linux, macOS and Windows; on Windows the operator protects the directory. The `nonce-*` and `server-key-*` commands work only with stores created by this SDK. Procedures, including key rotation after an unknown outcome: [docs/operations.md](../docs/operations.md#management-commands).

## Usage

Both adapters share one core: the verifier authenticates and authorizes every request, protocol-native `jack.*` tools are answered directly as MCP CallToolResults, and every other verified answer is signed with the server key (spec 01 sections 4 and 5). The aud check uses the configured audience, never the Host header (reverse-proxy safe); responses are buffered so they can be signed, which means `text/event-stream` is refused with 501 `streaming_unsupported` in v0.1, request bodies over `maxBodyBytes` (default 1 MiB) are answered with 413, and upstream response bodies over `maxResponseBytes` (default 1 MiB; 0 or unset means the default) are answered with a signed 502 `response_too_large` (the overflow answer discards the upstream status text and headers and carries a fresh `application/json` content-type, the mandatory `Jack-Auth` signature header and the `content-length` of its new body). The SSE 501 check takes precedence: it is decided on the declared media type before any body read. `maxResponseBytes` must be a positive safe integer, and `maxBodyBytes` must not be infinite or above `Number.MAX_SAFE_INTEGER`; otherwise `jackFetchHandler` throws at construction. The response cap bounds bytes pulled, not time. On overflow the adapter awaits `reader.cancel()` (inside try/catch, so errors cannot mask the 502), so an upstream whose cancellation promise never settles is outside the byte cap and can still delay the 502. A stream that only yields empty chunks, or never yields, is not stopped by the cap (empty chunks are not retained, so memory stays bounded, but the read continues forever), and the cap cannot bound what `next` buffers before returning its `Response`. A deadline on `next` covers only obtaining the `Response`, not the later body reads or the cancel; a deadline over the whole call including body consumption must wrap the returned handler (e.g. race/abort around the full `handle(req)` call) and is the caller's responsibility, since this SDK has no timeout option. The package exports both adapters from the root (`src/index.ts` re-exports `server/fetch.js` and `server/node.js`).

```ts
// Gateway: wrap the upstream MCP server with a verifier in front.
const verifier = new Verifier({
  aud: "https://svc.example.test",
  state,
  nonces: new NonceStore(),
  native: new Native(),
  now: () => Math.floor(Date.now() / 1000),
});
const next = async (req: Request): Promise<Response> => {
  const body = await req.arrayBuffer(); // the adapter buffered the body; restore the exact bytes
  return fetch(upstream, { method: req.method, headers: req.headers, ...(req.method === "GET" || body.byteLength === 0 ? {} : { body }) });
};
const handle = jackFetchHandler({ verifier, serverKey: seed, maxBodyBytes: 1 << 20, maxResponseBytes: 1 << 20 }, next);
```

The verified caller identity is handed to `next` as a frozen `{ kid, name, admin }` snapshot associated with the forwarded `Request` in SDK-private storage (a `WeakMap`, not an own property of the request) — so handler code can neither discover, replace, nor copy the association onto another `Request` — and reads it only through the exported accessor `jackIdentity(req)`. There is no exported storage symbol and no setter, so an identity can only come from a request that actually verified — request headers, body and query members cannot influence it. The snapshot is per-request: an in-flight handler retains the one it received, and registry changes (including a demotion through `jack.admin.user.set_admin`) affect only subsequent requests. The single `admin` boolean gates only the `jack.admin.*` tools (`403 admin_required`); ordinary MCP traffic is forwarded for every registered, active key, and legacy state files carrying `kind`/`scopes` members are rejected at load, never migrated.

```ts
// Node: serve the same handler from a real socket.
createServer(serveNode(handle)).listen(8080);
```

The adapters release the durable lease themselves. A direct caller of `verifier.verify` with `VerifierConfig.durable` set does it, for accepted and refused results alike, with the returned object itself (a copy releases nothing):

```ts
const result = verifier.verify(request);
try {
  await answer(result); // the application's own response path
} finally {
  finishAdmission(result);
}
```

## Software user keys

Software user keys are role-opposite and root-level exported (module `src/user-key.ts`, zero new dependencies): on the client side, `ClientUserKey` and `generateClientUserKey()` import or generate the private Ed25519 key, `sign`, and expose only the public identity — `new ClientUserKey(seed)` accepts exactly a 32-byte `Uint8Array` and copies the seed bytes into the key object at construction without retaining the seed, `sign`/`publicKey` (a fresh copy per call) satisfy the client package's `Signer` interface structurally, and `ClientUserKey` has NO private export. On the server side, `ServerUserKey` imports ONLY a strictly validated public key: it must pass the SDK's existing `validatePublicKey` rules (exactly 32 bytes, canonical, on the curve, not the identity, in the prime-order subgroup — violations arrive as `JackError` with code `key_rejected`), and it exposes only `kid()` and `publicKey()` with no private access, no sign, and no recovery path from public to private. `issueUserKey()` is server-local issuance returning `{ server, handoff }`: the `server` object is the public-only identity to retain (e.g. as registry material; never any private key), and `handoff` (`UserKeyHandoff.exportSeed()`) is the ONLY explicit private export — a fresh plaintext copy of the 32-byte issued seed per call, NOT consumed by the call, for delivering the seed to the client out of band; the transport is the deployer's responsibility and the SDK performs no network issuance. Default serialization and inspection of the client, server and handoff objects reveal no secret. Portable serialization is implemented as additive named exports from the same root (module `src/user-key-transfer.ts`, re-exported by `src/index.ts`; design `docs/design/user-keys.md` sections 3, 4, 5, 7, 8 and 10). All document imports run one canonical strict pipeline: input over 4096 bytes is `oversized_envelope`; then strict UTF-8 decoding plus a narrow surrogate precheck on raw JSON string tokens (every `\uD800..DBFF` escape must be immediately followed by its `\uDC00..DFFF` low surrogate in the same token, escaped backslashes honored, lone surrogates and malformed escapes refused as `malformed_json`) run BEFORE platform parsing, so all platforms agree on the class; then the ordered semantic checks (version, type, exact member set, field types, canonical base64url encodings, strict public-key validity, seed-to-public and kid consistency) and finally the exact canonical-bytes gate — the input bytes must equal the canonical serialization of the parsed object, so duplicate members, alternate escape spellings, added whitespace and unknown members are never accepted and never repaired. Errors are a closed shared class set (`malformed_json`, `wrong_root_type`, `oversized_envelope`, `unknown_version`, `unknown_type`, `bad_member_set`, `wrong_field_type`, `bad_encoding`, `bad_url`, `invalid_public_key`, `seed_pub_mismatch`, `kid_mismatch`, `non_canonical_bytes`, `wrong_envelope_type`, `private_material_rejected`, `not_private`, `server_identity_mismatch`), delivered as the SDK's existing `JackError` with `httpStatus 0` (these codes never become HTTP responses), with diagnostics carrying only class, member name and observed lengths — never decoded values. `exportUserKeyPublicEnvelope(signer)` serializes any nonextractable `Signer`-shaped value (`publicKey()`/`kid()` only) into the canonical public envelope after validating the public key and that the supplied `kid` is the key id of those bytes. `importUserKeyPublicEnvelope(bytes)` returns the public-only data `{ pub32, kid }` with no sign method and no secret capability (secret operations on it would be `not_private`). `importServerUserKeyPublicEnvelope(bytes)` builds the existing public-only `ServerUserKey` and answers any private envelope or client credential with `private_material_rejected` (the security class wins over the wrong-kind class). `importClientUserKeyPrivateEnvelope(bytes)` imports a canonical private envelope into a software `ClientUserKey` (wrapping the existing from-seed constructor). `importClientUserKeyCredential(bytes, expected)` takes a canonical client credential plus a REQUIRED independently trusted expected tuple `{ url, aud, server_public_key, server_kid }` supplied out-of-band (section 8): trust checks run only after the whole document pipeline accepts — a structurally invalid credential fails its pipeline class, never `server_identity_mismatch` — comparison uses the exact decoded UTF-8 bytes of all four fields with no normalization or case folding, and a missing, incomplete, invalid or conflicting expected tuple is `server_identity_mismatch`; refusals return nothing and mutate no caller state, and the SDK performs no persistence or profile mutation. On success it returns `{ signer, connection }` where `signer` is the software client key and `connection` carries the decoded tuple plus `baseUrl`/`serverKey` (fresh copies), ready to feed the existing `client.Client`. `validateUserKeyCredentialForServer(bytes, expected)` runs the same pipeline and then the same comparison against the server's own configured identity (tooling and tests; not a network feature). `issueUserKeyCredential(config, randomSource?)` is local pure issuance with injected deterministic randomness (default `node:crypto.randomBytes`, overridable like the existing invite-code random pattern so tests can fix it): it validates the config tuple, derives the client key from 32 random bytes, and returns an `IssuedUserKeyCredential` whose `exportCredential()` returns a fresh independent copy of the canonical credential bytes on every call (no one-shot consumption state, no new error class for reuse), whose `publicIdentity()` is the public-only `ServerUserKey` for normal registration, and whose `String`/JSON/inspection form redacts by default; there is no sign method and no seed accessor; the result type validates its inputs at construction — a canonical credential whose ISSUED CLIENT key is exactly the supplied public identity (`publicIdentity()` is the issued user's public-only identity for registration, NEVER the credential's embedded server pin), with oversized input refused before any copy and mismatched identities refused `server_identity_mismatch` — while the factory `issueUserKeyCredential` remains the normal creation path. Security facts: the client and server surfaces never export private material, credentials never contain server private keys (the exact credential member set makes any such member `bad_member_set`), the module performs no persistence, profile or registry writes and no network issuance, no SDK surface prints or logs envelopes, credentials or seeds at any level, there is no TOFU, no silent pin replacement and no automatic rotation anywhere, and private envelopes and credentials are UNENCRYPTED plaintext secret copies whose safe delivery, backup and storage remain the caller's responsibility (no zeroization is guaranteed, and the secret lives with the issuer handle for its lifetime). This section documents the implemented public consumers, not disconnected helpers. The shared test table `spec/fixtures/user-key-transfer.json` is materialized in `test/user-key-transfer.test.ts` like the other fixture-driven tests (all 66 cases — 14 positives, 51 negatives, 1 context case — plus the 14-row acceptance table of section 12.3). The module is a raw, context-free foundation — no file IO, no serialization format, no versioning — and it is NOT ready-to-connect authentication: connection credentials (endpoint, audience, server public key and kid — never a server private key) come from the transfer contract above and must be validated against an independently trusted expected pin that is never silently replaced; a server key taken from an untrusted bundle is by itself not MITM protection, and there is no automatic rotation and no trust-on-first-use anywhere. As with all JavaScript secrets, `UserKeyHandoff.exportSeed()` output cannot be zeroized: the engine and GC keep uncontrolled copies and bytes stay readable until collected, so no hardened-storage claim is made and callers are responsible for their copies.

## Modern profile (MCP 2026-07-28)

`jackFetchHandler` takes `profile: "legacy" | "modern" | "both"` (default `"legacy"`, byte-identical to 0.1.x). The `modern` and `both` profiles run spec 04 section 5 after authentication and body classification: `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` are validated against the signed body, `Mcp-Param-*` is forwarded untouched, `Mcp-Session-Id` and `Last-Event-ID` are stripped, and refusals are signed JSON-RPC errors. The wrapped handler receives the raw header instances in original order and casing (minus `Mcp-Session-Id`/`Last-Event-ID`) via `jackHeaders(req)`; through the node adapter those are the true repeated instances, while a bare Fetch `Request` has already merged them, so a comma-joined `MCP-Protocol-Version` or `Mcp-Method` is treated as repeated and a comma-joined `Mcp-Name` as one instance; names are then lowercased and sorted, not in received order ([spec 04 section 5.0](../spec/04-modern-profile.md#50-what-the-http-adapters-preserve)). A HEAD refusal is signed over the empty body because HEAD responses carry no content, and only the modern era sets `jackHeaders` (the legacy era forwards the original `Headers` view unchanged, byte-identical to 0.1.x). Native `jack.*` results carry `resultType` and `serverInfo` in `_meta` in the modern era only.

The package root also exports the shared helpers: `encodeHeaderValue`/`decodeHeaderValue` (C3/C4), `validateAnnotations`/`projectArguments`/`filterToolDefinitions`/`filterEventTypes` (C5/C6/C11), `detectEra` (C9), `buildRequestMirrors` (C1/C2), `classifyModernRequest` (S1-S12), `SERVER_PROFILES`, `MODERN_REFUSALS` and `MODERN_MIN`.

On the client side, `Client` takes `era?: "legacy" | "modern" | "auto"` (default `"legacy"`). `new client.ModernClient(client, options)` adds `call`, `listTools`, `listEvents` and `detectEra`, projects `x-mcp-header` arguments into `Mcp-Param-*`, retries once after a `-32020` (C10/C12), and caches verified results privately only (C8, `cacheResults`). `buildRequestMirrors` returns its C2 headers in the C2 order, and that list order is the only order the SDK guarantees: a Fetch or Node transport may normalize header order and spelling when it serializes the request. The private C8 cache is keyed by the actual wire params plus the era and the negotiated version, returns defensive copies, and is cleared when negotiation changes the version.

## Client

### Client URL policy

The client (`Client`, `clientFromProfile`/`loadProfile`/`validateProfile` and `createSigningFetch`) judges the destination as a raw string, before any URL parsing, locally and before signing or any `fetchImpl` call (spec 01 section 1; `docs/design/interop.md` section 9; table `spec/fixtures/client-url-policy.json`). `https` is accepted for any well-formed host. `http` is accepted only for a literal canonical `127.x.y.z` or `[::1]`. `localhost` and its aliases, non-canonical IPs (`127.1`, `0x7f.0.0.1`, `2130706433`, ...), userinfo, percent escapes in the authority (which also refuses zone IDs), backslashes, whitespace/control/non-ASCII bytes and bad ports are refused with `DestinationRefusedError`; percent-encoded path and query bytes stay accepted and are signed as given; there is no DNS and no insecure opt-out. `checkDestination(raw)` is exported. For `URL` and `Request` inputs of `createSigningFetch` the check runs on the serialised `.href` / `.url`.

Redirects are never followed: `redirect: "error"` is always passed to the fetch, and an answer from an injected fetch with status 301, 302, 303, 307 or 308, type `opaqueredirect`, `redirected` set, or a url that is non-empty and different (the fragment is ignored in this comparison) is refused with `RedirectRefusedError` and its body cancelled. Other 3xx statuses (300, 304) are not redirects and are verified normally. This is a no-follow guard so a signed request is never verified against another target; it is not TLS enforcement. A caller-supplied `fetchImpl` must use TLS for `https` URLs, connect to exactly the URL it is given and not follow redirects; the SDK cannot police an arbitrary custom fetch.

## Interop executables

`tsconfig.json` has `include: ["src"]` and `rootDir: "src"`, so `npm run build` compiles the two interop executables to `dist/interop/` alongside the library. Run the build in `ts/`, the executables from the repo root (that is where `interop/targets.json` resolves the paths):

```
npm run build
node ts/dist/interop/server.js --aud <aud> --state <file> --server-seed-hex <64 hex> [--bootstrap-ttl <seconds>] [--verify-only]
node ts/dist/interop/client.js --url <base-url> --seed-hex <64 hex> --server-public-key <b64u> --aud <aud> --scenario <name> [--seeds <file>] [--ts <n>] [--nonce <b64u>] [--arg k=v]...
```

## Standalone package consumer (CI)

The checkout is version `0.1.0`; `private: true` was removed on the owner's order, and publication happens only through the owner-dispatched manual workflow. The ordinary `npm run build` above is unchanged and continues to compile the interop executables for existing CI. The consumer artifact uses the separate library-only `npm run build:package` configuration, which excludes `src/interop/`.

From the repository root, prepare an npm tarball and its allowlisted member inventory, then verify it from an isolated consumer install:

```
node tools/consumer/package-ts.mjs tools/consumer/.scratch/ts-consumer
node tools/consumer/verify-ts.mjs tools/consumer/.scratch/ts-consumer
```

The preparation script is CI-only and requires `GITHUB_ACTIONS=true`; the stage must be a new direct child under `tools/consumer/.scratch/`. It builds into that stage, then stages only library `dist` JavaScript/declarations, this README, and byte-for-byte copies of the root `LICENSE-MIT` and `LICENSE-APACHE`; it runs `npm pack` with the private metadata retained. The stage contains the tarball, inventory, and intermediate `build/`, `package/`, and `npm-cache/` directories. `tools/consumer/.scratch/` is ignored by Git. The verification driver installs the tarball and the consumer fixture's own TypeScript tooling into a stage-local `consumer/` directory, checks the installed-file inventory and exact license bytes, type-checks `smoke.ts` using only the `mcp-jack` package-root import, then executes it against a bounded real loopback server. The smoke covers client-key public transfer, issuer credential import against a separately constructed trusted server tuple, a signed client/server round trip, wrong-server-pin refusal, and tampered-request refusal. No consumer lockfile is copied from the SDK.

CI runs the pair above as the consumer ts job (Node 20 and 22): the stage below `tools/consumer/.scratch/` is created fresh per run by the packaging driver, and the verification driver installs the tarball into a stage-local `consumer/` directory there; the tarball, inventory, and generated install/compiler files remain in that stage.

## Candidate rotation trust store

The additive `rotation` namespace exposes `RotationTrustStore` and the type
`RotationStoreOptions`. This is an explicit candidate-profile storage API; the
existing static `client.Client`, credentials, server adapters and authorization
rules do not opt into it automatically. The store itself does not send requests;
the explicit candidate HTTP client below is separate. Native server tools,
publication and recovery workflows are not implemented by this storage API.

Provision `binding`, immutable `window` (1–120 seconds) and `checkpoint` from an
independently trusted source, never from an unverified response or a store file
being adopted. `RotationTrustStore.initializeUnused(stateFile, options)` is a
separate, explicit operation for a proven unused profile and never overwrites an
existing file. Normal startup uses only `RotationTrustStore.open(stateFile,
options)`; missing, incompatible, dirty, unsafe or uncertain state is a refusal,
not an instruction to initialize, reset or retry.

The concrete synchronous rotation file stores are supported on every platform
through three profiles — Linux (strict), Windows, and portable (macOS and every
other target) — and their APIs are exported through the `rotation` namespace in
`src/rotation/index.ts`. `STORE_PLATFORM` and `storePlatformForHost` select
`linux`, `win32` or `portable`; `storePlatformForHost` returns `portable` for
every other host string, and no platform is refused as unsupported. Windows
paths that are not absolute and normalized still fail closed.

All three platform profiles preserve the same candidate contract: `binding`, `window`
(1–120 seconds) and `checkpoint` come from an independent out-of-band source and
stay immutable; initialization is explicit for a provably unused profile; bounded
state, strict recovery rules, a single owner, and fail-closed handling of dirty,
unsafe or uncertain outcomes remain in force. An exclusive owner marker and a
dirty logical epoch prevent concurrent/restart admission. Stale markers are never
broken by PID checks or removed automatically. Unknown write outcomes retain the
startup gate and artifacts; do not delete them to make startup succeed.

On Linux, the immediate parent must belong to the current UID with mode 0700;
state and owner files must be regular, current-UID files with mode 0600 and one
hard link. Ancestors are checked for ownership and unsafe write permissions; only
ext4, XFS and Btrfs are accepted. Opens use `O_NOFOLLOW`, and updates flush the
containing directory. Unsafe owner/mode, link, symlink and unsupported-filesystem
cases fail closed.

On Windows, the SDK does not check directory privacy, ACLs, owners or ancestors:
run it under a dedicated user and protect the store directory yourself. Files are
flushed before same-directory rename, but there is no directory flush, so rename
after file fsync does not guarantee directory-entry persistence after power loss.
Final-component symlink refusal is best effort. See the Windows paragraph in [the
operations guide](../docs/operations.md); Windows behavior marked **UNVERIFIED**
in [audit section 6](../docs/design/windows-sdk-audit.md#6-outcome) includes
power-loss survival, network/non-NTFS filesystems, replacement while an external
handle is open, and junction/reparse-point refusal.

On the portable profile (macOS and every other target), per
[the portable file profile design](../docs/design/portable-file-profile.md), the
same store APIs, formats, recovery rules and fail-closed behavior run unchanged;
no platform is refused as unsupported. Directory privacy is the operator's
responsibility: the SDK checks nothing, and protecting the store directory is
your job, as on Windows. Paths are absolute and clean; final-component symlink
refusal is best effort. File data is flushed via libuv; on Apple/macOS targets
it tries `F_FULLFSYNC`, then `F_BARRIERFSYNC`, then `fsync`, while other Unix
targets use plain `fsync`. Directory flush after replacement
tolerates only the error codes listed in [the operations notes](../docs/operations.md)
(for example a directory `fsync` the file system does not support); any other
error fails the replacement. Portable-profile directory flush behavior is
UNVERIFIED on macOS, FreeBSD and every other target: the macOS CI jobs exercise it
without making its power-loss behavior verified or guaranteed. FreeBSD runs the Go and
Rust tests in CI; TypeScript is not run on FreeBSD, and no other Unix is tested
there.

The protected bundle contains separate logical whole-snapshot and authoritative
ClockGuard records. `snapshot()` is a committed read, not a fresh clock sample,
readiness proof or ACK. `rawClock()` is preliminary; `advanceAndCheck()` and
`checkSnapshotClock(expected)` perform the authoritative monotone clock operation.
`compareAndSwap(expected, desired, clock)` requires the exact current snapshot and
captured guard, extends validated history and leaves logical guard bytes unchanged;
a copied snapshot tuple alone is not time authority. No method retries an unknown
operation or clears an unsafe rollback latch on catch-up. `close()` releases a
healthy, settled owner only; network callers need their own final authority and
response-lifetime gates. All synchronous callbacks and I/O must be bounded and
non-reentrant; this API cannot preempt an arbitrary stalled callback.

The local bundle limit is 16 MiB, distinct from the candidate refresh HTTP body
limit of 256 KiB. Checksums detect accidental corruption; they are not a MAC, backup rollback
oracle, physical-volume quota, power-loss certification or storage encryption.
Raw file ownership and protected-bundle helpers are not namespace exports. Network
client/server integration and independent release review remain separate gates.

### Candidate response controller

`rotation.RotationController` takes an explicitly opened `RotationTrustStore` and
leaves its lifecycle with the caller. `RotationResponse` contains the actual HTTP
status, raw `Jack-Auth` header values, the signature of the actual outgoing request
(not its request ID or entire auth header), and the exact fully buffered response
bytes. The caller's transport must enforce destination/TLS policy, reject redirects
and bound the entire exchange, headers and body. This controller itself does not
send requests, install transport hooks or change the existing static client.

`verifyResponse(response)` returns an owned body only after known-carrier signature,
whole-state/ClockGuard and final freshness/key-interval checks. Ordinary response
bodies are not decoded as key announcements and never extend trust.

`acceptRefresh(response, expectedId, cursor)` is only for a caller's explicitly
requested single `jack.server.key` success page, with that request's actual ID,
signature and ACKed cursor. It verifies the native envelope, carrier/current binding,
record proofs, history/framing and strict first-bridge gate before one exact CAS.
The returned `head` is the server's declaration; only `terminal` was considered for
ACK. `committed: false` means an authenticated empty/duplicate no-op, not permission
to adopt an advertised but unfetched head. The method performs no fetch, automatic
pagination or retry. The caller must explicitly request each subsequent page.

A thrown exception does **not** imply that trust remained unchanged: a final
freshness/cutoff failure can follow a confirmed commit. That commit is never rolled
back. An uncertain write instead fences the owner; do not retry, reset, delete the
owner marker or silently replace trust. A snapshot's copied clock tuple remains a
CAS dependency, not a fresh time source. Raw file ownership, protected-bundle
serialization and refresh-state helpers remain internal. This low-level controller
does not send HTTP requests. The separate explicit client below adds transport;
the server wiring is described under "Candidate server wiring" below.

### Explicit candidate HTTP client

`new rotation.RotationHTTPClient(store, signer, timeoutMs)` binds an explicitly
opened store and request signer to the store's independent endpoint/audience.
The deadline must be an integer from 1 through 30000 milliseconds. There is no URL,
audience, trust-key, redirect, proxy, agent, retry, or per-request signer override.
The existing static `createSigningFetch` and clients are unchanged.

`call(body, optionalAbortSignal)` sends one POST of owned buffered bytes (at most
1 MiB) and returns authenticated status/body only after controller and final
exchange-lifetime checks. Ordinary replies never extend trust. `refresh(signal)`
explicitly sends one `jack.server.key` page request from the captured ACKed cursor,
limits its response to 256 KiB, and delegates one-page acceptance to the controller.
It never requests another page automatically. A late deadline/cancellation error,
like a late controller error, can follow a confirmed ACK without rolling it back.

Transport uses Node's native HTTP/HTTPS request API with a fresh connection,
normal certificate verification and TLS 1.2 minimum, no environment proxy,
redirect following, transparent decompression or automatic retries. Raw auth
header values are preserved; headers are bounded at 16 KiB. Encoded responses and
text/event-stream are refused. The exact raw path/query is signed and transmitted;
URL fragments are not sent. A monotonic total deadline spans storage, signing,
connection, headers, body and final controller work; synchronous callbacks still
cannot be preempted, but expired work cannot dispatch or return a body. Abort and
error paths destroy owned request/response resources. Store lifecycle remains
caller-owned; closing/fencing it while an exchange is in flight prevents verified
body delivery. Transport/deadline helpers are not namespace exports.

### Candidate server ring state and `jack.server.key` page service

The server side of the candidate protocol is built bottom-up. The state and page functions below are
platform-independent; `rotation.RotationServerStore` is a file store supported
on every platform (Linux strict, Windows, portable). There is no
`unsupported` platform value or unsupported-platform refusal branch; see the platform notes above. Signer selection and
response authorization exist on the provider; the HTTP and native wiring below
is additive to the unchanged current-v1 adapters.

`rotation.validateRotationServerSnapshot`, `validateRotationServerPublication`,
`encodeRotationServerSnapshot` and `decodeRotationServerSnapshot` model the
protected server snapshot: the same whole public trust value as the client plus
exactly one opaque signer reference (at most 1024 UTF-8 bytes, never a key
authority) per retained key. References never enter the public trust encoding.
A publication is exactly one adjacent transition with revision + 1, byte-identical
retained records and references, no fence on either side, and fixed `P` equal to
the new key's activation minus 48 hours; it is a validator, not authorization.
The strict codec rejects duplicate/extra/null members and non-canonical numbers,
ignores object order, and preserves fence/unsafe flags instead of repairing them.

`rotation.decodeRotationServerKeyArguments(text)` accepts only the exact
`{after_ordinal, after_hash}` object (integer literal 0..2^53-1 where the literal
`-0` is zero, `-` only at ordinal 0, canonical unpadded base64url SHA-256 otherwise) and reports every other shape as
`invalid_params`. `rotation.rotationServerKeyPage(snapshot, cursor, signerPublicKey)`
builds the structured result from one validated snapshot: at most 16 records from
the exact cursor, the selected signer as `current`, and `complete` only when the
page reaches the head. A cursor outside the retained ring or with a wrong hash is
`rotation_checkpoint_unavailable`; a signer outside the ring is
`rotation_state_unavailable`. Callers must still perform the authoritative clock
check and signer-eligibility selection before building a page and the final
emission guard after it.

`rotation.RotationServerStore` keeps one bounded, validated server ring under the
same platform-aware file profile as the client trust store, with an exclusive
owner marker and checksum seal for accidental corruption only; a separate file
domain prevents opening a client file as a server file or vice versa. The
immutable out-of-band binding, window and checkpoint and the fail-closed
dirty/unsafe/unknown startup rules are shared across all three profiles. Linux
uses the directory and file protections described above. On Windows, directory
privacy is the operator's responsibility and there is no directory flush, so a
rename after file fsync is not a power-loss durability guarantee; final-component
symlink refusal is best effort. On the portable profile (macOS and every other
target), directory privacy is likewise the operator's responsibility, directory
flush tolerates only the error codes the operations notes list, symlink refusal
is best effort, and file flushing follows the
platform-aware chain described above: on Apple/macOS targets the libuv chain
(`F_FULLFSYNC`, `F_BARRIERFSYNC`, `fsync`), on other portable Unix plain
`fsync`; the portable-profile directory flush is UNVERIFIED on macOS, FreeBSD
and every other target (the macOS CI jobs exercise it without making its power-loss
behavior verified or guaranteed). See [the Windows operations notes](../docs/operations.md),
[audit section 6](../docs/design/windows-sdk-audit.md#6-outcome), including
its UNVERIFIED items, and [the portable file profile design](../docs/design/portable-file-profile.md).

`rotation.RotationServerStore.initializeUnused(path, options)` takes the
independent endpoint/audience/window/checkpoint plus the opaque `anchorReference`
of the anchor key and never replaces an existing file; `open` acquires the
exclusive owner, sets the dirty serving epoch before the first clock sample and
refuses dirty, fenced or unsafe state without clearing it. The server ClockGuard
is separate from the nonce store and the client trust: `advanceAndCheck` and
`checkSnapshotClock` are the only operations that move the monotone high-water
mark, a rollback or invalid sample latches `unsafe` and a later catch-up never
clears it. `compareAndSwap(expected, desired, clock)` writes exactly one
validated fixed-P publication when the stored ring and guard still equal the
captured values; it never rewrites the ClockGuard, and an uncertain outcome
fences the owner and reports `rotation_state_unknown` without retry.
`acquireServingLease()` holds the dirty epoch until its idempotent release;
`close()` refuses new operations at once but only completes after every lease is
released, because synchronous code cannot wait. A fenced or crashed owner keeps
its marker and dirty state until an explicit supported recovery exists; none is
provided here. A self-consistent backup rollback is not detected.

`rotation.RotationServerProvider(store, keys)` binds a `RotationServerStore` to the
out-of-band signer inventory: each `{reference, signer}` handle is pinned (public
key copied, 32 bytes, valid Ed25519; reference at most 1024 UTF-8 bytes) and must
match the ring's opaque reference and key. The constructor refuses to build unless
the committed ring, a fresh ClockGuard sample and every handle the ring needs are
ready: the handles of all pending keys and of the current signer are required,
retired handles are optional. `selectSigner(snapshot, clock)` picks the eligible
key with the greatest ordinal and never falls back to another key.
`announce(reference, kid)` is one explicit authorization of an already configured
next handle: the record's `P` is the single fresh clock sample, the new key joins
the ring through one exact CAS, and any refusal, conflict or unknown outcome is
reported without retry. Re-entering `announce` from a signer callback is refused.

`ServerKeyTool(store, provider)` (a `NativeTools` implementation, exported with the
server modules) serves only the candidate `jack.server.key` route and never
forwards: it decodes the strict arguments (`400 invalid_params`), takes a serving
lease, reads one committed snapshot, checks the audience, the cursor (`409
rotation_checkpoint_unavailable`), a fresh server ClockGuard and the selected
signer, and returns one page of at most 16 records. Storage, clock or signer
failures map to `503 rotation_state_unavailable` without details. It is wired
into the verifier through the separate `serverKeys` tool route described below.

### Candidate server wiring: rotation response signing and the `jack.server.key` route

`HandlerConfig` takes either the static `serverKey` or the rotation profile
`rotationKeys` — a `ResponseKeyProvider`; `rotation.RotationServerProvider`
implements it structurally — never both and never neither: any other
combination throws at construction, exactly like the existing configuration
errors. A verifier configured to route `jack.server.key` (new
`VerifierConfig.serverKeys`, reported by `verifier.routesServerKey`) without a
rotation profile is also a construction error: candidate server-key delivery
requires ResponseKeys, mirroring Go's `NewHandler`.

Verifier dispatch: `serverKeys` routes only the candidate `jack.server.key`
tool (read-only, authenticated caller required, audience check inside the
tool); it is not a member of the 11 current-v1 native tool names, and those
tools keep their existing routing and audit behaviour, while the candidate
tool writes no audit event. Without `serverKeys` the tool stays denied exactly
as today (`403 operation_denied`), and the static server-key path is
byte-for-byte unchanged.

Response signing under rotation mirrors Go `writeAuthorized`. The upstream
answer is fully buffered before authorization, so the serving lease is never
held across network I/O. The provider then selects the signer with one fresh
ClockGuard sample; the response timestamp is that sample, with the existing
signing string, kid derivation and header format unchanged. After the
signature is computed, a one-shot final gate takes a second fresh sample and
re-selects the signer: any retirement, clock regression, snapshot change,
unavailable/closing/fenced store, failing signer callback, or a
`jack.server.key` page whose exact wire bytes do not decode and match the
committed ring discards the computed signature and answers the unsigned `503
rotation_state_unavailable` "response authorization unavailable". No retry, no
other key, no unsigned fallback that could pass for success; the nonce stays
consumed.

Deliberately not provided: no remote reset or recovery (dirty/fenced/unknown
state keeps its startup gate); `announce` stays an explicit single-publication
operation; and the Go gateway's refusal of callers authenticated by server
keys (the `serverKIDs` deny in `internal/cli/internal/gateway/gateway_native.go`) is a
gateway-layer rule the SDK server package does not implement — a TS gateway
would have to enforce it itself.

