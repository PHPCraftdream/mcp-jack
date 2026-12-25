# Operating mcp-jack

This guide is the operator runbook for the 0.1.0 release line: the Go CLI (`jack`), its modern-profile additions, and the management commands that all three SDKs share. The gateway defaults to legacy, and the bridge defaults to legacy; modern behavior is opt-in. For the project overview see [../README.md](../README.md); for the historical design reference see [design/cli.md](design/cli.md).

## Deployment shape

The production chain below shows the Go CLI gateway and stdio bridge. The gateway defaults to the legacy profile; configure `modern` or `both` explicitly for modern requests and signed streams:

```
MCP client (stdio)
  -> jack bridge        (local stdio entry; legacy default, modern/auto configurable; pipes / FIFOs / UNIX-domain sockets only)
  -> [TLS-terminating reverse proxy in front, if the gateway is reached remotely without required encryption]
  -> jack gateway       (authenticated loopback HTTP listener; legacy default, modern/both configurable)
  -> fixed Unix-socket hop (mode 0600, owner-controlled 0700 directory)
  -> upstream MCP application
```

- The reverse proxy, when present, is an external trusted component. It must preserve the signed origin-form request target and the exact request body bytes; any rewrite of the target or body breaks signature verification.
- The gateway validates the upstream socket type, owner, parent directory and permissions at startup and on every dial. The upstream application must listen ONLY on that Unix socket and must not bind any TCP port or other ingress. Absence of another listener is an operator prerequisite — permissions do not prove it.
- One owner per state: state files are created with `O_CREATE|O_EXCL` and carry an owner marker. Exactly one gateway may serve a given state file. There is no clustering, no HA mode, no lock bypass, and no automatic stale-owner recovery.
- Known persistence caveat (owner-accepted limitation): filesystem operations — state writes and socket checks — are synchronous and not hard-bounded in time. Deploy on a healthy local filesystem.
- The gateway rebuilds outbound headers from scratch. In all profiles it forwards only `Accept`, `Content-Type` and `MCP-Protocol-Version`; `modern` and `both` additionally forward `Jack-Accept`, `Mcp-Method`, `Mcp-Name` and syntactically valid `Mcp-Param-*` fields. It sets `X-Jack-Kid`, `X-Jack-Name` and `X-Jack-Admin` from the verified identity. `Jack-Auth` and arbitrary caller headers are never forwarded.
- The bridge answers `tools/call` for `jack.*` tools locally with a generic JSON-RPC error (`-32602`); it does not point callers to a receiver. These calls are never signed or forwarded. Enrollment and administration use the [management commands](#management-commands), never the bridge. Callback receipt is separately available through `jack events receive`.
- Only `jack.enroll` is permitted natively by default. `native_admin: true` additionally enables the user/invite admin tools. `jack.whoami` and user-key rotation (`jack.key.rotate`) are served natively to every registered caller except the server's own keys, and a rotation to one of the server's keys is refused. Server-key rotation (`jack.server.key`, unless a rotation profile is configured) and unknown `jack.*` tools are refused. No `jack.*` tool is forwarded upstream.
- The gateway does not authorize application traffic: `admin` gates only `jack.admin.*`, and every other call of every registered key reaches the upstream, which must decide from `X-Jack-*` itself. `Mcp-Param-*` values are unsigned, unchecked against the arguments and must not decide access. Profile `both` still accepts legacy-era requests, without any mirror-header check.

## Files and permissions

Every path argument and every path inside configuration must be an absolute, clean native path of at most 4096 bytes. Directories are never created implicitly. The management commands follow [../spec/07-commands.md](../spec/07-commands.md) section 4: the table below is the POSIX profile. On Windows they accept only drive paths with backslashes and no reserved device names, read only regular files that are not symbolic links or junctions, and neither check nor set permissions: restrict the directory yourself.

| Rule | Detail |
| --- | --- |
| File mode | Secret, config and state files must be regular owner-owned files with mode exactly `0600` |
| Directory mode | Containing directory must be owner-owned with mode exactly `0700` |
| Symlinks | Symlink files and symlink ancestors are rejected |
| Ancestors | Must be root- or current-user-owned and not group/world-writable (a root-owned sticky directory is acceptable) |
| Creation | `O_CREATE|O_EXCL` mode `0600`, file and directory flushed; never overwrites an existing file, pin, symlink or stale owner marker |
| Scope | Permission checks assume a trusted local operator account; they do not protect against root or another process with the same account |

Configuration is strict JSON: version 1, unknown and duplicate fields rejected, maximum 16 KiB. Keys, seeds and invite codes are given as file paths, never inline. The one inline secret is `subscriptions[].secret` in the `jack events receive` config, so that file is a secret itself: the receiver reads it only under the rules of the table above. The configurations of the management commands are stricter: member names are exact, and a missing or `null` member, an integer with a fraction or exponent and an unpaired surrogate are refused.

Key and document formats:

- Server / user secret: exactly 32 raw seed bytes (`jack keygen server` / `jack keygen user`).
- Server public file: JSON `{"server_public_key": "<b64u>", "server_kid": "<kid>"}`.
- Invite code: exactly 43 canonical base64url characters.
- State: SDK version-1 registry/invite document containing public identities and hashed invite IDs only.

## Platform support

| Capability | Linux | macOS | Windows |
| --- | --- | --- | --- |
| CLI binary (`jack`) | Qualified | Qualified (darwin/arm64: help, keygen, bootstrap, enroll, static legacy gateway, legacy bridge) | Management commands run, tested in CI; permissions are the operator's responsibility |
| Static legacy gateway + legacy bridge | Yes | Yes | No (fail closed) |
| Modern gateway profiles, bridge eras and events receiver | Implemented; platform qualification not stated | Implemented; platform qualification not stated | No (fail closed) |
| Durable nonce store (optional, in all three SDKs) | Qualified (strict private-file profile) | Supported, tested in CI; portable profile, privacy is the operator's responsibility (see "Durable nonce store across SDKs") | Supported, tested in CI; privacy is the operator's responsibility (see "Durable nonce store across SDKs") |
| Rotation stores (server and client trust store; file backends) | Qualified (strict private-file profile) | Supported, tested in CI; portable profile, privacy is the operator's responsibility (see "Durable nonce store across SDKs") | Supported, tested in CI; privacy is the operator's responsibility (see "Durable nonce store across SDKs") |
| Go/Rust/TypeScript SDKs | Tested | Tested | Tested (CI) |

Bridge stdio requires pipes, FIFOs or UNIX-domain sockets; regular files and terminals are rejected, and non-Unix stdio is unsupported. The bridge `era` setting defaults to `legacy`; `modern` and `auto` select the modern-capable bridge behavior.

## First deployment

```console
jack keygen server --secret /etc/jack/server.seed --public /etc/jack/server.public.json
jack keygen user --secret /etc/jack/client.seed --public /etc/jack/client.public.json
jack bootstrap --state /var/lib/jack/state.json --invite-file /var/lib/jack/invite.first
jack gateway --config /etc/jack/gateway.json
jack enroll --config /etc/jack/client.json --invite-file /var/lib/jack/invite.first --name ops-client
```

The bridge client config accepts optional `era` values `legacy`, `modern` or `auto`; omission is `legacy`. `auto` probes `server/discover` using verified era negotiation. The gateway profile accepts `legacy`, `modern` or `both` in config or `--profile`; omission is `legacy`. First, provision `/etc/jack`, `/var/lib/jack` (mode 0700), and the client config; the CLI never creates directories. `jack enroll` signs a `jack.enroll` call against the endpoint in the client config — that endpoint is the running gateway, so it must already be up before enroll runs.

Gateway config (`/etc/jack/gateway.json`, minimal):

```json
{
  "version": 1,
  "aud": "mcp-jack",
  "server_seed_file": "/etc/jack/server.seed",
  "state_file": "/var/lib/jack/state.json",
  "listen": "127.0.0.1:8080",
  "upstream_socket": "/var/lib/jack/upstream.sock",
  "upstream_url": "http://upstream/mcp",
  "call_timeout_ms": 10000,
  "max_concurrent": 8
}
```

`listen` must be a literal IP address with a nonzero port. An address other than loopback needs `"encryption": "required"`, because clients then reach the port without TLS (see [A port without HTTPS](../README.md#a-port-without-https)). `durable_nonces` and `native_admin` are optional: omitting `durable_nonces` selects the volatile in-memory store; `native_admin` defaults to `false`. `durable_nonces` is an object with `path` (absolute path of the initialized nonce store), `deployment_id` and `window`; the gateway accepts a `window` of 1 to 30 seconds (30 is the default of the protocol), because a larger window would let unauthenticated enrollment attempts fill the nonce capacity at the gateway's admission rate. `call_timeout_ms` must be in 100..30000; `max_concurrent` in 1..64, or 1..32 when `durable_nonces` is selected. Requests that may become signed streams use at most three quarters of `max_concurrent` (rounded so that at least one slot stays free), so long streams cannot shut out an administrator; with `max_concurrent: 1` there is no reserve.

Client config (`/etc/jack/client.json`, written by the operator; `jack enroll` only reads it). `server_public_key` and `server_kid` are provisioned out of band from `/etc/jack/server.public.json`:

```json
{
  "version": 1,
  "endpoint": "http://127.0.0.1:8080/mcp",
  "aud": "mcp-jack",
  "server_public_key": "<placeholder-b64u>",
  "server_kid": "<placeholder-kid>",
  "key_file": "/etc/jack/client.seed",
  "key_format": "raw-seed",
  "call_timeout_ms": 10000
}
```

Encryption: both configurations accept the optional member `encryption` with the values `off` (default), `optional` and `required` ([README](../README.md#encrypted-sessions)). To switch a running deployment to forced encryption without an interruption: set `optional` in the gateway and restart it, set `required` in every client, then set `required` in the gateway and restart it. A gateway with `required` answers a plain request with the signed `403 encryption_required`; a client with `required` ends with a failed remote call when the gateway does not support encryption. Sessions live in memory: a restart ends them, and clients open new ones. All instances behind one `aud` and key need the same setting: whoever controls the routing can send an `optional` client to an instance without encryption.

Invite handling: `jack invite-create` reserves a private output file first; the invite code is written only after a verified reply. A failed or unknown operation leaves the reservation file in place; it is not reset or retried automatically.

`jack enroll` never sends the invite code; it sends a proof made with a key derived from it. If the command fails without a verified answer, the key may or may not be enrolled: run `jack invite-list-used` as an administrator and compare `used_by` with the key id of the new user before issuing another invite.

The user enrolled with the bootstrap invite is an administrator. Do not give its key to `jack bridge`: register a separate non-admin user for everyday use, as in the [quickstart](../README.md#quickstart-go-cli).

`jack bootstrap` accepts only a completely absent state destination and there is no reset path. To start over, provision fresh state files (see Crash recovery).

## Management commands

The Go, Rust and TypeScript SDKs contain the same 20 commands behind one call. A host program embeds them. The `jack` binary runs them through the same Go package and adds `gateway`, `bridge` and `events receive`. The contract is [../spec/07-commands.md](../spec/07-commands.md): commands, options, help, output, diagnostics, exit status and files are the same everywhere.

The call returns `0` on success and `1` on any failure. It does not exit the process, read standard input or read environment variables. A result is one line of JSON on stdout. A failure is one line on stderr. `help` or `--help` writes the help text to stdout. The only option form is `--name value`: `--name=value`, abbreviations and `--` are refused. The program label (default `jack`) is what help and diagnostics show.

### Embedding

Each example passes the arguments after the program name. If your program has its own subcommand prefix, strip it first.

Go (`github.com/PHPCraftdream/mcp-jack/commands`):

```go
status := commands.Run(ctx, os.Args[1:], commands.Options{Program: "my-tool admin", Stdout: os.Stdout, Stderr: os.Stderr})
os.Exit(status)
```

Rust (Cargo feature `commands`):

```rust
let args: Vec<String> = std::env::args().skip(1).collect();
let status = mcp_jack::commands::run(&args, "my-tool admin", &mut std::io::stdout(), &mut std::io::stderr());
std::process::ExitCode::from(status)
```

TypeScript (`mcp-jack/commands`):

```ts
import { runCommand } from "mcp-jack/commands";

process.exitCode = await runCommand(process.argv.slice(2), { program: "my-tool admin", stdout: process.stdout, stderr: process.stderr });
```

`commands.Names()`, `commands::names()` and `commandNames` list the command names, so a host can detect a collision with its own commands.

A program offers only the commands of its own side, chosen by group:

1. A program that uses a key takes `client`: `keygen user`, `enroll`, `whoami`, `key-rotate`.
2. A program that administers a server with an administrator key takes `admin`: `user-*`, `invite-*`.
3. A program that runs a server takes `server`: `keygen server`, `bootstrap`, `nonce-*`, `server-key-*`.

A program on several sides takes several groups; no choice means all of them, which is what `jack` does. The choice is Go `Options.Groups`, Rust `run_for`, TypeScript `options.groups`; the names of a choice come from `commands.Names(...)`, `commands::names_for(...)` and `commandNamesFor(...)`. A command outside the choice is refused as `usage` and is missing from the help. Groups limit what a program offers, not what a key may do: the server decides that for every request.

### Command list

| Command | What it does |
| --- | --- |
| `keygen server`, `keygen user` | Create a key pair in two new files |
| `bootstrap` | Create a new state file with one administrator invite, valid 900 seconds |
| `enroll` | Enroll the key of the client config with an invite |
| `whoami` | Show the identity of the configured key |
| `key-rotate` | Replace the configured key (procedure below) |
| `user-list`, `user-get` | Show users |
| `user-create`, `user-set-admin`, `user-revoke` | Create, change or revoke a user |
| `invite-create` | Create an invite; the code goes only to a new private file |
| `invite-list`, `invite-list-used` | Show live invites, or invites used in the last 7 days with the key id (`used_by`) each enrolled |
| `invite-revoke` | Revoke an invite |
| `nonce-init-unused`, `nonce-inspect`, `nonce-reconcile-terminal` | Create and recover a durable nonce store |
| `server-key-init-unused`, `server-key-status`, `server-key-announce` | Server-key rotation |

The `user-*` and `invite-*` commands need an administrator key and a gateway with `"native_admin": true`. By default the gateway serves only `jack.enroll`, `jack.whoami` and `jack.key.rotate` natively. It accepts `whoami` and `key-rotate` from every registered caller except the server's own keys, and it refuses a rotation to one of the server's keys.

A remote command sends exactly one request and never repeats it. With `era` `auto` it uses the legacy form, so set `modern` for a modern-only server. `enroll` answered with HTTP 401, signed or not, prints a hint that the invite may be invalid, expired or used, or the key unknown. An unsigned 401 is not proof of anything.

The `nonce-*` and `server-key-*` commands are offline: stop the server that uses the store first. A command works only with a store created by the same SDK, because the three SDKs keep nonces in different formats and Go keeps the rotation ring in its own. The one exception: Rust and TypeScript share the rotation ring format, so `server-key-*` of either works with a ring of the other. The state file, the client config and the key files are common to all three.

### Files and Windows

The commands run on Linux, macOS and Windows. `gateway`, `bridge` and `events receive` do not run on Windows. On Windows the commands neither check nor set permissions: restrict the directory yourself. See "Files and permissions" below.

### Nonce store configuration

The `nonce-*` commands read their own small configuration, not `gateway.json`. When the gateway uses the same store, `path`, `deployment_id` and `window` must equal `durable_nonces` of `gateway.json`.

```json
{
  "version": 1,
  "path": "/var/lib/jack/nonces.bolt",
  "deployment_id": "<deployment id>",
  "window": 30
}
```

The commands accept a `window` of 1 to 120; the gateway accepts 1 to 30. `nonce-inspect` writes `snake_case` members, and the receipt file of `nonce-reconcile-terminal` is one receipt from that output with its members unchanged.

### Rotating your own key

1. Choose a new, absent file in a private directory on the same machine.
2. Run `jack key-rotate --config /etc/jack/client.json --new-key-file /etc/jack/client.next.seed`. The new 32-byte seed is written and flushed before the request is sent.
3. On success the command prints `{"kid":"..."}`. The config is not changed. Set `key_file` to the new file and `key_format` to `raw-seed`. Update every other config that used the old key.
4. Run `jack whoami --config /etc/jack/client.json` to check.

If the command fails after sending, the outcome is unknown: the server may or may not have switched keys. Do not delete the new file and do not repeat the command yet.

1. Run `whoami` with the unchanged config (old key).
2. Copy the config, point the copy at the new file with `key_format` `raw-seed`, and run `whoami` with it.
3. If the new key is accepted, the rotation happened: use the new config.
4. If the old key is accepted, it did not happen: keep the old config. To retry, pass a new `--new-key-file` path, because no command overwrites a file.
5. If neither is accepted, keep both files. Check reachability and the server key pin, then ask an administrator to look at `user-list`.

The same rule applies to the other remote commands: after an unknown outcome, look at the server's state (`user-list`, `invite-list`, `invite-list-used`, `whoami`) before doing anything again. A failed `invite-create` leaves its empty invite file in place.

## Server-key rotation runbook

### Profile

For rotation, the gateway config uses `server_rotation_file` in place of `server_seed_file` (exactly one signing profile). Rotation mode requires an initialized durable-nonces profile with the same immutable window, so a ring that the gateway serves needs a `window` of 1 to 30 seconds. The offline `server-key-*` commands accept 1 to 120, the gateway refuses to start with a larger one, and the ring window cannot be changed later; the ring and nonce stores must be distinct files and the ring file must differ from the registry state; the profile audience must equal the gateway audience.

The rotation profile may include a `signers` array; entries are `{reference, kid, seed_file}`, where `seed_file` holds 32 raw seed bytes from `jack keygen server`. Distinct key IDs may share an opaque reference.

```json
{
  "version": 1,
  "store_file": "/var/lib/jack/rotation.store",
  "endpoint": "https://service.example/mcp",
  "aud": "mcp-jack",
  "window": 30,
  "anchor_kid": "<placeholder-kid>",
  "anchor_public_key": "<placeholder-b64u>",
  "anchor_reference": "anchor-0",
  "signers": [
    {
      "reference": "key-2027-01",
      "kid": "<placeholder-kid>",
      "seed_file": "/etc/jack/next.seed"
    }
  ]
}
```

`endpoint` is the exact public endpoint URL bound at init time — the independently configured external binding, not the loopback listener address or a value inferred from requests.

### Provisioning

`jack server-key-init-unused --config FILE --confirm-unused-endpoint URL --confirm-unused-aud AUD` provisions a rotation binding offline from an independently provisioned anchor (the ordinal-zero public key, never discovered from a remote payload). Both confirm flags must equal the configured binding exactly. It is an operator assertion, not recovery or reset; creation is exclusive and never replaces an existing file. Success prints nothing to stdout.

### Announce

`jack server-key-announce --config FILE --reference HANDLE --kid KID` selects one already configured next key and publishes exactly one record.

Stop and drain the gateway first: announce runs offline under the same lifetime-exclusive store owner as the serving gateway, and a concurrently serving owner blocks it. There is no lock bypass, no automatic retry, and no reset.

| Symbol | Meaning |
| --- | --- |
| P (published_at) | Publication time, fixed once at the authorized publication point, immutable thereafter |
| A (activates_at) | `P + 172800` seconds (48 h) |
| Overlap | From P to A both the old and the new key verify |
| Cutoff | At A the successor takes over; the old key's interval ends. Strict cutoff: an old-key response at or after A is rejected even if signed earlier |

Only confirmed publication emits JSON, containing `ordinal`, `hash`, `published_at`, `activates_at`, `state_revision` and the public record. If a stdout error occurs after commit, the publication is NOT rolled back — never repeat automatically. Inspect `jack server-key-status` and keep the emitted JSON as evidence. Repeating the same retained key is refused.

Retired seeds may be removed from the inventory once no longer required; retained public references and the anchor profile are never rewritten.

### Status and client refresh

`jack server-key-status --config FILE` is offline inspection under the same exclusive owner (a concurrently serving owner blocks it). It prints public store, owner, clock, state, head and count/flag metadata only; it never clears dirty/unsafe flags and does not authorize a restart.

Clients refresh explicitly: an SDK rotation client requests one `jack.server.key` page (single page, at most 16 records) and commits it. Ordinary traffic never triggers a refresh. There is no auto-refresh, no hidden retry, no fallback, and no TOFU. The Go rotation client takes the `ClientTrustState` interface rather than binding clients to the file store. The bbolt-backed `*durable.TrustStore` is the reference implementation on every platform — Linux (strict private-file profile), Windows, and the portable profile (macOS and every other platform); callers may still supply their own `ClientTrustState` implementation but need not. `rotationclient.NewHTTPWithTransport` sends rotation calls and refreshes through a caller `http.RoundTripper` (for example an SSH tunnel), like `client.Transport.Base` for ordinary calls; the SDK still makes one attempt, refuses redirects and content encodings, bounds the body and verifies the signed response, while dialing, proxying and TLS belong to that transport.

## Modern profile deployment

The Go gateway supports MCP 2026-07-28 as well as legacy MCP. `jack gateway --profile legacy|modern|both` overrides the config profile; omission defaults to `legacy`. The legacy/default inbound `MCP-Protocol-Version` check accepts an absent header or exactly one `2025-11-25` value and rejects other or multiple values. `modern` and `both` use the same inbound allowlist: absent is accepted, as is exactly one allowed legacy or modern date; other or multiple values are rejected. Upstream RESPONSE headers have a separate check: legacy accepts only `2025-11-25` when supplied, modern accepts modern dates, and `both` accepts modern dates plus `2025-06-18` and `2025-11-25`. The legacy bridge specifically requires exactly `2025-11-25` for `initialize`. Gateway signed streams require `Jack-Accept: s1`; the bridge sends that opt-in for stream-capable requests in modern era. The bridge config `era` defaults to `legacy`; `modern` selects modern directly and `auto` probes `server/discover` using verified era negotiation before relaying. SDK clients may opt into `s1` streams per request with `Jack-Accept: s1`; without opt-in, an event stream is refused with signed 501 (spec 05 §1).

Modern bridge input/output uses newline-delimited JSON-RPC frames. A verified signed-stream message containing a raw CR or LF cannot be represented as one frame: the bridge aborts only that stream, writes `jack: stream was aborted` to stderr, and continues handling other streams. Closing stdin cancels accepted work and discards queued work; a valid `notifications/cancelled` with matching `requestId` cancels that request. The bridge emits verified JSON-RPC replies and verified signed-stream frames on stdout, plus a locally generated JSON-RPC `-32602` denial for local `jack.*` tool calls; these denials are not signed or forwarded.

### Signed-stream operations

A stream ends with `jack-end` only when its handler finished. When the handler fails, or when the server key store closes, is fenced or latches its clock, the stream stops without an end frame and the client reports `stream_truncated`: reopen it with the stored cursor. In Go a handler signals failure with `panic(http.ErrAbortHandler)`; returning normally means the output is complete. An open stream holds a lease of the rotation store, so closing the store first stops the streams: Go `Close` waits for them, Rust and TypeScript `close` refuses until they ended and is then called again.

The modern-capable gateway supports requests, polling and opted-in signed streams. Gateway stream settings (`frame_max_bytes`, `max_concurrent_streams`, `max_stream_duration_ms`, `heartbeat_ms`) are accepted only for `modern` or `both`; defaults come from spec 05 (1 MiB data value, 4 streams per identity, one hour, heartbeat bounded by half the signature window). The bridge uses `ConsumerStdio`, rejects raw CR/LF message data as described above, and permits signed streams up to one hour. SDK controls and semantics are described in spec 05 §§3.2-3.5, 4.5; aggregate limits remain per identity/connection as specified, not a global cross-instance egress cap.

Size/concurrency/duration settings are per connection or identity as specified, not a cross-identity or cross-instance egress cap. Operators must estimate aggregate load across identities and instances and enforce any overall budget at deployment infrastructure. Increase limits only after accounting for buffering, memory and proxy limits. Instrument active streams, duration-driven closes, oversize signals, idle/truncated outcomes and cancellation; ensure reverse proxies do not buffer SSE and permit flushes. A stream uses its opener key and must end before its successor activation cutoff; reopen with stored MCP cursor rather than switching keys (spec 05 §5).

### Webhook sender and receiver operations

Jack SDKs provide webhook building blocks, not a subscription store or `events/subscribe`/unsubscribe endpoint (Go `webhook/doc.go`, Rust `rust/src/webhook/mod.rs`, TypeScript `ts/src/webhook/index.ts`). The wrapped application owns subscription lifecycle and persistence, event/cursor semantics, and webhook listener deployment. Treat a subscription as bound to verified principal name, canonical callback URL, event name and canonical arguments. Repeating that key refreshes/upserts the application-side subscription; refresh with a new secret retains the previous secret for 300 seconds. Default TTL is 3,600,000 ms; finite TTL is 60,000–86,400,000 ms; `null` means no expiry. Re-authorize the principal at delivery/refresh and stop delivery when revoked (spec 06 §§8.1-8.6, 8.8). The SDK supplies lifecycle helpers but no subscription database or authenticated subscribe/unsubscribe endpoint. The Go CLI gateway optionally serves `jack.server.webhook_key` from configured `webhook_keys` / `webhook_egress_ip_ranges` and does not advertise it in `tools/list`; callback receipt is handled by `jack events receive`.

The CLI receiver is a local process with durable receipt logging; unlike SDK receiver building blocks, its accepted webhook IDs and terminated-subscription state are restored after restart. The CLI takes an exclusive state lock (`<state_file>.owner`) before loading or creating `state_file`, and the receiver requires a private configuration and state file in an owner-controlled private directory (file mode 0600, directory mode 0700; symlinks rejected). On Unix-like supported platforms, ownership and protected ancestors are checked. Windows and other unsupported private-file platforms fail closed. After a crash the lock file stays: remove it only after making sure that no receiver still runs on this state file.

**Delivery to stdout is at least once.** Only event occurrences are written to stdout, one JSON line `{"subscription_id":...,"event":{...}}` each. The receiver prints the line first, then appends and syncs the record, then answers 2xx. What the retry of the sender does after a failure depends on where it happened:

1. Before the record was written, or when a record cannot be written and is removed again: no record stays, and the retry prints the same event again. A record whose sync takes more than 60 seconds is treated the same way.
2. While the record was being written: the incomplete record is left out at the next start, and the retry prints the event again.
3. After the record was synced, but before the sender got the 2xx: the record stays, the retry is answered as a duplicate and the event is **not** printed again. It was printed once, before the record was written.

The consumer must deduplicate by `subscription_id` and `event.eventId`; the line does not carry `webhook-id`. A successful write to a pipe does not show that the consumer processed the line, and the receiver never prints a recorded event again, so a line lost after the write is lost.

When an event cannot be printed, or a failed record cannot be removed from the log, the command stops with a non-zero exit code; in the second case it first writes `jack: events receive: receipt log rollback failed; the log may end in an incomplete record` to stderr, and the next start leaves the incomplete record out, writing `jack: events receive: dropped an incomplete last record of the receipt log`. Such a record was never acknowledged. Anything else that does not end in a newline, and any damaged whole line, still makes the start fail closed and leaves the file as it is.

**Stopping.** On SIGINT or SIGTERM the receiver closes the listener and waits up to 5 seconds for deliveries in flight; a journal write in progress is always finished before the state lock is released. The exit code is 0 only if neither stdout nor the log failed and no event is still being printed. If the consumer has stopped reading and a print is still blocked after the wait, the command abandons it, releases the lock and exits non-zero. That event is not recorded, so it is printed again when the sender retries, and stdout may end in a partial line: discard a line without a newline. Keep stderr readable: if it shares a blocked pipe with stdout, the final message can block the exit.

**The receipt log** is newline-delimited JSON, limited to 16 MiB; malformed, truncated, duplicate or oversized logs fail closed. The members of each record are checked strictly; the recorded body only has to be JSON syntax, so every body the receiver accepted loads again.

**What the log keeps.** One record for every accepted delivery of all four kinds: the subscription ID, the `webhook-id`, the kind, the acceptance time and the body as received — event data, the `verification` challenge, `gap` cursors and `terminated` errors. Bodies have no deletion deadline: the 1,200 seconds below are the minimum time an ID is kept, not a time after which data is removed. They are removed only when the log runs out of room and is compacted, which may never happen. Give the log, every copy or backup of it, and captured stdout the same protection, and treat them as data, not as diagnostic logs.

When the next record does not fit, the receiver compacts the log: it keeps the IDs of the last 1,260 seconds (the 1,200 second window plus 60 seconds for the sync of a record) and one record of each terminated subscription, removes all message bodies, writes `<state_file>.compact` (mode 0600) and renames it over the log under the same lock. A record written without an acceptance time is dated by the last modification of the log at start. If the compacted log still has no room, the delivery is refused with a retryable error before anything is printed; refusals continue until older IDs leave the window. Do not truncate or delete the log by hand: that loses deduplication and terminated subscriptions.

Command and flags: `jack events receive --config FILE [--listen ADDRESS] [--tls-cert FILE --tls-key FILE] [--callback-path PATH] [--subscription ID ...] [--jack-audience AUD] [--mcp-server-kid KID --mcp-server-public-key KEY] [--server-keys FILE] [--mcp-url URL --card-url URL] [--webhook-key-check FILE] [--loopback-http-test] [--allow-pending-secret]`. Version-1 config includes `listen`, `callback_path`, `state_file`, `subscriptions` (`id`, `secret`, optional `callback_url`), and optional `enforce_server_identity`, `mcp_server_kid`, `mcp_server_public_key`, `server_keys`, `mcp_url`, `card_url`, `webhook_key_check`, `jack_audience`, `allow_pending_secret`, `tls_cert_file`, and `tls_key_file`. Secrets stay in the private config, not flags: `subscriptions[].secret` is stored in that file, so handle the whole receiver configuration as a secret and do not put it into tickets or templates. HTTP and TLS server errors appear on stderr only as the fixed line `jack: events receive: HTTP server error`. Repeated `--subscription ID` filters to configured IDs; flags override matching config values. Normal service requires TLS cert/key. `--loopback-http-test` allows plain HTTP only on a literal loopback IP and cannot be combined with TLS paths.

A pending secret has an empty subscription ID, non-empty secret and callback URL. It is enabled only by `allow_pending_secret: true` or `--allow-pending-secret`; that flag permits pending-secret config, it does not route an ID. The subscription ID learned from the verification of a pending secret is kept in memory only: after a restart the operator must write that ID into the config before events are accepted. If Card settings are configured (`mcp_url` or `card_url`), startup refreshes the Card before listening and then refreshes in background at a bounded interval (half TTL, minimum 5 seconds and maximum one hour). Without Card source settings, there is no Card refresh.


Delivery retries are four attempts at t0, +30, +270 and +870 seconds. Retryable `Retry-After` delays may postpone the next try but never beyond t0+900 seconds; HTTP-date form is ignored. `410` and `413` are final for that message; other outcomes follow spec 06 R1.7 (spec 06 §§1.7-1.9). Keep Standard Webhooks secret material unique per subscription. TLS protects it in transit; the body containing it travels in a signed Jack request, and neither it nor credentials should be logged. `w1` uses a dedicated webhook signing key, distinct from the MCP server response key (spec 06 §§2,4,9).

Rust webhook configuration uses builders rather than public `SenderConfig`, `ReceiverConfig`, or `JackConfig` literals: `SenderBuilder::new(transport, resolver, clock, gate)` configures sender limits and allowed ranges, `ReceiverBuilder::new().secrets(...).routed(...).try_build()` builds a receiver with defaults preserved, and `JackConfigBuilder::new().audience(...).window(...).callback_urls(...).build()` constructs optional `w1` authentication settings. A receiver that requires Jack (`w1`) authentication needs `ReceiverBuilder::jack(jack_config)`; receiver inputs and delivery lifecycle remain application-owned. Configure sender `allowedRanges` only when intentionally permitting an otherwise blocked network range. The list allows up to 64 CIDRs, is evaluated after registry address classification, and a match overrides that classification; it does not override HTTPS, host-form validation, or redirect refusal. Treat every override as an explicit SSRF exposure (spec 06 §6.11). Endpoint verification must succeed before event, gap, or terminated deliveries: cache/allowlist/application hook/well-known/challenge paths are bound to principal and URL, and verification fetch/challenge traffic uses the same hardened resolver/address/redirect policy (spec 06 §§5-6). Server Card keys are discovered from same-origin HTTPS metadata, strictly validated and cached up to 300 seconds (shorter max-age applies); keep old keys published through retry and Jack signing windows during rotation (spec 06 §7).

A receiver must acknowledge only after durable enqueue. Deduplicate `webhook-id` only after 2xx and retain it for at least 1,200 seconds counted from the successful enqueue (the SDK receivers refuse a shorter retention, and a freshness window above 300 seconds; a window under 300 seconds is local policy that can refuse deliveries the profile allows). Sample the delivery clock right before handing the delivery to the receiver: time spent before that call is not counted. The receivers hold no lock while enqueueing, so calls for different ids may run at once and the callback must be safe for concurrent use; event `eventId` dedup is per subscription. Persist/enqueue before returning 2xx, and return retryable 503 on enqueue failure without recording the ID. Pending-secret configuration pairs the secret with its expected callback URL so a signed verification challenge can be answered before the subscription id is routed (spec 06 §§1.10,3,5.6,8.9). SDK `WebhookReceiver` provides receiver logic; the CLI receiver is documented above.

Three receiver operations belong to the application. After a `terminated` envelope the id is refused with `410` until the application calls `Reinstate` (Go) or `reinstate` (Rust, TypeScript): a subscription created again has the same id. After a rotation of the webhook key, replace the tool result of the optional cross-check with `SetWebhookKeyToolResult`, `set_webhook_key_tool` or `setWebhookKeyToolResult`; in TypeScript also replace the card keys with `setKeys` after every card refresh, because the receiver takes a fixed key list (Go and Rust read a live key source). When the TypeScript cross-check is required and `webhookKeyCardEntries` is given, pass `keys` and `cardKeys` of one `ServerCardKeySource` result together: the constructor and `setKeys` refuse a mismatched pair. Even when required, the cross-check only compares two key sets: it does not replace control of where the Server Card comes from (same origin, cache lifetime).

A sender challenges an endpoint that is down again on the retry schedule, so a short outage during re-verification does not lose the message. Failed verifications are not cached, and no SDK limits them: the sending application must rate limit verification requests per destination host (spec 06 R5.12). No SDK compares the published `jack.server.webhook_key` set with the Server Card either: whoever deploys the server must configure the tool with a subset of the card keys (R7.6).

Monitor delivery outcomes by the fixed `lastError` categories (`connection_refused`, `timeout`, `tls_error`, `http_4xx`, `http_5xx`, `challenge_failed`), retry/throttle state, response status, endpoint verification failures, blocked-address/rebinding decisions, receiver `subscription_not_routed`, `unknown_subscription`, signature/freshness failures, dedup results and `enqueue_failed` (spec 06 §§1.7-1.9, 3). Log categories and operational identifiers only; never log webhook secrets, raw bodies, challenge contents, or raw response headers/bodies. The spec explicitly prohibits exposing raw endpoint content through `lastError` (spec 06 §§1.9,3).

## Durable nonce store across SDKs

All three server SDKs ship an optional durable nonce store on every platform: Linux keeps its strict private-file profile, Windows runs as described below, and macOS and every other platform run the portable profile (also below); without it every SDK's default store keeps nonces in memory and a restart loses replay history. The Rust verifier also accepts a caller-supplied `NonceAdmission` implementation (any platform); its durability is that implementation's responsibility. The store is explicit opt-in per deployment and is never selected by default.

| SDK | Enable | Store format | Recovery |
| --- | --- | --- | --- |
| Go (library) | `durable/` package, bbolt-backed private file | bbolt store | library `durable.InitializeUnused`, `durable.InspectRecovery`, `durable.ReconcileUnknown`; `nonce-init-unused`, `nonce-inspect`, `nonce-reconcile-terminal` ([management commands](#management-commands)) |
| TypeScript | `import { DurableNonceAdmission, DurableNonceStore } from "mcp-jack"`; `import type { DurableStoreOptions, DurableRecoverySnapshot, DurableReceipt } from "mcp-jack"`; `const options: DurableStoreOptions = ...`; call `DurableNonceStore.initializeUnused(path, options)` once then `DurableNonceStore.open(path, options)`, and set `VerifierConfig.durable` to `new DurableNonceAdmission({ store, now })` | one canonical JSON sealed document, atomically rewritten at the configured path; owner marker `<path>.owner` | library only: `DurableNonceStore.inspectRecovery(path: string, options: DurableStoreOptions): DurableRecoverySnapshot` and `DurableNonceStore.reconcileUnknown(path: string, options: DurableStoreOptions, expectedHash: string, receipt: DurableReceipt): void`; `nonce-init-unused`, `nonce-inspect`, `nonce-reconcile-terminal` |
| Rust (all platforms) | open with `SharedDurableNonceStore::open(path, &options, clock)` (or `initialize_unused` with the same arguments), where `clock` is a `BoxedDurableClock` (`Box<dyn FnMut() -> i64 + Send>` returning Unix seconds), then configure with `VerifierBuilder::new(aud, state).with_durable_nonces(Arc<SharedDurableNonceStore>).try_build()` | canonical binary exact-byte format; owner marker `<path>.owner` | library `inspect_recovery(path, &options)` and `reconcile_unknown(path, &options, expected_hash, &receipt)` in `rust/src/server/durable/durable_recovery.rs`; `nonce-init-unused`, `nonce-inspect`, `nonce-reconcile-terminal` (feature `commands`) |

A direct caller of the verifier (without the SDK HTTP adapter) finishes each durable result once the answer is produced, accepted or refused: Go `Result.Done()`, Rust `finish_admission()` (or drop), TypeScript `finishAdmission(result)`. Put it in a `finally` block and pass the object `verify` returned, not a copy. In TypeScript an unfinished result makes `close()` refuse.

TypeScript limitation: the store's file operations are synchronous and block the Node event loop for their duration, so other requests, timers and streams of that thread wait for the disk. Every accepted admission rewrites the whole snapshot twice (intent, then final), and each rewrite first reads the current file to compare it, so the cost grows with the number of retained entries.

All three stores are optional, explicit opt-in and run on every platform: Linux keeps its strict private-file profile (owner, mode, no symlinks, filesystem allow-list), Windows and the portable profile (macOS and every other platform) leave directory privacy to the operator. Formats, recovery rules and fail-closed behavior are identical on every platform. Serving-open rejects dirty or unsafe state, unresolved intents, and the 64-tombstone recovery cap; recovery inspection is a separate read-only path, not serving-open. Go uses bbolt and a process-held exclusive lock. Rust and TS use bounded private files plus persistent owner markers; both apply bounded-read/bounded-size checks during recovery inspection, and only on Linux does TS additionally enforce its privacy checks (no-follow, mode/owner/link-count) there — Windows and the portable profile do not enforce those privacy checks, though portable TS does best-effort final symlink refusal and bounded file checks. Rust's binary format and TS's JSON format require a byte-exact canonical encoding. Recovery operations bind the supplied deployment and window; reconcile also requires the exact inspected snapshot hash and receipt.

**Windows.** The durable nonce store and the rotation stores of all three SDKs run on Windows with the same formats, recovery rules and fail-closed behavior as on Linux. What differs is protection and durability. The SDKs do not check or set who can read or write the store directory on Windows: no owner, mode, ACL or ancestor checks. Run the server under a dedicated user and keep the store directory usable by that user only; the SDKs cannot notice a directory that is open to everyone. The Rust and TypeScript owner marker is named after the store file, so they refuse a name that Windows maps to another one: an 8.3 short name, a trailing dot or space, or a stream suffix. A hard link to the store file is not detected; do not create one. They create files without overwriting, and refuse a symbolic link as the final path component where the platform reports one. The replacement mechanism differs by SDK: the Rust and TypeScript durable and rotation stores replace their files through a same-directory temporary file (flush, then rename over the target), while the Go durable nonce and rotation stores update the existing bbolt database in place through transactions, without a temporary file or rename. Each store keeps a single owner of it (Rust and TypeScript use an owner marker file; Go keeps its database file open with a zero share mode and bbolt's lock). Windows has no directory flush, so after a power loss the last replacement may not survive; Linux flushes the directory. Rust cannot verify directory-object identity on stable Rust, so a parent directory replaced by another directory is caught by the owner marker only. Concurrent-reader atomicity of a replace and portability to every Windows file system are not established.

**macOS and other platforms.** On macOS and every platform other than Linux and Windows the stores of all three SDKs run the portable profile: the same formats, recovery rules and fail-closed behavior as on Linux, and no platform refuses the store. As on Windows, the SDKs check neither who owns or can read the store directory and its ancestors nor the file system type; the operator protects the directory. Mechanics per SDK:

- Go: bbolt updates the existing database in place (no temporary file, no rename). Creating a database syncs the parent directory; an open, sync or close failure returns `ErrUnavailable`.
- Rust: exclusive same-directory temporary file (mode 0600 on unix), flush, rename; on Unix then `sync_all` on the parent directory, and a failure fails the operation with a store error (fail closed); other targets skip the directory flush.
- TypeScript: the same replace, also with mode 0600 on unix; directory-open errors are tolerated only for `EACCES`, `EPERM`, `EINVAL`, `ENOTSUP`, `EOPNOTSUPP`, `ENOSYS`, `EISDIR` and `EBADF`, directory `fsync` errors only for `EINVAL`, `ENOTSUP`, `EOPNOTSUPP` and `ENOSYS`; any other error propagates.

File flush on macOS: Go's `os.File.Sync` uses `F_FULLFSYNC` and falls back to `fsync` on `ENOTSUP` (for example an SMB mount); Rust's `File::sync_all` uses `F_FULLFSYNC` with no fallback, so such a volume fails closed; Node (libuv) tries `F_FULLFSYNC`, `F_BARRIERFSYNC`, then `fsync`, on Apple targets only (other portable Unix: plain `fsync`). CI runs the Go and Rust tests on Linux, Windows, macOS and FreeBSD; TypeScript is not run on FreeBSD, and no other Unix is run. UNVERIFIED: power-loss durability of the directory flush on macOS and FreeBSD (a passing test run does not establish it), and bbolt's `F_SETLK` lock scope on Solaris, illumos and AIX. Linux keeps its strict profile. Design: [design/portable-file-profile.md](design/portable-file-profile.md).

The `jack` gateway, bridge and events receiver are not supported on Windows and fail closed there; the management commands run. The repository ships the SDKs, so a client bridge for Windows is built by the consumer on the SDK.

### Rust server embedder notes

`FileState` writes a same-directory temporary file and renames it over the target; on Unix, creation requests mode 0600, but the effective mode can depend on platform policy. On Windows, a new temp file inherits the containing directory's ACL. On other non-Unix platforms, the SDK sets no explicit permissions or ACL, and resulting behavior is platform-dependent. Same-directory rename replaces the target with the temp file, so resulting permissions/security descriptor come from the temp file, not the old target. State contains the document version, registered public keys and identity/admin/validity data, and invite metadata. For SDK-issued invites the invite ID is `base64url(SHA-256(invite public key))`, where the invite key is derived from the code, and the SDK does not store the raw code; `FileState` persists caller-supplied `InviteRecord`s as supplied, which are not guaranteed to omit raw codes. See `rust/src/server/registry/state_file.rs:44-48, 326-341, 383-385`, `rust/src/server/registry/state.rs:15-53, 141-150`, `rust/src/server/native/mod.rs:300-304, 703-727`, and `spec/03-user-management.md:92-95`. Limiting the containing state directory to the service account with an ACL on Windows is an operational recommendation, not an SDK guarantee (`rust/src/server/registry/state_file.rs:326-341`).

`NonceAdmission` implementations run synchronously on the request polling thread and may block it; the SDK does not offload request processing: it never calls `spawn_blocking`, and the `http` feature does not depend on Tokio (`rust/src/server/http/mod.rs:317-332, 466-480`; `rust/Cargo.toml:16-19`). Most of the work is CPU: parsing and signature verification (`rust/src/server/verify/mod.rs:316-394`). For built-in stores, disk I/O happens in three cases: `StateStore` access, which is a synchronous trait (`rust/src/server/registry/state.rs:174-189`; `FileState::update` writes a temporary file, calls `sync_all` and renames, `rust/src/server/registry/state_file.rs:279-394`), including the state-changing native operations (`rust/src/server/native/mod.rs:399-426, 485-495, 709-722`); and, when the optional durable nonce store is configured, its reservation before dispatch (`rust/src/server/verify/mod.rs:396-429`; `rust/src/server/durable/durable_store.rs:314-340`). Custom `NonceAdmission` implementations may also perform synchronous backend I/O. A slow disk therefore blocks the polling worker thread for its duration, also on a multi-thread runtime. That is usually acceptable for rare administrative traffic; otherwise the embedder can run the service where blocking is tolerable, or supply a `StateStore` that does its slow work elsewhere, remembering that its methods are synchronous and its caller still waits for the result.

In the volatile profile above, define `W_old` and `W_new` as the old and new verifier windows, `H` as the old verifier's effective high-water sample, and `S` as the embedder's trusted whole-Unix-seconds sample at startup. The SDK does not capture a startup sample. In the volatile profile (the built-in in-memory `NonceStore`), the nonce cache starts empty after restart, and verifier high-water is process-local (`rust/src/server/registry/nonce.rs:25-33`; `rust/src/server/verify/mod.rs:207-224, 281-286, 311-313, 354-363`; default window 30 seconds in `rust/src/signing.rs:12-14`, maximum 120 seconds in the verifier constructor). Under a single old process stopped, the same trusted clock, no rollback or cross-restart skew, and `S >= H`, an exact signed request actually accepted as fresh by the old verifier has `ts <= H + W_old`. The new verifier's symmetric inclusive freshness check means its last possible fresh effective sample is `<= H + W_old + W_new`, hence `<= S + W_old + W_new`. To prevent that replay, the embedder must not admit requests until the same trusted clock reads `> S + W_old + W_new`: `W_old + W_new + 1` whole-second ticks. With equal windows `W`, this is `2W+1` (61 seconds at the default 30; 241 seconds if both are at the 120-second maximum). If the window changes across restart, use the sum, not twice one window. This is embedder ingress policy: the SDK implements no startup holdoff and no SDK timestamp floor. A merely pre-signed request not checked by the old verifier has no finite server-state bound unless timestamp source/skew is separately bounded; the holdoff does not cover it. If clock assumptions fail, there is no finite bound. Unlike this volatile restart case, the optional durable profile persists history/high-water and fails closed on unsafe recovery as described above; this is not a volatile-to-durable migration.

For Tor routing without SDK changes, client URL policy permits HTTPS for valid hosts and HTTP only for literal canonical loopback or, with `encryption` `required`, for any host; other non-loopback HTTP and destination rewriting are prohibited (`rust/src/client/network/url.rs:40-48, 156-165`; cross-SDK contract: `docs/design/interop.md:26-37, 49-55`; `client/rpc.go:105-110, 118-142`; `ts/src/client/rpc.ts:21-26`; `ts/src/client/transport/transport.ts:413-415`). A local forward works when the SDK connects to the configured literal loopback URL without rewriting it (canonical `127.x.y.z` or `[::1]`, for example `http://127.0.0.1:<port>`). An HTTPS onion URL requires a certificate valid for the onion hostname and trusted/validated by the transport, and a transport that reaches that hostname without rewriting it (`rust/src/client/transport.rs:189-202`). Configured `aud` and an ordinary static server-key pin are independent of route and are not changed by forwarding (`spec/01-authentication.md:58`; `client/rpc.go:112-129`; `rust/src/client/transport.rs:221-238, 281-289, 338-345`). For rotation, Go `NewHTTPWithTransport` uses the bound/configured endpoint and audience and delegates dialing, proxying, and TLS to the supplied base; response keys are verified through rotation trust state, not one immutable response-key pin (`client/rotation/http.go:42-68, 97-105, 115-131`; `client/rotation/controller.go:110-125`).

Operator recovery commands exist in all three SDKs: `nonce-inspect` and `nonce-reconcile-terminal` (see [Management commands](#management-commands)). Each works only with a store created by the same SDK. The library calls in the table remain available.

A committed admission lease spans response handling: Go releases it when middleware finishes the response path; Rust releases it when the response object is produced; TypeScript releases it after response construction, with the Node adapter also attempting an idempotent release after writing. These are response-lifecycle release points, not permission to overlap close with active request handling. Close behavior differs:

| SDK | Close behavior |
| --- | --- |
| Go | Sets `closing` under the mutex, then waits for leases outside it. A verifier overlapping the drain can receive a closing refusal that fences the store; fenced close reports `ErrRecoveryRequired`, closes bbolt, and leaves the persisted dirty state fail-closed. |
| Rust | Sets `closing` under the mutex, drains leases outside it with synchronous 1 ms sleeps, then clears dirty only if not fenced. Fenced close reports `RecoveryRequired` and releases the owner marker unless I/O fails. A closing refusal is treated as definite, unlike Go's overlapping-verifier case. |
| TypeScript | If leases remain, `close()` immediately throws 503 `durability_unavailable` before setting `closing`; admission remains open and the marker stays held. Stop ingress, release/drain outstanding reservations, then retry: a non-fenced leased close can succeed. A fenced close reports recovery-required (503 `durability_unavailable`, message `durable: recovery required`) and releases the owner marker, as in Go and Rust; the persisted dirty epoch keeps the store fail-closed, and recovery inspection can run at once. |

What fenced and dirty mean:

- An admission failure with unknown write outcome, `durability_unavailable` or `clock_unsafe` fences the store; definite admission refusals (`401`, `state_changed`, `capacity_exhausted`) do NOT fence in any SDK. Do not generalize admission behavior to `close()`: a TypeScript leased-close `durability_unavailable` occurs before `closing` or fencing, leaves admission open, and can succeed after the caller stops ingress, drains leases and retries. A fenced close in any SDK reports recovery-required and releases the owner.
- A dirty store (for example after a process crash between writes) refuses serving-open in every SDK. Recovery inspection is a read-only snapshot, not permission to serve. Reconcile moves only the exact receipt and expected snapshot hash to a terminal no-redelivery tombstone; it refuses on a hash mismatch, and a missing record is not proof of abort. Reconcile never clears dirty/unsafe state or authorizes restart; unresolved intents or tombstones at cap 64 also make serving-open refuse. A repaired forensic record remains fail-closed; use fresh deployment state when the runbook requires serving again.
- Clock samples below the persisted high-water mark `H`, or outside the supported timestamp domain, latch the store unsafe permanently; a forward clock jump alone does not latch it. If a later sample falls below the raised `H`, the store latches unsafe. No command in any SDK clears that latch; the remedy is fresh state as in the crash recovery runbook below.
- To embed an `rmcp` `StreamableHttpService` behind `JackLayer` in one process, follow `tools/rmcp-embedding` (CI job `mcp-rmcp-embedding`): legacy 2025-11-25, stateless JSON responses, exact `allowed_hosts`, a whole-service deadline; tools read `VerifiedIdentity` from the request parts, and an event-stream answer is refused with a signed 501. The same crate shows a server that survives a restart (registry file, first administrator invite, durable nonce store, server key from a file) with separate `init`, `invite` and `serve` commands, and tests that restart it and refuse an incomplete directory. `JackLayer` does not limit unauthenticated traffic and every signature check costs CPU, so put a connection and request-rate limit in front of it. Design and limits: `docs/design/rmcp-embedding.md`.

## Crash recovery runbook

v0.1.0 ships NO operator command for serving release, tombstone disposition beyond the narrow reconcile below or ring recovery. A supported in-product recovery path is deferred to a later release. The `nonce-reconcile-terminal` caveat is unchanged: reconcile refuses on an expected-hash mismatch, a missing record keeps the fence, and success is not permission to restart. The `nonce-*` recovery commands exist in all three SDKs; use those of the SDK that created the store.

What failure looks like:

- After a process crash or kill, the ring and nonce stores stay dirty or unknown, and every SDK entry point refuses to serve (fail closed). A power loss or OS crash is a different case: that holds only if the file system kept the latest writes. Where this is not guaranteed (see the Windows and macOS paragraphs above), an older state, possibly a clean one with fewer reservations, can come back, and startup cannot detect it. A store that opens after a power loss is no proof that nothing was lost.
- `jack nonce-inspect --config FILE` (or the same command of the SDK that created the store) reads and reports the store state but does not clear dirty/unsafe flags and does not allow startup. Its `--config` is the [nonce store configuration](#nonce-store-configuration), not `gateway.json`.

What NOT to do:

- Never copy, edit, or unmark the old store files, and never restore them from a backup. A self-consistent backup rollback is undetectable and a copied clock is not authority.
- Do not delete an owner marker without first proving no owner survives. The marker may survive a crash; there is no automatic stale-marker removal.
- Never repeat a publish or reconcile automatically after an error.

Procedure:

1. Establish out of band that the previous process is gone. Go's bbolt lock is released on process exit; Rust and TypeScript leave persistent `.owner` markers after a crash. Only after proving no owner process survives may an operator remove a stale `STATE.owner` marker so recovery inspection can acquire exclusive ownership.
2. Keep the old store files untouched for investigation.
3. Provision clean state: fresh store files and a fresh deployment/binding. `nonce-init-unused` and `server-key-init-unused` are only for never-used deployments/bindings; use them on the fresh state only.
4. Handle client consequences (below).

Tombstone reconcile: `jack nonce-reconcile-terminal --config FILE --expected-hash HASH --receipt-file FILE --confirm-no-redelivery INTENT_ID` is the one offline evidence action. Run it over an already closed dirty nonce store; it converts one exact receipt (one element of `live` or `intents` of the `nonce-inspect` output, saved as its own private file with its `snake_case` members unchanged) into a terminal no-redelivery tombstone. `HASH` must be the exact current logical graph hash reported by `nonce-inspect`. Limits: it never loads signer material, sends HTTP, redelivers, clears dirty/unsafe, releases serving, or resets storage; success does not undo prior handler effects and is not permission to restart.

Consequences for clients: a new ring needs a checkpoint clients already trust or a new out-of-band server-key pin. Rotation records cannot bridge a discarded ring. Static clients keep their old pin and will fail closed until the operator re-pins them out of band.

## Operational limits to plan for

- **Time source.** The nonce store, the server key ring and every client trust store keep a high-water mark of the clock. A sample below the persisted high-water mark or outside the supported time domain latches the store unsafe; a forward step followed by a return below the raised mark therefore latches, while the forward step alone does not. No 0.1.0 command clears the latch, so use fresh state as in the crash recovery runbook, and re-pin clients as required. Use a trusted, stable time source; never step the clock by hand, and watch for VM pauses and migrations.
- **Unauthenticated load.** The Go CLI gateway admits at most 64 calls per Unix second and 4096 nonce entries. On a non-loopback `listen` address one source (an IPv4 address or an IPv6 /64) gets at most 32 of these calls and half of `max_concurrent` connections, rounded up; callers behind one NAT or proxy share that. This does not stop many sources at once, so a port open to the Internet needs a firewall. Rust and TypeScript SDKs do not provide this 64/s rate limit. Every deployment must bound request rate and cache occupancy so `rate × (2 × window + 1) < cache capacity` (spec 01 §4); put a rate-limited front or firewall before SDK servers. A self-signed `jack.enroll` from an unknown key reserves a nonce only with a live invite. Keep the Go gateway's durable `window` at 30 seconds or less.
- **Rotation ring.** Each signed response re-verifies the key ring, so keep it short. There is no spacing rule between announcements: up to 128 keys can be pending and every retired key counts towards the limit of 1024 retired keys, after which the gateway refuses to sign and clients refuse the ring; compaction is not implemented. To keep a ring from becoming unservable, an announcement is refused once the ring already holds more than 1024 keys, so a ring is good for at most 1024 rotations. Announce rarely, and treat the 48 hours as the overlap of one announcement, not as a limit on how often you may announce.
- **Invites of a removed administrator.** Revoking an administrator, or taking its `admin` flag away, deletes the invites it created in the same edit; reissue the ones that were sent to other people.
- **Invites.** The gateway stores at most 1024 invites. Expired invites are removed in the same atomic state edit that creates, enrolls with or revokes an invite (and in first-admin bootstrap), so only live invites count towards the limit; an expired invite is reported as unknown. Unused invites that have not yet expired still count, so do not create invites in bulk.
- **Rust and TypeScript servers.** All three SDKs offer the optional durable nonce store on every platform (see "Durable nonce store across SDKs" above). Without it, the default nonce stores are in-memory and restart loses replay history (Rust also accepts a caller-supplied `NonceAdmission`). Recovery uses the management commands of the SDK that created the store, or its library calls.

## Monitoring and audit

- The CLI gateway writes best-effort JSON-lines audit events to process stderr for audited native calls that reach the tool; pre-tool refusals emit no event. `Record`/write errors are ignored, so these events are not complete or durable proof; capture stderr for retention.
- Plan a second administrator key: if the only administrator key expires there is no in-band recovery, and a crash can leave a stale `<state>.owner` marker that blocks the gateway until it is removed by hand (see the crash recovery runbook).
- Failure diagnostics of `jack` on stderr are fixed strings, and no command prints a seed, invite code, or supplied path/URL. Stderr also carries other output:
  1. `gateway`: the audit JSON lines above. They name the tool, outcome, key id, user name and target, which include values a caller chose, such as a new user's name.
  2. `bridge`: `jack: stream was aborted` when it drops one stream and keeps running.
  3. `events receive`: the fixed line `jack: events receive: HTTP server error` in place of each message of the `net/http` server, and a fixed line when a receipt log rollback fails or an incomplete last record is dropped at start. The gateway discards server messages.
- Bridge stdout carries verified protocol frames and, as the only exception, the bridge's own unsigned JSON-RPC error (`-32602`) for a `tools/call` it refuses locally: a `jack.*` tool, or an unreadable `params.name`.

Observable gateway behaviors for dashboards:

| Status | Class / reason | Meaning |
| --- | --- | --- |
| 401 / 405 | unsigned pre-auth refusals | Unsigned request rejected before identity verification |
| 401 | `replayed_nonce`, `timestamp_out_of_window`, `bad_signature` | Signed request rejected |
| 403 | `admin_required`, `operation_denied` | Signed request denied |
| 501 | `streaming_unsupported` | Upstream answered SSE where no signed stream applies: legacy profile, legacy-era request, or no `Jack-Accept: s1` |
| 502 | upstream redirects, response-cap overflow | Upstream misbehavior |
| 503 | `durability_unavailable`, `state_changed`, `clock_unsafe`, `capacity_exhausted` | Durable-profile failures — never dispatch on these |

Note on 501: the official TypeScript MCP server 2.4.0 answers `initialize` with `text/event-stream` even in JSON response mode; such upstreams do not work with the legacy profile.

Bounded profile: legacy Streamable HTTP 2025-11-25, one JSON-RPC object per POST, no sessions, no GET stream (authenticated GET answered with signed 405). Caps: request/response bodies 1 MiB; headers 16 KiB; concurrency 1..64 (accepted connections capped at twice that); global admission at most 64 calls per Unix second; nonce admission stops at 4096 entries; registry/invite capped at 1024 records / 1 MiB.

## References

- [../README.md](../README.md) — project overview.
- [design/cli.md](design/cli.md) — CLI design reference (historical; exact schemas).
- [../spec/candidate/server-key-rotation.md](../spec/candidate/server-key-rotation.md) — server-key rotation specification.
- [../spec/candidate/durable-nonces.md](../spec/candidate/durable-nonces.md) — durable nonce specification.
- [threat-model.md](threat-model.md) — threat model.
- [../SECURITY.md](../SECURITY.md) — security policy and reporting.
