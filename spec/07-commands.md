# 07. Management commands

**Status: draft for the 0.1.0 line. No wire change: every remote command sends an ordinary `mcp-jack/v1` request defined by 01-04.**

Each SDK contains the same set of management commands and one call that runs them, so a program that embeds an SDK can offer key, user and invite management without writing it. The set of commands, their options, help text, output, diagnostics, exit status and files are identical in Go, Rust and TypeScript. The machine-readable part of this contract is [fixtures/commands.json](fixtures/commands.json); where the two differ, that file is a defect and this document decides.

"Identical" is byte-for-byte after the values that must be fresh (keys, codes, signatures, timestamps, store ids) are checked and replaced by labels.

## 1. The call

The host passes the arguments after its own program name and command prefix, a **program label** used in help and diagnostics (default `jack`), an output stream and a diagnostic stream. The call returns the exit status: `0` success, `1` any failure. It MUST NOT exit the process, read standard input, read environment variables, change process state (umask, signal handlers, current directory) or start anything that outlives the call. The host may choose groups of commands (section 3.1). The SDK also exports the ordered list of command names of a choice, so that a host can detect a collision with its own commands.

The program label is 1-64 characters of printable ASCII without leading or trailing space, and an empty label means `jack`; with any other label the call fails with the diagnostic `usage` under the label `jack`.

`gateway`, `bridge` and `events receive` are long-running services of the Go `jack` binary and are not management commands. The `jack` binary runs the commands of this document through the same call and appends its three services to the help text.

## 2. Arguments

`<command> [<role>] --option value ...`

- An option is exactly `--` and its name, followed by its value as the **next argument**. The next argument is always the value, even when it begins with `-`. `--name=value`, `-name`, abbreviations and `--` are refused.
- Every option appears at most once. An unknown option, a missing required option, an option without a value, an empty value and an argument that is not an option are refused. Order is free.
- Only `keygen` has a role, and it is the argument right after the command.
- Value kinds: `path`; `text` (any non-empty string that is well-formed Unicode); `name` (03 section 1); `boolean`, exactly `true` or `false`; `integer`, `0` or a digit `1`-`9` followed by digits, inside the listed range; `id`, a canonical base64url encoding of 32 bytes.
- `help` or `--help` as the only argument writes the help text to the **output** stream and returns 0.
- Every other violation of this section is refused before any file or network access, with the diagnostic `usage`.

## 3. Commands

| Command | Options | Effect | Output |
|---|---|---|---|
| `keygen server` | `--secret` `--public` | Creates a server key pair | none |
| `keygen user` | `--secret` `--public` | Creates a user key pair | none |
| `bootstrap` | `--state` `--invite-file` | Creates a new state file with one administrator invite (03 section 5), valid 900 seconds | none |
| `enroll` | `--config` `--invite-file` `--name` | Enrolls the key of the client config (03 section 3.2) | none |
| `whoami` | `--config` | `jack.whoami` | `{kid,name,admin,not_before,not_after}` |
| `key-rotate` | `--config` `--new-key-file` | Replaces the caller's own key (section 6) | `{kid}` |
| `user-list` | `--config` | `jack.admin.user.list` | array of `{kid,public_key,name,admin,not_before,not_after}` |
| `user-get` | `--config` `--kid` | `jack.admin.user.get` | one such entry |
| `user-create` | `--config` `--public` `--name` `--admin` `[--not-before]` `[--not-after]` | `jack.admin.user.create` with the key of a public envelope | `{kid}` |
| `user-set-admin` | `--config` `--kid` `--admin` | `jack.admin.user.set_admin` | `{kid,admin}` |
| `user-revoke` | `--config` `--kid` | `jack.admin.user.revoke` | `{kid}` |
| `invite-create` | `--config` `--invite-file` `--admin` `[--ttl-seconds]` `[--key-ttl-seconds]` | `jack.admin.invite.create`; the code goes only to the new private file | `{invite_id,expires_at}` |
| `invite-list` | `--config` | live invites of `jack.admin.invite.list` | array of `{invite_id,admin,created_by,created_at,expires_at}` |
| `invite-list-used` | `--config` | used invites of the same tool | array of the same plus `{used_by,used_at}` |
| `invite-revoke` | `--config` `--invite-id` | `jack.admin.invite.revoke` | `{invite_id}` |
| `nonce-init-unused` | `--config` `--confirm-unused-deployment` | Creates the durable nonce store | none |
| `nonce-inspect` | `--config` | Reads the nonce store for recovery | section 7 |
| `nonce-reconcile-terminal` | `--config` `--expected-hash` `--receipt-file` `--confirm-no-redelivery` | Turns one exact receipt into a tombstone | none |
| `server-key-init-unused` | `--config` `--confirm-unused-endpoint` `--confirm-unused-aud` | Creates the server key rotation store | none |
| `server-key-status` | `--config` | Reads the rotation store | section 7 |
| `server-key-announce` | `--config` `--reference` `--kid` | Announces the next server key | section 7 |

Ranges: `--not-before`, `--not-after` 0..999999999999, and `--not-before` less than `--not-after` when both are given; `--ttl-seconds` 1..604800, always sent, 3600 when omitted; `--key-ttl-seconds` 1..31536000, sent only when given.

Output is one line: compact JSON with the members in the order shown, then LF. Absent times are `null`. In strings only `"`, `\` and characters below U+0020 are escaped (`\b \t \n \f \r`, otherwise `\u00xx` in lower case); everything else is written as UTF-8. Nothing is written to the output stream when the command fails before its result is verified. No command writes a code, a seed, a private key or a file path to either stream.

### 3.1 Groups

A program offers the commands of its own side. Every command belongs to a group:

| Group | Commands | For |
|---|---|---|
| `client` | `keygen user`, `enroll`, `whoami`, `key-rotate` | a program that uses a key |
| `admin` | `user-*`, `invite-*` | a program that administers a server with an administrator key |
| `server` | `keygen server`, `bootstrap`, `nonce-*`, `server-key-*` | a program that runs a server |

The host chooses any set of groups; choosing none means all of them, which is what `jack` does. A command or a `keygen` role outside the chosen groups does not exist: it is refused with `usage` before any file or network access, and it is not in the list of names or in the help text. The help text keeps the order of the table of section 3, shows `keygen server|user` with the roles that exist, and keeps only the closing lines about commands that exist; [fixtures/commands.json](fixtures/commands.json) gives the text of every choice. A choice that names an unknown group is a programming error of the host: every call fails with `usage`, and the list of names is empty. Groups limit what a program offers, not what a key may do: the server decides that for every request.

## 4. Files

A `path` value, and every path inside a configuration, is absolute and already normalized: no empty, `.` or `..` segment and no trailing separator, at most 4096 bytes. On Windows it is a drive path with backslashes (`C:\dir\file`), no segment ends with a dot or space or contains one of `/ : * ? " < > |` or a character below U+0020, and no segment is a reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, compared without case and without anything after the first dot). Anything else, UNC and device paths included, is refused.

**POSIX systems.** The parent directory is owned by the effective user with permission bits exactly 0700; every ancestor is a directory, not a symbolic link, owned by root or the effective user, and not writable by group or others unless it is root's and sticky. A file that is read is a regular file, not a symbolic link, owned by the effective user, with permission bits exactly 0600, and is the same file after opening. A file that is created is new (exclusive creation, mode 0600), is flushed, and its directory is flushed.

A store file that a command reads follows the same rules, size aside.

**Windows.** Permissions are not checked or set: the operator restricts the directory. A file that is read is a regular file and not a symbolic link or junction; a file that is created is new. All other rules are the same.

A command that creates several files reserves all of them before it writes the first, and removes its own reservations when one cannot be made. After a write has begun nothing is removed: a partial result stays for the operator to look at. No command overwrites or deletes an existing file. `bootstrap` also holds `<state>.owner`, created exclusively with the content `jack owner` LF, and removes it at the end.

Contents: a server secret and a user secret are exactly the 32 seed bytes. The server public file is `{"server_public_key":"...","server_kid":"..."}` and the user public file is the public envelope of the user-key format, both without a final LF. An invite file is exactly the 43 characters of the code. The new state file is compact JSON, `{"version":1,"keys":[],"invites":[{"invite_id":...,"admin":true,"created_by":"bootstrap","created_at":...,"expires_at":...}]}`, without a final LF.

Size limits when reading: configuration and receipt 16384 bytes, key file and public envelope 4096, invite file 43, seed file 32.

## 5. Configurations

A configuration is one JSON object in UTF-8 without a byte order mark. Member names are compared exactly. An unknown, duplicate, missing or `null` member, a wrong type, an integer written with a fraction or an exponent, an unpaired surrogate and trailing data are refused.

**Client** (`enroll`, `whoami`, `key-rotate`, `user-*`, `invite-*`): `version` 1; `endpoint`, the URL under the SDK's URL policy (`fixtures/client-url-policy.json`), where a row with `allow_encrypted` is accepted only together with `encryption` `required`; `aud`, non-empty; `server_public_key` and `server_kid`, the matching pin; `key_file`; `key_format`, `raw-seed`, `private-envelope` or `credential`; `call_timeout_ms` 100..30000; optional `era`, `legacy` (default), `modern` or `auto`; optional `encryption`, `off` (default), `optional` or `required` (section 6). The client key MUST NOT be the server key. Commands do not probe: with `auto` they use the legacy form, so set `modern` for a server that accepts only the modern profile.

**Nonce store** (`nonce-*`): `version` 1; `path`; `deployment_id`, 1..1024 bytes; `window` 1..120.

**Server key** (`server-key-*`): `version` 1; `store_file`; `endpoint`, an absolute `http` or `https` URL with a host and without user information, fragment, backslash and control characters, at most 2048 bytes, in which every `%` starts an escape of two hex digits and a port is digits; `aud`, 1..1024 bytes; `window` 1..120; `anchor_kid` and `anchor_public_key`, matching; `anchor_reference`, 1..1024 bytes; optional `signers`, an array of `{reference,kid,seed_file}` without a repeated pair of reference and kid, at most 1153 entries. Only `server-key-announce` reads the seed files, and it needs at least one signer.

A store file belongs to the SDK that created it, with one exception. The three SDKs keep nonces in different formats, and Go keeps the rotation ring in its own format; a command refuses such a store of another SDK. Rust and TypeScript share one rotation ring format, so the `server-key-*` commands of either read and publish in a ring the other created. The state file, the client configuration and all key files are common to the three.

## 6. Remote commands

A remote command sends **exactly one** HTTP request (with encryption on, one more before it, see below), `POST` to `endpoint`, signed with the configured key, and accepts only an answer that verifies under the pinned server key. There is no retry, redirect, proxy, cookie, session handshake or era probe. `call_timeout_ms` bounds the whole exchange, from the start of the connection to the last byte of the body.

The body is compact JSON whose object members are sorted by name: `{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{...},"name":"..."}}`; in the modern form `params` also has the `_meta` member of 04, and the mirror headers of 04 are sent. `Content-Type` is `application/json`, `Accept` is `application/json, text/event-stream`, `MCP-Protocol-Version` is `2025-11-25` or, in the modern form, `2026-07-28`. The other headers are `Host`, `Content-Length`, `Jack-Auth` and `Connection: close`; there is no further header, so no `User-Agent` and no `Accept-Encoding`. Header names have no fixed case or order. Only the arguments named in section 3 are sent.

**Encryption.** With `encryption` other than `off`, every remote command except `enroll` first opens a session of [candidate/session-encryption.md](candidate/session-encryption.md) with one more request, `jack.session.open` in the form above, and then sends its own request encrypted in that session. Both share the one `call_timeout_ms`. Nothing is repeated, not even after `encryption_session_unknown`. With `optional`, a verified `403 operation_denied` to the opening means the request is sent unencrypted; with `required`, and for every other failure of the opening, the command ends with `remote` and its own request is not sent. The outer `Content-Type` of an encrypted request is `application/jack-encrypted`, the MCP headers move inside, and the checks below apply to the decrypted answer. `enroll` is always unencrypted.

Checks on the answer, in this order: the status is not a redirect (301, 302, 303, 307, 308), otherwise `remote`, signed or not; the body is at most 1048576 bytes and the answer verifies, otherwise `remote` (for `enroll` see `enroll-401` in section 8); the status is 200, otherwise `status`; there is no `Content-Encoding`, exactly one `Content-Type` with the media type `application/json`, and the `MCP-Protocol-Version` header, if present, occurs once and equals the one sent, otherwise `protocol`; the body is a JSON-RPC result with `id` 1 in well-formed UTF-8, without duplicate members and unpaired surrogates at any depth, nested at most 64 levels (the outer object is the first), without `error` and with `isError` absent or `false`, and `structuredContent` has every member of the output with the right type, otherwise `remote`; an integer is written without a fraction and an exponent, and `-0` is not one. An `expires_at` of `invite-create` is a positive integer; both invite lists need `invites` and `used_invites` with valid entries, whichever of them they print. Unknown members are ignored and not printed. Where the request names a `kid`, an `invite_id` or an `admin` value, the answer MUST repeat it; the answer to `key-rotate` names the `kid` of the new key, and the answer to `enroll` the `kid` and `name` that were sent.

`user-create` compares the returned `kid` with the key of the envelope. `invite-create` derives the invite key from the returned code and compares `invite_id` with it.

**Unknown outcome.** After a request has been sent, a failure does not mean that nothing changed. The command does not repeat the call; the operator looks at the server's state (`user-list`, `invite-list`, `invite-list-used`, `whoami`).

- `invite-create` creates the invite file empty before the request and writes the code after the answer is verified. On a failure the empty file stays.
- `enroll` sends the proof of 03 section 3.2, never the code. It does not change the invite file.
- `key-rotate` generates the new key, writes its 32 seed bytes to `--new-key-file` and flushes it **before** the request, so that a lost answer cannot lose the key. The config is not changed: after success the operator points `key_file` at the new file and sets `key_format` to `raw-seed`. After an unknown outcome `whoami` with each of the two keys shows which one the server knows. The new key MUST differ from the current key and from the server key.

## 7. Store commands

Local commands need the store's exclusive owner, so the server that uses the store is stopped first. They never clear a dirty, fenced or unsafe state and never permit a server to start.

`nonce-inspect` writes `{version,deployment_id,store_id,store_generation,owner_generation,window,high_water,dirty,unsafe,hash,live,intents,tombstones}`; `version` is 1, and the last three are arrays of receipts `{version,deployment_id,store_generation,owner_generation,intent_id,operation_id,kid,nonce,signature,request_hash,timestamp,retain_until,high_water}` with `operation_id` as base64url of its 16 bytes. The receipt file of `nonce-reconcile-terminal` is one such receipt under the rules of section 5; `--confirm-no-redelivery` repeats its `intent_id` and `--expected-hash` is the `hash` just reported.

`server-key-status` writes `{store_id,owner_generation,window,high_water,clock_revision,unsafe,dirty,fenced,state_revision,head_ordinal,head_hash,retained_keys,publication_present}`. It reads no seed file, does not call the clock and does not change the store.

`server-key-announce` publishes one record (candidate/server-key-rotation.md) and writes `{ordinal,hash,published_at,activates_at,state_revision,record}` after the store has been closed cleanly. An error after publication does not undo it: check `server-key-status` before doing anything else.

The confirmation options repeat the value in the configuration. They are the operator's statement that the deployment or binding has never been used, not a recovery.

## 8. Diagnostics

A failure writes one line to the diagnostic stream: the program label, `: `, the text, LF.

| Id | Text |
|---|---|
| `usage` | `invalid command or options; see help` |
| `config` | `invalid configuration or private storage` |
| `protocol` | `unsupported or invalid protocol message` |
| `remote` | `remote call failed; no retry performed` |
| `status` | `authenticated HTTP <status>; no retry performed` |
| `enroll-401` | `enroll rejected with HTTP 401; the invite may be invalid, expired or already used, or the key unknown` |
| `cancelled` | `operation cancelled or deadline exceeded` |

`enroll-401` replaces `status` and `remote` for `enroll` when the HTTP status is 401, signed or not: a server answers an enrollment without a live invite with the unsigned `401 unknown_key` of 03 section 3.2. The text is a hint to the operator, not a verified fact, and changes nothing else. `cancelled` is used only when the host cancels the call, in an SDK whose call can be cancelled. Every local failure, stores and output streams included, is `config`. Diagnostics never contain a supplied value, a path, a server message or an SDK error.

## 9. Conformance

Each SDK checks its command list, option grammar, help text, diagnostics and configuration rules against `fixtures/commands.json`. The identity test runs the same scenarios through a small host program per SDK and through the `jack` binary, refusals included, and compares output, diagnostics, exit status, created files and every request: method, target, headers and body bytes. It runs every choice of groups of section 3.1. The cross test runs the remote commands of each SDK against a server of each SDK.
