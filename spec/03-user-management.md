# 03. User management

Status: v0.1, frozen on the wire for the 0.1.x line at commit `c8ea1a0b37e68ab6dcdfb19fd0e427668cf1f343`, with one amendment accepted by the repository owner on 2026-12-22, before any release: enrollment proves the invite instead of sending it (section 3.2), and used invites are kept and listed (section 3.3). Normative unless marked *informative*.

Users and their keys are managed through the protocol itself, as MCP tools, so that administrators, SDK clients and agents all use the same authenticated channel. Whoever generates a key pair, the server only ever receives the public key.

Tools in this document are **protocol-native**: their names start with `jack.`, they are handled by the mcp-jack layer and never reach the wrapped MCP handler ([02-authorization.md](02-authorization.md) section 2). A `jack.`-prefixed tool name that is not defined here is `403 operation_denied`.

## 1. Model

- A **user** is one registry entry: `{kid, public_key, name, admin, not_before, not_after}`. There is no separate account object in v0.1.
- `name` is a label unique across the registry, 1-64 characters from `[A-Za-z0-9._-]`.
- `admin` is a single flag: a strict JSON boolean (`true` or `false`), optional in documents and arguments with default `false`, always present in results. It authorizes the `jack.admin.*` tools and nothing else.
- An **invite** is a single-use, expiring permission to enroll one key with the invite's fixed `admin` flag.

## 2. Public-key validity

Before a public key is stored (enrollment, `jack.admin.user.create`, `jack.key.rotate`) and when a registry is loaded, a server MUST verify that it is exactly 32 bytes, a **canonical** encoding (the y coordinate is below 2^255 - 19), decodes to a point on the curve, and lies in the **prime-order subgroup** and is not the identity. This rejects small-order, mixed-order and non-canonical keys, for which a signature can verify for more than one message or key. A key that fails is `400 key_rejected`.

## 3. Tools

All arguments are in `params.arguments`. A tool result is an MCP `CallToolResult` whose `structuredContent` holds the object described below and `isError` is `false`. An argument that is missing, of the wrong type, or outside its stated range is `400 invalid_params`. In particular: `name` matches the pattern in section 1; `admin` MUST be a strict JSON boolean when present; `not_before` and `not_after` are non-negative integers or `null`, at most 999999999999 (12 digits, like `ts`), and `not_before` is below `not_after` when both are set; `kid` and `invite_id` are strings. An integer argument is read from its JSON text: it is an integer only when that text has no fractional part and no exponent, so `1` and `-0` are integers while `1.0` and `1e3` are not, and a JSON string or boolean is never a number. Errors use the rejection body from 01-authentication section 4, with the codes in section 7.

Unknown argument members have no effect: the arguments object is read by exact member name (a body with duplicate member names never gets this far, 02 section 2), so a stale `scopes` or `kind` member is silently inert and cannot escalate anything. Known members of the wrong type fail closed (`400 invalid_params`) — in particular a mistyped `admin`.

A duplicate argument name makes the body unacceptable (`400 invalid_request`, 02 section 2), so there is no last-wins or merged argument. The integer rule above reads the JSON text of the one occurrence.

### 3.1 Self-service (any active key)

| Tool | Arguments | Result |
|---|---|---|
| `jack.whoami` | none | `{kid, name, admin, not_before, not_after}` of the caller |
| `jack.key.rotate` | `public_key`, `proof` | `{kid}` of the new key |

`jack.key.rotate` replaces the caller's key with a new one, keeping `name`, `admin`, `not_before` and `not_after`. The request is signed by the old key as usual. `proof` is `base64url(Ed25519_sign(new_private_key, S))` where S is these lines joined with LF, without a trailing LF:

```
mcp-jack/v1/rotate
<aud>
<old kid>
<new kid>
<ts>
```

`ts` is the `ts` parameter of the request's `Jack-Auth` header. Checks run in this order: arguments (`400 invalid_params`), the new key (`400 key_rejected`), the proof (`400 invalid_proof`; a proof that is not a canonical 64-byte value is also `invalid_proof`), and only then whether the new key is already registered (`409 key_exists`). The proof is checked first so that a caller cannot learn which keys are registered without holding the matching private key. On success the old key is removed immediately. Rotation preserves `admin`, so it never trips the last-administrator rule (section 4).

### 3.2 Enrollment

`jack.enroll` is called by a holder of an invite whose key is not yet registered.

| Argument | Meaning |
|---|---|
| `invite_key` | The public key derived from the invite code, base64url. |
| `invite_proof` | The signature made with the invite key, base64url. |
| `name` | The name for the new entry. |
| `public_key` | The new public key, base64url. |

The invite code is a secret and is **never sent**: the client has no proof of who is listening until it has verified a response, and a code that reached the wrong listener could be redeemed with another key. The client proves the code instead. The **invite key** is the Ed25519 key pair whose 32-byte seed is the SHA-256 of these two lines joined with LF, without a trailing LF, where `<code>` is the canonical base64url text of the code:

```
mcp-jack/v1/invite-key
<code>
```

`invite_key` is its public key and `invite_proof` is `base64url(Ed25519_sign(invite_private_key, S))`, where S is these lines joined with LF, without a trailing LF:

```
mcp-jack/v1/enroll
<aud>
<new kid>
<name>
<ts>
```

`<new kid>` and `<ts>` are the `kid` and `ts` parameters of the request's `Jack-Auth` header, `<name>` is the `name` argument. A client MUST NOT put the code, or a value from which it can be computed, in a request, and a server MUST NOT accept the code in one: a `code` argument is an unknown member and has no effect.

The invite supplies the `admin` flag of the new entry. The request is signed by the **new key** and carries `kid` = `base64url(SHA-256(public_key))`; that signature is the proof of possession. This is the **only** operation for which an unknown `kid` is not rejected at step 4 of 01-authentication section 4. The server MUST process it in this order and stop at the first failure:

1. Steps 1-3 of 01 (header present, well formed, version).
2. Step 4 exception: if `kid` is not in the registry, the request is a `POST` `tools/call` of `jack.enroll` with an acceptable JSON-RPC body (02 section 2, so no duplicate member names) and object `arguments`, and the arguments **prove a live invite**, continue; otherwise the ordinary unsigned `401 unknown_key` (no signature headers, no nonce recorded, no audit event), exactly as for any unknown `kid`. An invite is proven when `name` is a JSON string, `invite_key` and `invite_proof` are JSON strings holding canonical base64url encodings of 32 and 64 bytes, the invite whose `invite_id` is `base64url(SHA-256(invite key bytes))` exists, is not used and has `now < expires_at`, and `invite_proof` verifies with `invite_key` over the text above, built with the server's own `aud`. The lookup comes before the signature check, so a request that names no live invite costs no signature verification. This check is read-only and runs before signature verification and before any nonce is recorded. Members of `arguments` that the exception does not read are not validated, and their numbers are not range-checked.
3. `public_key` is present and a string (otherwise `401 unknown_key`), passes section 2 (`400 key_rejected`), and `kid` equals its hash (`401 unknown_key`). Without a proven live invite step 2 already answered `401 unknown_key`, even for an invalid key.
4. Steps 6-8 of 01 (time window, signature verified with the **submitted** key, nonce recording).
5. Arguments: `name` is valid, otherwise `400 invalid_params`.
6. The invite is checked again and consumed atomically with step 8: if it was used, revoked or expired between step 2 and now, `403 invalid_invite` (signed, audited). Only this race, and the tool-level checks, produce `invalid_invite`; a caller that proves no live invite never gets past step 2.
7. `name` is unused: otherwise `409 name_taken`. A failure here does not consume the invite.
8. Atomically: mark the invite used by the new `kid` (section 3.3), add the entry with the invite's `admin` flag, `not_before` null and `not_after` from the invite's `key_ttl_seconds`. Result: `{kid, name, admin}`.

What a captured enrollment gives to whoever captured it (*informative*): the request can only be replayed as it is, which enrolls the key and name its sender chose. The proof binds the audience, the new key, the name and the time, and the invite exists in one server's state only, so the server key does not have to be part of the signed text. `ts` alone binds the proof to the request's time; the nonce is bound by the request signature of the new key, which covers the whole body.

A request with an already registered `kid` takes the normal path; `jack.enroll` from a registered key is `409 key_exists`.

### 3.3 Administration (`admin`)

A caller whose entry does not have `admin` is `403 admin_required`.

| Tool | Arguments | Result |
|---|---|---|
| `jack.admin.user.list` | none | `{users: [entry, ...]}`, sorted by `name` |
| `jack.admin.user.get` | `kid` | an entry; `404 unknown_target` if absent |
| `jack.admin.user.create` | `name`, `public_key`, optional `admin`, `not_before`, `not_after` | `{kid}` |
| `jack.admin.user.set_admin` | `kid`, `admin` (required) | the updated entry |
| `jack.admin.user.revoke` | `kid` | `{kid}` |
| `jack.admin.invite.create` | optional `admin`, `ttl_seconds`, `key_ttl_seconds` | `{invite_id, code, expires_at}` |
| `jack.admin.invite.list` | none | `{invites: [{invite_id, admin, created_by, created_at, expires_at}, ...], used_invites: [{invite_id, admin, created_by, created_at, expires_at, used_by, used_at}, ...]}` |
| `jack.admin.invite.revoke` | `invite_id` | `{invite_id}` |

An *entry* is `{kid, public_key, name, admin, not_before, not_after}`; `admin` is always present in a result, `false` included. In `set_admin` the `admin` argument is REQUIRED: absent, `null` or non-boolean is `400 invalid_params`.

`jack.admin.user.create` is for the case where an administrator is given a public key; the private key never reaches the server.

Invites:

- `ttl_seconds` is an integer 1..604800, default 3600; the invite expires at `created_at + ttl_seconds` (valid while `now < expires_at`). `key_ttl_seconds`, if present, is an integer 1..31536000 and sets the enrolled key's `not_after` to the enrollment time plus that many seconds.
- `code` is 32 bytes from a CSPRNG, base64url. It is returned **once**, by `invite.create`, and never again.
- The server stores only `invite_id` = `base64url(SHA-256(invite_key))`, computed over the 32 raw bytes of the invite public key (section 3.2); `invite_id` is also how an invite is listed and revoked. A server MUST NOT log or persist `code`, its seed or its private key.
- An invite is single-use. `invites` lists the live ones: not used and not expired. A used invite is never live again, whatever its `expires_at`, and cannot be revoked (`404 unknown_target`).
- The record of a used invite stays for 604800 seconds after `used_at` and `used_invites` lists it with the `kid` it enrolled, sorted by `used_at`, then `invite_id`. A server that bounds its stored invites MAY drop the oldest used records earlier. After an enrollment whose answer was lost, this shows an administrator which key the invite registered.
- The stored record is `{invite_id, admin, created_by, created_at, expires_at, key_ttl_seconds?, used_by?, used_at?}`; `used_by` and `used_at` are present together, only on a used invite; `admin` is optional with default `false` and a strict JSON boolean when present; `key_ttl_seconds` is present only when the invite sets a key expiry, and is then an integer 1..31536000 — JSON `null` is not accepted.

## 4. Administration rules

Every `jack.admin.*` tool runs these checks in this order and stops at the first failure:

1. the caller is an administrator (`403 admin_required`);
2. the arguments are valid (`400 invalid_params`);
3. any submitted public key is valid (`400 key_rejected`);
4. the target exists (`404 unknown_target`);
5. conflicts: the name is unused (`409 name_taken`), the key is not registered (`409 key_exists`);
6. the last-administrator rule (`409 last_admin`), evaluated against the registry as it would be after the change;
7. the change is applied atomically.

The rules:

1. **Any administrator may administer any entry.** An administrator may grant, revoke or change `admin` on any entry, including another administrator's and its own; self-demote and self-revoke are allowed. The only protection is the last-administrator rule.
2. **Last administrator.** An operation that would leave no active entry with `admin` — revoking it, setting its `admin` to `false`, or otherwise demoting it — is `409 last_admin`. "Active" means within `not_before` / `not_after` at the time of the operation. Rotation preserves `admin` and therefore never trips this rule.
3. **Invites of a removed administrator.** Revoking an entry, or setting its `admin` to `false`, deletes in the same atomic change every unused invite whose `created_by` is that entry's `kid`; used records stay. `jack.key.rotate` rewrites `created_by` and `used_by` that name the old `kid` to the new one.

## 5. Bootstrap

A server that has no administrator cannot be administered through the protocol. The first administrator is created out of band: the server SDK MUST provide a local operation (not reachable over the network, and not an MCP tool) that creates one invite with `admin` true and returns its code to the local operator. There MUST be no default credential and no built-in key.

## 6. Signer agents and administration (informative)

An agent that reads untrusted content (logs, web pages, documents) can be steered into asking for privileged operations. For that reason:

- Automation runs as ordinary users without `admin`; keys that may administer are kept in hardware-backed or confirmed signers where possible.
- Signer agents SHOULD require human confirmation for `jack.admin.*` calls.
- A stolen or prompt-injected signing key is as good as the identity behind it ([01-authentication.md](01-authentication.md) section 6).

## 7. Error codes

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `invalid_params` | Missing, mistyped or out-of-range tool arguments. |
| 400 | `key_rejected` | Public key fails section 2. |
| 400 | `invalid_proof` | `jack.key.rotate` proof does not verify. |
| 403 | `invalid_invite` | The invite is unknown, expired, used or revoked. For an unregistered key this is only the race between the read-only live-invite check and the atomic consumption: without a proven live invite the answer is the unsigned `401 unknown_key` (section 3.2). |
| 403 | `admin_required` | The caller is not an administrator. |
| 404 | `unknown_target` | `kid` or `invite_id` is not registered. |
| 409 | `name_taken` | The name is already used. |
| 409 | `key_exists` | The key is already registered. |
| 409 | `last_admin` | The operation would leave no active administrator. |

## 8. Audit

A server MUST record an audit event for every `jack.admin.*`, `jack.enroll` and `jack.key.rotate` call that reaches the tool, successful or not, with: time, caller `kid` and `name` (or the submitted `kid` for enrollment), tool, target (`kid`, `invite_id` or name), outcome and, on failure, the `code`. Events MUST NOT contain invite codes or private keys. A call that reaches the tool is one that passed authentication (01-authentication steps 1-8); a call for an undefined `jack.` tool is not audited as a tool call. A server SHOULD also log rejected authentication attempts, at a level of detail of its choosing. The destination (file, syslog, external sink) is implementation-defined.

## 9. Atomicity

The registry changes in this document (adding, changing or removing an entry — including changing its `admin` flag — and consuming an invite) MUST be atomic and take effect for the next request. Concurrent invocations that would each satisfy the last-administrator rule individually but together violate it MUST be serialized so that the invariant holds.

## 10. State file

The server persists its state on disk as a document:

```json
{
  "version": 1,
  "keys": [],
  "invites": []
}
```

- `keys` holds registry entries exactly as defined in section 1 and [02-authorization.md](02-authorization.md) section 1 (`kid`, `public_key`, `name`, `admin`, `not_before`, `not_after`); `invites` holds the stored records of section 3.3.
- Load rules: `version` MUST be 1; unknown fields are rejected at load time on the document, on every entry and on every invite record; duplicate `kid`, duplicate `name` and duplicate `invite_id` are rejected; entries MUST satisfy the registry validity rules (public-key validity per section 2, `kid` = `base64url(SHA-256(public_key))`, a valid `name`, a strict-boolean `admin`, the time fields of the registry). For invite records: `invite_id` and `created_by` are non-empty strings, `created_at` and `expires_at` are non-negative integers with `created_at <= expires_at`, `admin` is an optional strict boolean, and `key_ttl_seconds` follows section 3.3 (absent or integer 1..31536000, never null). `used_by` and `used_at` are both absent or both present: a non-empty string and a non-negative integer. A missing file yields an empty store.
- **Legacy rejection.** A document, or any entry or record in it, containing `kind` or `scopes` MUST be rejected at load time with an error that names the offending member. A legacy file is never silently migrated, stripped, reset or overwritten: the server MUST refuse to start (or refuse the load) until the operator resolves it, and MUST NOT write the file back. The registry document of 02 section 1 follows the same entry rules; it carries `aud` and no invites.
