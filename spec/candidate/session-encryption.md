# Candidate profile: encrypted sessions (`enc1`)

**Status:** accepted by the repository owner for implementation on 2026-12-23, planned for 0.1.0. Use without TLS (section 5.5) was accepted by the owner on 2026-12-25. It adds new identifiers only and changes no signed byte of `mcp-jack/v1` ([01](../01-authentication.md)) or of `s1` streams ([05](../05-signed-streams.md)).

The key words MUST, MUST NOT, SHOULD, MAY are used as in RFC 2119.

## 1. Goal

A client and a server can encrypt MCP content end to end, so that a component between them (a TLS-terminating proxy, a log of HTTP bodies) cannot read it. Either side can **require** encryption. `enc1` works inside TLS and, when the client requires it, also over plain HTTP without any certificate (section 5.5).

Hidden: request and response bodies, stream messages, `Mcp-*` headers (method, tool name, mirrored arguments, MCP session id).

Still visible: the HTTP method and target, status, `Jack-Auth` (the `kid` values, times, nonces), other HTTP headers, sizes and timing, and the two calls of section 5.3.

Not covered: webhooks ([06](../06-webhooks.md)), storage encryption, and hiding who talks to whom.

## 2. Model

1. The client opens a session with one ordinary signed call, `jack.session.open`. Both sides contribute a fresh X25519 key.
2. The Ed25519 keys both sides already have authenticate that exchange: the request signature covers the client's X25519 key, the response signature covers the server's.
3. Both sides derive the session keys and encrypt with ChaCha20-Poly1305.
4. Every message is still signed as in 01, now over the encrypted body. Identity, revocation, audit and replay protection are unchanged and are checked on every request.

*Informative* — why the session key is not computed directly from the Ed25519 keys:

- The signer interfaces of all three SDKs only sign. A key in a TPM, a hardware token or an agent cannot perform the key agreement, and exporting it would remove its protection.
- A secret derived only from long-term keys lets anyone who later steals one of them decrypt all recorded traffic. With fresh keys, a later theft does not expose sessions whose keys were erased.

There is one suite and no negotiation: X25519 (RFC 7748), HKDF-SHA-256 (RFC 5869), ChaCha20-Poly1305 (RFC 8439). Another suite needs another identifier.

## 3. Opening a session

### 3.1 Call

`jack.session.open` is a protocol-native tool, called by an ordinary v1 `POST` `tools/call` by a registered, active key.

| Argument | Meaning |
|---|---|
| `suite` | The string `enc1`. |
| `public_key` | The client's X25519 public key, 32 bytes, canonical base64url. |

Result:

| Member | Meaning |
|---|---|
| `suite` | The string `enc1`. |
| `sid` | Session id, 16 bytes from a CSPRNG, canonical base64url. |
| `public_key` | The server's X25519 public key, 32 bytes, canonical base64url. |
| `expires_in` | Session lifetime in seconds, integer 1..3600. |

- Both private keys come from a CSPRNG, are used for exactly one session, and MUST be erased after derivation, as far as the language allows.
- Wrong or missing arguments are `400 invalid_params`.
- Both sides MUST reject an all-zero X25519 result. The server answers `400 key_rejected`.
- The client MUST verify the response as in 01 section 5, with the pinned or rotation-known server key, before using any member of the result.
- The call MUST be sent unencrypted; inside an envelope it is `403 operation_denied`.
- The opening request carries no `Mcp-*` header other than those [04](../04-modern-profile.md) requires for this very call and, in the legacy era, `MCP-Protocol-Version`. In particular it never carries `Mcp-Session-Id`. The other headers of the request that caused the opening, which travel outside the envelope anyway, are sent with the opening too, because a proxy may need them (`Authorization`, for example); `Content-*` and `Jack-*` headers are its own.

### 3.2 Key derivation

`T` is the UTF-8 text of these lines joined with LF, without a trailing LF:

```
mcp-jack/enc1/transcript
<aud>
<client kid>
<request-sig>
<client X25519 public key>
<server X25519 public key>
<sid>
```

`request-sig` is the `sig` of the opening request. Binary values are in canonical base64url.

```
PRK   = HKDF-Extract(salt = SHA-256(T), IKM = X25519(own private, peer public))
K_c2s = HKDF-Expand(PRK, "mcp-jack/enc1/c2s", 32)
K_s2c = HKDF-Expand(PRK, "mcp-jack/enc1/s2c", 32)
```

The server `kid` is not in `T`, because with key rotation it is chosen only when the response is signed. The response signature binds it: it covers the result and the `request-sig`.

### 3.3 Session state

- A session belongs to the `kid` that opened it, on the client also to the endpoint, the `aud` and the pinned server key. It lives in memory only. It MUST NOT be written to disk. A restart ends all sessions.
- The server MUST bound sessions per registered user, counted by the registry name, which key rotation keeps (default 8, the oldest is dropped) and in total (default 4096, a further open is `429 session_limit_exceeded`).
- The client SHOULD open a new session before `expires_in` runs out. An expired session is unusable at once, and each side erases its keys at expiry or, without a timer, at the latest with the next authenticated request (server) or the next request (client) it handles. A stream that is already open keeps its own key (section 4.4) and ends by its own rules.
- Several server instances behind one `aud` MUST route a session to the instance that holds it, as they already must for nonces.

## 4. Encrypted messages

### 4.1 Plaintext

The plaintext of a request or response is:

```
uint32be(len(H)) || H || body
```

`H` is a UTF-8 JSON array of `[name, value]` string pairs, `[]` when empty, at most 16384 bytes. The message is invalid unless:

- every pair has exactly two strings;
- every name is a lowercase HTTP token, and is `mcp-` followed by at least one character, or, in a response only, `content-type`;
- no name occurs twice;
- every value consists of the bytes 0x09 and 0x20-0x7E only and has no leading or trailing SP or HTAB, so a decrypted value can never inject a header line.

- A sender MUST move its `Mcp-*` headers into `H`, names lowercased, and MUST NOT send them outside. A client that would have to repeat one refuses the request locally.
- A receiver MUST discard every outer `Mcp-*` header and use only `H`. The rules of [04](../04-modern-profile.md) then apply to those values unchanged.
- Implementations MUST NOT compress the plaintext.
- `H` of a request has no content type: an encrypted request is always MCP JSON, and the wrapped handler sees `application/json` and the length of the decrypted body.
- A response whose `Mcp-*` or `Content-Type` headers `H` cannot carry (repeated, malformed or too long) becomes an encrypted `500`.

### 4.2 Request envelope

```
"JKE1" || sid (16) || mid (16) || ciphertext || tag (16)
```

- `mid` is 16 bytes from a CSPRNG, fresh for every encryption, resends included.
- `key = HKDF-Expand(K_c2s, "mcp-jack/enc1/request\n" || mid, 32)`; the nonce is 12 zero bytes. Each key encrypts exactly one message.
- The additional data is `mcp-jack/enc1/request`, the HTTP method, the signed target and `sid` (base64url), joined with LF.
- The outer `Content-Type` is `application/jack-encrypted`. It is unsigned and informative: a server recognises an envelope by its first four signed body bytes. No JSON text starts with them.

An envelope shorter than 52 bytes (request) or 36 bytes (response) is malformed. The client encrypts first and then signs the envelope as the request body. Only `POST` can be encrypted.

### 4.3 Response envelope

```
"JKR1" || rid (16) || ciphertext || tag (16)
```

- `rid` is 16 bytes from a CSPRNG, fresh for every encryption.
- `key = HKDF-Expand(K_s2c, "mcp-jack/enc1/response\n" || request-sig (64 raw bytes) || rid, 32)`; the nonce is 12 zero bytes.
- The additional data is `mcp-jack/enc1/response`, the decimal status and `sid` (base64url), joined with LF.
- The server signs the envelope as the response body (01 section 5).
- The outer `Content-Type` is `application/jack-encrypted`, unsigned and informative as in 4.2.
- A response with an empty body and an empty `H` is sent with an empty body. A `204`, `205` or `304` cannot carry an envelope: it is always sent with an empty body, and headers that would belong in `H` are dropped, never sent outside.

### 4.4 Streams

If the encrypted request opted in to `s1`, the stream keeps the format of 05, with an encrypted data value in every `message` frame:

- `key = HKDF-Expand(K_s2c, "mcp-jack/enc1/stream\n" || request-sig (64 raw bytes) || stream sid (16 raw bytes), 32)`, derived once per stream;
- the nonce is `uint32be(0) || uint64be(seq)`;
- the additional data is `mcp-jack/enc1/stream`, LF, the decimal `seq`;
- the data value on the wire is `base64url(ciphertext || tag)`.

The frame signature covers the encrypted value. The client verifies the frame first and decrypts second. A decrypted value that is empty, is not UTF-8 or contains a raw CR ends the stream with `encryption_bad_response`: decryption must not let through what 05 section 2.10 forbids. `jack-end` keeps its empty data. The transport signal of 05 section 2.18 is encrypted as well and recognised after decryption. `frameMaxBytes` limits the decrypted value; the encoded limit follows from it.

## 5. Modes

### 5.1 Values

Client and server each have one setting, chosen out of band.

| Mode | Server | Client |
|---|---|---|
| `off` (default) | `jack.session.open` is an undefined tool: signed `403 operation_denied`. | Never opens a session. |
| `optional` | Accepts encrypted and plain requests. | Encrypts if the server supports it. |
| `required` | Refuses plain requests: section 5.3. | Never sends a plain request: section 5.4. |

| Client \ Server | `off` | `optional` | `required` |
|---|---|---|---|
| `off` | plain | plain | refused |
| `optional` | plain | encrypted | encrypted |
| `required` | refused | encrypted | encrypted |

### 5.2 No silent downgrade

An `optional` client may continue unencrypted only after a **verified, signed** `403 operation_denied` that answers its own `jack.session.open`. A network error, a timeout, an unsigned answer or a failed verification is an error, never a reason to send plain content. An attacker can therefore block encryption, but cannot switch it off.

After the client has opened a session with a server, it MUST NOT fall back to plain requests for the lifetime of that client object.

### 5.3 `required` server

After authentication (01 steps 1-8) a request that is not an envelope is refused with the signed `403 encryption_required`, before dispatch. This includes `GET`. Two calls are exempt:

- `jack.session.open`;
- `jack.enroll`, since an unregistered key cannot open a session. It carries no secret (03 section 3.2), but the name and public key are visible.

The client sends the two calls in the clear only when `params` holds the call and nothing else: exactly the arguments of section 3.1 or of 03 section 3.2 with their formats, and at most the `_meta` that [04](../04-modern-profile.md) requires, with empty client capabilities. Any other call of that name is encrypted like an ordinary one. The message has no member besides `jsonrpc`, `id`, `method` and `params`, and `id` is a non-negative integer below 2^53. An exempt call carries no `Mcp-*` header except a correct `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version`, so in particular no `Mcp-Session-Id`; the client drops the others.

The refusal protects the server's answers and stops misconfigured clients. It cannot take back a request that a client has already sent in the clear; only the client's own `required` prevents that.

### 5.4 `required` client

The client MUST refuse locally, before anything is sent, every request it cannot encrypt, `GET` included, except the two calls of 5.3.

Where the client stands in for an HTTP client, a method other than `POST` is refused with a local `405`, `Allow: POST` and a JSON body with the code `encryption_required`. Nothing is sent. MCP defines `405` as "no stream at this endpoint", and official clients end their session on a transport error of their standalone `GET`. The same holds for `optional` once a session has existed.

### 5.5 Plain HTTP without TLS

A server can offer an encrypted port with nothing but its own Ed25519 key. The client authenticates it by the pinned or rotation-known server key, which it received out of band; there is no trust on first use.

- A client MAY send to an `http` URL of a non-loopback host only when its mode is `required`. With `off` and `optional` it MUST refuse such a URL locally, before signing and before any network call: an `optional` client could end up sending in the clear.
- The mode MUST NOT be lowered while such a URL is in use, and a missing server key is an error.
- Outer headers are not encrypted. Over such a connection the client MUST refuse locally a request that carries `Authorization`, `Proxy-Authorization` or `Cookie`, on the opening request too. It refuses instead of dropping the header, so that the caller learns of it. The same holds for such a trailer and for the password of an `http` proxy the SDK can see. A client that keeps cookies MUST ignore `Set-Cookie` there, since anyone on the path can add it. Other headers of the application are sent as they are and are readable.
- A profile or a transfer credential MAY name such a URL, since neither holds the mode. The check is made when the client is built and again for every request.
- A server that is itself reachable over plain HTTP from other hosts SHOULD use `required`. `jack gateway` MUST refuse a non-loopback `listen` address in any other mode, and there limits the connections and calls of one source address.
- A redirect is refused as everywhere, and an `https` URL never falls back to `http`.

An observer of such a connection sees what section 1 lists as visible, which TLS would have hidden: target, status, `kid`, times, sizes, other headers, and the name and public key of an enrollment. An attacker on the path can block or delay messages, but cannot read or change the content or stand in for the server. Webhooks ([06](../06-webhooks.md)) are a separate channel and stay on `https`.

## 6. Processing order and errors

Server, for a body that starts with `JKE1`, when the mode is not `off`:

1. 01 steps 1-8, over the envelope as received. The nonce is consumed.
2. The method is `POST` and the envelope has its minimum length (4.2), otherwise `400 invalid_request`.
3. The session exists, has not expired and belongs to the authenticated `kid`, otherwise `409 encryption_session_unknown`. The three cases are not distinguished.
4. Decryption and the plaintext format of 4.1, otherwise `400 decryption_failed`.
5. The decrypted body continues with 02 section 2. The body limit applies to the envelope and to the plaintext.

A client applies its limit for answers to the decrypted body and lets the envelope exceed it by its fixed parts and the largest `H` (36 + 4 + 16384 bytes).

All these refusals are signed. Those of steps 1-4 are plain JSON, because no session is established; every later signed response MUST be encrypted, errors included. An unsigned answer (01 section 5) carries fixed text only and stays plain: the client trusts nothing in it.

| Status | `code` | Client reaction |
|---|---|---|
| 403 | `encryption_required` | Error to the caller. An `optional` client forgets a remembered "not supported", so its next request opens a session. |
| 409 | `encryption_session_unknown` | The request was not executed: open a new session and resend it once, encrypted and signed anew. Only the plain refusal counts; the same code inside an envelope is an answer of the application. |
| 400 | `decryption_failed` | Error, no resend. |
| 429 | `session_limit_exceeded` | Error, no resend. |

Client, for the answer to an encrypted request: verify the signature, then decrypt, then parse. A plain answer is acceptable only when it is an empty body or one of these refusals: `400 invalid_request`, `400 decryption_failed`, `409 encryption_session_unknown`, and from the durable nonce admission of step 1 `503` with `durability_unavailable`, `state_changed`, `capacity_exhausted` or `clock_unsafe`. Client-side codes, never sent over HTTP:

| `code` | Meaning |
|---|---|
| `encryption_unavailable` | The server verifiably does not support `enc1`, and the client may not send in the clear. |
| `encryption_required` | Refused locally, nothing was sent: the request may not go out in the clear and cannot be encrypted (another method than `POST`, answered as in 5.4, headers that `H` cannot carry, or a credential header of 5.5). |
| `encryption_plaintext_response` | A verified answer that had to be encrypted is not. |
| `encryption_bad_response` | A response or frame does not decrypt or violates 4.1 or 4.4, or the verified answer to `jack.session.open` is not usable. |

*Informative* — with volatile nonces a restarted server cannot tell a replayed envelope from a new one. An attacker who withholds an answer and replays the request after a restart, inside the time window, can therefore cause a resend of a request that was executed. Plain requests have the same limit; durable nonces remove it.

Errors and logs MUST NOT contain keys, plaintext or the shared secret.

## 7. SDK and CLI surface

- Go, Rust and TypeScript: one setting `off` / `optional` / `required` on the client and on the server. Sessions are opened and renewed inside the SDK. The wrapped handler receives the decrypted request, the usual verified identity, and a read-only flag telling whether the request was encrypted.
- CLI: `gateway` has the server setting, `bridge` and the management commands the client setting.
- Native tools, administration and key rotation work inside a session without changes.

## 8. Security notes (informative)

- A stolen signing key lets an attacker impersonate its owner in new sessions. It does not decrypt earlier sessions whose keys were erased.
- Memory of a live server or client contains the session keys. A session lasts at most one hour to limit this; a runtime with garbage collection cannot guarantee erasure.
- Without TLS (section 5.5) `enc1` is the only protection of the content, and nothing hides the metadata. Use TLS, a VPN or an onion service where the metadata matters.
- Sizes are not padded. Where the size of a message is itself sensitive, the application has to pad.
- X25519 does not resist a future quantum computer: recorded traffic could be decrypted then.
- The construction uses standard parts, but the combination is our own and needs independent cryptographic review.

## 9. Acceptance

1. Shared vectors in `spec/fixtures/candidate/`, generated by an independent reference model and run by all three SDKs: key derivation, both envelopes, stream frames, and the negative cases below.
2. Mode matrix of 5.1 for every client and server pair of Go, Rust and TypeScript (3x3x9), buffered and streamed.
3. Negative cases, each with its exact code: a changed byte in every envelope field; another method, target, status, `sid` or `kid`; a replayed envelope; a response or frame moved to another request; an all-zero X25519 result; an expired session and a server restart; outer `Mcp-*` headers that contradict `H`.
4. Downgrade cases: an unsigned refusal, a dropped connection and a wrongly signed refusal never cause a plain request. The test server records received bytes and proves that a `required` client sent none.
5. Exactly one resend after `encryption_session_unknown`, and exactly one execution by the handler.
6. A capture between client and server contains no marker string from the bodies, tool names or arguments.
7. Unchanged results of all existing v1, modern, stream and rotation vectors in every mode where they apply.
8. Plain HTTP (5.5): a client of each SDK works against each server on a non-loopback address without a certificate; with `off` and `optional`, with a wrong server key and with a credential header the recorded traffic holds no MCP content, and in the first, second and fourth case no byte at all.
9. Fuzzing of the envelope and plaintext parsers in all three languages.
