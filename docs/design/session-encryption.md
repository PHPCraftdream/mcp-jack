# Session encryption: common SDK contract

The protocol is [spec/candidate/session-encryption.md](../../spec/candidate/session-encryption.md) (`enc1`); when this file and the spec disagree, the spec wins. This file fixes what the three SDKs must have in common beyond the wire. Shared vectors: `spec/fixtures/candidate/session-encryption-vectors.json`.

## Primitives

| | X25519 | HKDF-SHA-256 | ChaCha20-Poly1305 |
|---|---|---|---|
| Go | `crypto/ecdh` | `crypto/hkdf` | `golang.org/x/crypto/chacha20poly1305` (new) |
| Rust | `curve25519-dalek` | `hmac` + `sha2` | `chacha20poly1305` (new) |
| TypeScript | `node:crypto` | `node:crypto` | `node:crypto` |

No other new dependency. The codec (key schedule, envelopes, plaintext format, frames) is one internal module per SDK, used by its client and its server and tested on the shared vectors without HTTP. Randomness is injected into the codec by the caller, never through a public option.

## Public surface

| | Go | Rust | TypeScript |
|---|---|---|---|
| Mode | `EncryptionOff`, `EncryptionOptional`, `EncryptionRequired` | `Encryption::{Off, Optional, Required}` | `"off"`, `"optional"`, `"required"` |
| Client | field `Encryption` of the client config and of the signing transport | the matching builder or config member | option `encryption` |
| Server | field `Encryption` of the handler config, plus session limits | the matching builder or config member | option `encryption`, plus session limits |
| Handler | accessor telling that the request was encrypted, next to the identity accessor | same | same |

The zero value is off, and an unknown mode is a construction error. Session limits: lifetime (1..3600 s, default 3600), sessions per user (default 8), sessions in total (default 4096). Errors use the codes of section 6 of the spec.

## Client rules

1. Encryption sits in the signing transport, the layer official MCP clients are plugged into, so every caller gets it: the RPC client, streams, rotation, the bridge and the commands.
2. A session belongs to one signer `kid`, `aud` and endpoint. A per-request signer never uses a session of another key. Concurrent first requests share one opening.
3. The two exempt calls of section 5.3 are recognised from the body the SDK is about to sign, not from a caller's hint, and only when it holds exactly their own arguments.
4. With `required`, a refused request causes no signature by the caller's key and no network activity, apart from the opening of a session.
5. The mode `optional` remembers a verified "not supported" for the session lifetime of 3600 s, then asks again.
6. A cancelled caller does not break an opening other callers wait for.
7. `http` to a non-loopback host needs the mode `required` (section 5.5 of the spec). The check runs before any signature, when the client is built and again for every request. Rust's `Client::from_profile` and the rotation clients of Go and Rust get their mode after construction, so there only the request check applies. In Rust `SigningTransport` alone is a client without encryption and refuses such a host; `HttpTransport`, which does not know the mode, passes only an envelope or an exempt call.

## Server rules

1. The envelope is authenticated once. The decrypted body continues with the same authenticated result: no second nonce, no second signature check, one audit event per native call as before.
2. In mode `off`, behaviour is byte-identical to a server without this feature, including the answer to `jack.session.open` and to a body starting with `JKE1`.
3. A response is encrypted after its final status and body are known and immediately before it is signed. No path answers an opened envelope in the clear: `reject`, native results, era refusals, `501`, `502`, `429` and internal errors included.
4. With the durable nonce profile and with key rotation the signing gates see the encrypted body, that is, the bytes that are signed. The request to a rotating key provider also carries the plaintext, because the provider checks the `jack.server.key` page.
5. The session table is checked against the server's monotone effective time, so a clock step back does not revive a session.
6. Removing or rotating a user key makes its sessions unusable at once, because the request no longer authenticates. Its table entries may wait for expiry, because the limit is counted per registry name and not per key.

## Configuration of the services

The client configuration has the member `encryption` (spec 07 section 5). The Go gateway configuration has the member `encryption` with the same three values; it is optional and `off` by default, and any other value is a configuration error.

## Tests every SDK needs

1. All shared vectors.
2. Client against server inside the SDK, over real sockets where the SDK has them: every pair of modes; POST with JSON answer, native tool, notification with 202, error answers, streams, legacy and modern era.
3. The negative, downgrade, resend and capture cases 3-6 of section 9 of the spec. "Nothing was sent" is proven by a recording server or transport.
4. Session life: expiry, limits, eviction, renewal, server restart, concurrent opening, a cancelled opener.
5. Mode `off` leaves every existing test unchanged.
6. Fuzz targets for the envelope and the plaintext parser, added to the existing campaigns.
