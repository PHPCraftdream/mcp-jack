# mcp-jack specification

**Status: v0.1. For the v0.1.x line the durable-nonce and server-key-rotation profile is normative and frozen on the wire: no wire changes within 0.1.x, with one amendment accepted by the repository owner on 2026-12-22, before any release: enrollment proves the invite instead of sending it ([03-user-management.md](03-user-management.md) section 3.2) (see [candidate/README.md](candidate/README.md) and [../docs/protocol-transition.md](../docs/protocol-transition.md)).** Frozen by the owner on 2026-11-16 at commit `c8ea1a0b37e68ab6dcdfb19fd0e427668cf1f343`; no human or third-party audit (AI source reviews only, see [../docs/independent-review.md](../docs/independent-review.md)); not released. This main copy describes the existing HTTP request/response protocol, SDK behavior and current top-level fixtures. The earlier scope reduction of 2026-11-08 is reflected in the normative text and current generator/reference verifier. Checked-in files do not prove that tests or CI were run. This file does not establish broader Task57 acceptance, SDK support or release completion.

Selected D2/D3 owner directions and separately maintained candidate details are documented in [`candidate/README.md`](candidate/README.md), [`candidate/durable-nonces.md`](candidate/durable-nonces.md), [`candidate/server-key-rotation.md`](candidate/server-key-rotation.md), and [`../docs/protocol-transition.md`](../docs/protocol-transition.md). The candidate documents are normative for the explicitly selected v0.1.x durable-nonce/server-key-rotation profile; that profile is wire-frozen for the whole 0.1.x line. Existing `mcp-jack/v1` bytes and domains are unchanged. Publication, version, and release decisions remain separate ([`../docs/versioning.md`](../docs/versioning.md)).

## Layout

| Path | Content |
|---|---|
| [01-authentication.md](01-authentication.md) | Current authentication: signatures and in-memory replay checks |
| [02-authorization.md](02-authorization.md) | Current registry, admin flag, dispatch and identity hand-off |
| [03-user-management.md](03-user-management.md) | Current native user/invite tools, user-key rotation and state file |
| [04-modern-profile.md](04-modern-profile.md) | Modern profile (MCP 2026-07-28): era decision, header rules, client rules; draft for the 0.1.0 line, `mcp-jack/v1` bytes unchanged |
| [05-signed-streams.md](05-signed-streams.md) | Signed event streams `s1` (opt-in, new identifiers); draft for the 0.1.0 line |
| [06-webhooks.md](06-webhooks.md) | MCP Events webhook delivery over Jack (Standard Webhooks plus `w1`, SSRF rules, Server Card keys); draft for the 0.1.0 line |
| [07-commands.md](07-commands.md) | Management commands: one identical command set in the three SDKs; no wire change; draft for the 0.1.0 line |
| [modern-pins.md](modern-pins.md) | Upstream revisions the modern-profile specs were written against |
| `fixtures/modern/`, `tests/modern/` | Generated modern-profile vectors and case index (`tools/modern/gen-modern.mjs`, `spec fixtures` workflow); not part of the v0.1 top-level set |
| `tools/modern/` | Modern-profile generators, independent reference implementations and self-tests |
| `fixtures/` top level | The current v0.1 vector set plus four hand-maintained SDK tables |
| `fixtures/candidate/` | Task57 candidate source-preparation outputs; not current-v0.1 inputs |
| `tests/` top level | Current v0.1 runner contract and current top-level `CASES.md` |
| `tests/candidate/` | Separate candidate runner and candidate generated-index route |
| `tools/` top level | Established current generator and reference verifier |
| `tools/candidate/` | Independent candidate generator/checker and preparation machinery |

## Conventions

- Test vectors define the behavior they cover. Passing current top-level v0.1 cases is a conformance criterion, not evidence a runner was executed.
- **Current normative vector boundary:** exactly the nine generated files directly under top-level `fixtures/` form the current v0.1 protocol-vector set. The four hand-maintained top-level SDK tables are not protocol vectors; `fixtures/README.md` documents their scope/composition. Fixture keys are test-only.
- **Candidate fixture boundary:** nested `fixtures/candidate/` is a separately routed input for the normative v0.1.x candidate profile. It is not a top-level v0.1 loader/conformance input; its generated fixture outputs remain a separately routed set, and stated expected values are declarations, not generated cryptographic proof.
- **Current/candidate case-index boundary:** top-level `tests/CASES.md` indexes current v0.1 cases only. Candidate runner tests and generated case index route separately through `tests/candidate/`; candidate results do not extend current conformance.
- **Current/candidate tooling boundary:** top-level `tools/gen-fixtures.mjs`/`tools/reference-verifier.mjs` cover current vectors. The independent `tools/candidate/` generator/checker and `.github/workflows/spec-fixtures.yml` entrypoint prepare candidate expectations only; they do not change or validate the current top-level set.

The commands below are maintainer examples for current top-level vectors only; they do not run candidate generation/checking/testing.

```text
node spec/tools/gen-fixtures.mjs          # regenerate current top-level vectors
node spec/tools/gen-fixtures.mjs --check  # check current top-level vectors
```

## Decisions in this draft

| # | Decision | Why |
|---|---|---|
| D1 | mcp-jack is a **transport wrapper** around unmodified MCP over HTTP: JSON-RPC bodies pass through untouched, with protection around them. The repository also contains a Go CLI gateway and stdio bridge; their presence does not establish broad MCP interoperability. WebSocket is not a protocol transport in v0.1. | The bounded executable profile is not general MCP conformance. |
| D2 | Ed25519 only, one protocol version, no negotiation. | Avoid downgrade surface and preserve consistent behavior. |
| D3 | A small custom signing format over raw bytes rather than RFC 9421 HTTP Message Signatures. | Newline-joined bytes are straightforward to reproduce and fixture-test across languages; the trade-off is a custom, nonstandard format. |
| D4 | Per-request signature with a nonce check, no session. Nonce admission is pluggable: deployments default to a volatile in-memory store and may select the durable profile (durable authenticated reservation before authorization/state mutation/dispatch; unknown write outcome fails closed, never retried), which is normative for v0.1.x. | Durable admission gives restart protection while keeping the v0.1.x wire unchanged. |
| D5 | TLS provides confidentiality; signatures provide authentication, integrity, replay protection and an audit identity. | Signatures do not provide confidentiality. The opt-in profile [candidate/session-encryption.md](candidate/session-encryption.md) adds encryption inside TLS and replaces neither. |
| D6 | No policy engine. Ordinary authenticated MCP passes through; consumers decide application authorization using verified `{kid, name, admin}` identity. `admin` gates only native administration tools. | Application authorization belongs to the protected service. |
| D7 | The `jack.` tool prefix is reserved for protocol-native tools handled by the protocol layer. | Native calls do not reach the wrapped handler. |
| D8 | No service-management profile. | Services define their own tools and access rules. |
| D9 | User administration and **user-key** rotation use native `jack.*` tools; the server receives public user keys only. | This is distinct from future server response-key rotation. |
| D10 | Enrollment is the exception to unknown-key rejection: a new key signs proof of possession and proves a single-use invite with a key derived from its code. | The first message a new client can verify is the answer to the enrollment, so the request must be useless to a wrong listener. |
| D11 | One strict boolean `admin` per user, default false; protocol admin privilege gates native administration. | Keep protocol privilege simple and auditable. |
| D12 | Strict Ed25519 public-key admission and signature scalar rule (`S < L`). | Preserve the normative cryptographic contract; do not weaken it. |
| D13 | A request body in which any JSON object has two members with the same name (compared after unescaping) is not acceptable: `400 invalid_request` after authentication, with the nonce consumed. | JSON libraries disagree on duplicates, so last-wins would let the bytes the signature covers mean different things to the verifier and to the wrapped server. |
| D14 | Server SDK hands a read-only verified identity snapshot to wrapped handlers. | Consumers can apply their own authorization. |

## Open questions and separately selected future directions

- **Q1.** ~~Streaming responses and an encrypted session channel~~ — closed: signed streams are [05-signed-streams.md](05-signed-streams.md), encrypted sessions [candidate/session-encryption.md](candidate/session-encryption.md).
- **Q2.** ~~Delegation~~ — closed: no delegation or `kind` protocol feature.
- **Q3.** **Server response-key rotation is implemented and normative for v0.1.x** ([`candidate/server-key-rotation.md`](candidate/server-key-rotation.md); Go is the reference implementation). Owner semantics as recorded: arbitrary many pending announcements, no one-pending rule or cooldown; OLD remains in use until NEW takes over 48 hours after announcement (A = P + 172800), with a strict cutoff at successor activation and explicit single-page client refresh. The owner example is K1 announced Monday 10, K2 announced Monday 11: K1 remains usable until Wednesday 11 when K2 takes over.
- **Q4.** ~~Registry/policy distribution~~ — closed.
- **Q5.** Multi-instance/cluster nonce sharing remains deferred (one store owner per deployment). The durable reservation profile is implemented and normative for v0.1.x ([`candidate/durable-nonces.md`](candidate/durable-nonces.md)): durable authenticated reservation before native authorization/state mutation/dispatch, unknown write outcome failing closed, no automatic retry; no timestamp-startup floor is selected.
- **Q6.** Initial audience and server-key trust remain out of band. Rotation does not replace the initial independent pin.
- **Q7.** ~~RFC 9421 replacement~~ — closed; current signing format remains.
- **Q8.** ~~Protocol human-approval flow~~ — closed; not a protocol/SDK feature.
- **Q9.** ~~License~~ — MIT OR Apache-2.0; see repository license and contribution files.
- **Q10.** ~~Policy matching~~ — closed; ordinary MCP authorization belongs to SDK consumers.

The top-level generated v0.1 vectors remain the authentication/authorization baseline; nested candidate fixtures, tooling, runner/index and workflow stay separately routed and do not extend top-level conformance. The wire is frozen for the whole 0.1.x line, with the 2026-12-22 enrollment amendment made before the first release: any future wire change requires a new wire identifier and a separate migration/rejection contract. This file makes no independent-audit or release claim; publication and release decisions remain governed by [`../docs/versioning.md`](../docs/versioning.md).
