# Windows SDK audit

Status: audit result and work plan, 2026-11-29. Owner decision: the repository ships SDKs, not binaries, and every part of the client and the server in Go, Rust and TypeScript must work on Windows. The `jack` CLI, its bridge and its gateway are out of this scope and keep failing closed on Windows. Private-file and stdio facts live in `windows-storage-contract.md` and `windows-stdio-contract.md`; native Windows behavior stays UNVERIFIED until native tests pass.

## 1. Method

The audit ran on a Windows 10 host (Go 1.26.0, Rust 1.97.0, Node 24): `go build`, `go vet`, `go test ./...`; `npm test` in `ts/`; `cargo test --locked --all-features` in `rust/`. Nothing was changed while auditing. `windows-latest` CI jobs exist; this audit adds what they hide: the code that is compiled out, or tests that skip, on Windows.

## 2. Results

| Run | Result |
| --- | --- |
| Go build and vet, all packages | clean |
| `go test ./...` | 58 of 59 packages ok; one load-sensitive test (`TestPortableHTTPUnknownRefreshOutcome`) failed once and passed 30 of 30 alone, its mechanism is a test that tied the outcome to a 300 ms clock; fixed separately |
| `npm test` | 731 tests: 620 pass, 0 fail, 111 skipped (all skips are the Linux-only parts below) |
| `cargo test --all-features` | 15 test binaries: 972 pass, 0 fail, 1 ignored; the Linux-gated modules are not compiled, so no failure shows |

A green run therefore proves the portable core only. The gaps are parts that do not exist on Windows.

## 3. Parts by language

Legend: works = built and tested on Windows; absent = compiled out or refused by design on Windows.

| Part | Go | Rust | TypeScript |
| --- | --- | --- | --- |
| Core: signing, verification, auth header, signed streams, webhooks, modern profile, HTTP client | works | works | works |
| In-memory nonce store and registry state | works | works | works |
| Registry state file (`FileState`) | portable code, no private permissions requested (not audited in detail) | works; no explicit permissions or ACL on non-Unix (`state_file.rs`, `cfg(not(unix))`) | works as portable code (not audited in detail) |
| Durable nonce store (restart replay protection) | absent: `durable` private-file layer is a stub returning `ErrUnsupported` off Linux | absent: `server::durable` is `cfg(target_os = "linux")` | absent: platform checks, `O_DIRECTORY` and `O_NOFOLLOW` flags |
| Rotation, server side (provider, store, `jack.server.key` tool) | absent: `server/rotation`, `durable/internal/rotationstore` are Linux-tagged | absent: `rotation::server_side` is Linux-gated | absent: tests skipped, store depends on the private-file layer |
| Rotation, client side (trust store, controller, HTTP) | partly: portable `ClientTrustState` interface and portable HTTP path work; the file reference store is Linux-only | absent: `trust_client` and `trust_store` are Linux-gated, so there is no controller on Windows | absent: `rotation/trust-store/file.ts` refuses unless `process.platform` is `linux`; rotation HTTP tests skipped |
| Shared test vectors for these parts | Linux-tagged tests | Linux-gated tests | skipped (111 tests) |

Why Linux-only: the shared private-file layer uses Unix ownership (`uid`, `Stat_t`), `O_NOFOLLOW`, directory `fsync`, `statfs` and, in Rust, `rustix`. Windows needs the Windows equivalents described in the storage contract: owner-only protected DACL set at creation, handle-based verification, reparse-point refusal, exclusive owner, atomic replace with flush.

## 4. Plan

Each language gets the same private-file layer, then the stores that sit on it. The shared durable and rotation vectors then run on Windows too.

1. Go: Windows implementation of `durable/internal/ownedfile` with `golang.org/x/sys/windows` (already in `go.sum` as an indirect requirement of bbolt; it becomes direct), then enable `durable`, `rotationstore`, `server/rotation` and the client reference trust store, and un-tag the tests.
2. Rust: Windows private-file layer, then `server::durable` and `rotation` for Windows, then `FileState` permissions. Needs a decision on how to reach the Windows security API (section 5).
3. TypeScript: Windows private-file layer, then the durable store and the rotation stores. Needs a decision on how to set and verify DACLs from Node (section 5).
4. CI: the `windows-latest` jobs run the un-skipped tests and the new Windows-specific tests (SDDL of created files, junction and symlink refusal, hard links, exclusive owner, crash and replace semantics).
5. Documentation: the platform table in `docs/operations.md` and the Windows paragraphs change only when a part passes its native tests.

## 5. Decisions needed from the owner

1. Rust access to the Windows security API: (a) the `windows-sys` crate, narrow features, new dependency; (b) hand-written `extern "system"` declarations, no dependency but `unsafe` code to keep correct; (c) spawning `icacls`, no dependency and no `unsafe`, but no handle-based checks. Recommendation: (a).
2. TypeScript DACL handling, Node has no ACL API: (a) a private directory created once with `icacls` (inheritance removed, owner-only), new files inherit it, verification by saving the descriptor with `icacls /save` and parsing the locale-independent SDDL; (b) a native addon, a dependency and a compiled binary. Recommendation: (a).
3. Go: promote `golang.org/x/sys` from indirect to direct. No new module is added. Recommendation: yes.
