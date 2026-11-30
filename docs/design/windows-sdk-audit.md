# Windows SDK audit

Status: audit result, work plan and outcome (section 6), 2026-11-29 to 2026-11-30. Owner decision: the repository ships SDKs, not binaries, and every part of the client and the server in Go, Rust and TypeScript must work on Windows. The `jack` CLI, its bridge and its gateway are out of this scope and keep failing closed on Windows. Second owner decision: the SDK does not enforce file privacy on Windows; whoever runs the server runs it under a dedicated user, in a directory only that user can use. `windows-storage-contract.md` (owner-only DACLs, by-handle checks) and `windows-stdio-contract.md` (bridge stdio) are superseded by that decision and kept as background only; native Windows behavior stays UNVERIFIED until native tests pass. The portable profile (macOS and every other target) introduced after this audit is specified separately in `docs/design/portable-file-profile.md`; Windows stays as described in section 6 below.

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

Windows gets the same correctness as Linux, not the same privacy enforcement. The Linux layer does two jobs: it makes the stores correct (exclusive create, atomic durable replace, a single owner per store) and it enforces privacy (owner, mode, ancestors, no symlinks). Windows gets the first job only. Each language writes its Windows file layer with its standard library first; the stores then run on it and the shared durable and rotation vectors run on Windows too.

1. Go: Windows file layer in `durable/internal/ownedfile`: absolute clean paths, `CREATE_NEW` exclusive create, same-directory temporary file with `File.Sync` and a replace that is atomic (the primitive and its guarantee are stated in the code), a single-owner rule through an exclusive share mode or `LockFileEx`, a best-effort refusal of a symbolic final component. `golang.org/x/sys/windows` only if the standard library lacks a primitive. Then enable `durable`, `rotationstore`, `server/rotation` and the client reference trust store, and un-tag their tests.
2. Rust: the same layer with `std` only (`OpenOptionsExt::share_mode` for the single owner, `File::sync_all`, `std::fs::rename`), then `server::durable` and `rotation` (server side, trust store, controller) for Windows. The Linux-only `rustix` calls move behind a platform module. `FileState` is unchanged: its new files inherit the directory ACL, which is documented.
3. TypeScript: the same layer with Node `fs` only: on `win32` the `O_NOFOLLOW` and `O_DIRECTORY` flags are not used, exclusive create is `wx`, replace is a same-directory `rename` after `fsync`, directory `fsync` is skipped (Windows cannot open a directory for it) and the weaker durability is stated. Then the durable store and the rotation stores, and the 111 skipped tests.
4. CI: the `windows-latest` jobs run the un-skipped tests and the new Windows tests (exclusive create, atomic replace, single owner, path validation).
5. Documentation: the platform table in `docs/operations.md` and the Windows paragraphs change only when a part passes its native tests, and they say plainly that on Windows the SDK does not check who can read or write the store directory.

## 5. Decisions

1. Privacy is not enforced on Windows (owner, 2026-11-29): operators run the server under a dedicated user and in a directory only that user can use. The documentation states this; the SDK cannot notice a directory open to everyone.
2. No new dependency in any language. The questions about `windows-sys`, hand-written FFI, `icacls` and a native addon are closed.
3. Hardening can be added later as a separate layer without changing store formats, if a consumer asks for it.
4. Durability differs from Linux where Windows has no directory flush; each language states what its replace guarantees.

## 6. Outcome

The plan was carried out (2026-11-30). Sections 2 and 3 describe the state before the work; this section describes the state after it.

| Run on the Windows host | Before | After |
| --- | --- | --- |
| `go test ./...` | 58 of 59 packages ok, one load-sensitive failure | all packages ok |
| `npm test` | 620 pass, 111 skipped | 745 pass, 4 skipped |
| `cargo test --locked --all-features` | 972 pass | 1119 pass |

The `windows-latest` jobs of the Go, Rust and TypeScript CI matrices run the same tests; every pull request that carried the work merged only with all checks green.

| Part | Go | Rust | TypeScript |
| --- | --- | --- | --- |
| Durable nonce store (restart replay protection) | works | works | works |
| Rotation, server side (provider, store, `jack.server.key` tool) | works | works | works |
| Rotation, client side (trust store, controller, HTTP) | works | works | works |
| Shared vectors for these parts | run on Windows | run on Windows | run on Windows |

What stays Linux-only on purpose: the tests of the privacy rules (owner, mode bits, ancestors, `O_NOFOLLOW`, filesystem allow-list) and the Linux fault injection (read-only directories, FIFO fixtures). The `jack` CLI, bridge and gateway still fail closed on Windows.

The 4 TypeScript skips, as read from the skip conditions: three tests of the unsupported-platform refusal (they run only where the platform stays unsupported, such as macOS) and the test of the final-component symlink refusal, which skips when the host cannot create a symlink (Developer Mode or the symlink privilege is missing). The Go symlink tests skip for the same reason. The two Rust symlink tests on Windows skip with an explicit message on that host condition (os error 1314). The Windows CI job sets `JACK_REQUIRE_SYMLINKS=1`, so on the runner a missing privilege fails the test instead, and a green run proves the link was created and the checks ran.

Behavior that differs from Linux and is documented in `docs/operations.md`:

1. The SDK does not check or set who can read or write the store directory; the operator runs the server under a dedicated user and protects the directory.
2. There is no directory flush on Windows, so the directory entry of the last rename may not survive a power loss; the file contents are flushed before the rename in all three languages.
3. Rust cannot verify the identity of the directory object on stable Rust, so a replaced parent directory is caught by the owner marker only.
4. Refusal of a symbolic-link final component is best effort: it applies where the platform reports one.
5. In Go, replacing a file while another handle to it is open failed with access denied on the host, so the Windows layer uses `MoveFileEx` with replace, and the production stores write in place through bbolt instead of replacing the file.

UNVERIFIED (no passing test or read documentation backs it):

1. Durability after a power loss on Windows: no test can cut power; only the weaker guarantee above is claimed.
2. Behavior on network shares and on filesystems other than NTFS.
3. Behavior with an antivirus or backup agent holding a handle open during a replace.
4. Refusal of junctions and other reparse points: the tests cover only symbolic links that the platform reports, and only where the host can create them.
