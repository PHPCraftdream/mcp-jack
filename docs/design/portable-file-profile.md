# Portable file profile (macOS and every other platform)

Status: decision and design, 2026-11-30. Owner decision: the durable stores (the nonce store, the rotation server and client stores, `durable.TrustStore`) do not refuse to run on any platform; macOS is supported; the SDK implements the store logic and leaves the protection of the directory to the operator, as it already does on Windows.

## 1. Profiles

| | Linux | Windows | Portable (macOS and all others) |
| --- | --- | --- | --- |
| Who can use the directory | SDK checks: owner uid, private 0700 directory, 0600 files, safe ancestors | the operator's job (dedicated user); SDK checks nothing | the operator's job; SDK checks nothing |
| File system | allow-list ext4, XFS, Btrfs | not restricted | not restricted |
| Symbolic link as the final component | refused (`O_NOFOLLOW`) | refused where `lstat` reports one (best effort) | the same best effort |
| Path | absolute, clean | absolute, normalized | absolute, clean |
| Directory flush after a replace | yes | no (a directory cannot be opened for it) | yes where the directory can be opened and flushed, best effort; see section 3 |

Linux keeps its strict profile unchanged; lifting it is not proposed. Windows stays as described in `docs/design/windows-sdk-audit.md` section 6. The portable profile is correctness only, not privacy.

## 2. What the portable profile guarantees (the correctness contract)

1. Exclusive create never overwrites an existing file: Go `O_CREATE|O_EXCL`, Rust `OpenOptions::create_new`, TypeScript flag `wx`.
2. A replace writes a temporary file in the same directory, flushes it, and renames it over the target.
3. A single owner per store. Go: the lock `bbolt` takes on the database file (`flock` on Unix). Rust and TypeScript: an owner marker file created exclusively, as on Windows.
4. Unsafe, dirty or uncertain state fails closed with the same errors as on Linux; nothing is recovered silently.
5. Formats, recovery rules and error codes are identical on every platform.

It does not check who owns or can read the directory or its ancestors, does not check the file system type, and does not make a rename survive a power loss on a file system that does not guarantee it.

## 3. Flushing on macOS (read in source, not assumed)

On Apple systems `fsync` does not flush the drive write cache; the equivalent is `fcntl(F_FULLFSYNC)`.

1. Go: `os.File.Sync` calls `poll.FD.Fsync`, which uses `F_FULLFSYNC` on darwin and falls back to `fsync` when the file system answers `ENOTSUP` (for example SMB). Read in the Go standard library source (`internal/poll/fd_fsync_darwin.go`, `os/file_posix.go`).
2. Rust: `File::sync_all` uses `F_FULLFSYNC` on Apple targets and has no fallback, so on a file system that rejects it (for example an SMB mount) it returns an error and the store fails closed instead of opening. Read in the Rust standard library source (`library/std/src/sys/fs/unix.rs`, rustc 1.97.0).
3. TypeScript: `fs.fsync` goes to libuv, which tries `F_FULLFSYNC`, then `F_BARRIERFSYNC`, then `fsync`. Read in libuv `src/unix/fs.c` on the `v1.x` branch; Node 24 reports libuv 1.52.1, and the exact tag was not read.
4. Flushing a directory opened read-only (the directory entry of the last rename) on macOS file systems is UNVERIFIED; the macOS CI jobs exercise it, and a failure there is a finding, not something to skip.
5. Other Unix systems use plain `fsync`, whose drive-cache behavior depends on the system and the disk: UNVERIFIED.

### 3.1 Differences the documentation must state

1. On a macOS network volume that rejects `F_FULLFSYNC`, Go falls back to `fsync` and Rust refuses (fails closed). The documentation says so; it is not a reason to loosen Rust.
2. FreeBSD runs the Go and Rust tests in CI (`go test` for the root package, `durable`, `client`, `server`, `rotation` and `webhook`, and Rust `cargo test --locked --all-features`, in a FreeBSD 14.5 VM); TypeScript and every other Unix (OpenBSD, NetBSD, illumos, AIX, ...) are not run there. Portable-profile directory flush on macOS and FreeBSD remains UNVERIFIED: passing functional tests do not establish power-loss durability of the directory fsync. A system without a usable file system fails the first store operation (Go returns `ErrUnavailable`); there is no separate "unsupported" error.

## 4. Where it lives in each SDK

1. Go: `durable/internal/ownedfile/private_other.go` (build tag `(!linux && !windows) || android`) is the portable implementation: `PrivateDirectory` and `openPrivateFile` validate the path and open the file without a platform refusal, and `syncDirectory` returns `ErrUnavailable` when the directory cannot be opened, synced or closed. The stores above it run on every platform.
2. Rust: `rust/src/private_file_layer/` gets a generic layer next to `linux.rs` and `windows.rs`; the roughly 55 gates `cfg(any(target_os = "linux", windows))` on the stores, the verifier fields and the rotation exports go away; gates on `target_os = "linux"` that guard `rustix` and the privacy tests stay. No new dependency.
3. TypeScript: `ts/src/internal/platform.ts` `StorePlatform` gains `portable` and loses `unsupported`; every refusal branch for `unsupported` is removed.

## 5. Tests

1. Tests that assert "unsupported platform fails closed" are deleted or rewritten: Go `durable/tests/platform/*_other_test.go`, three TypeScript tests, the Rust equivalents.
2. Linux privacy tests (owner, mode, ancestors, `O_NOFOLLOW`, file system allow-list, FIFO fixtures) stay Linux-only. Test preparation that is Linux-specific (private 0700 directories, read-only directory faults, `PermissionsExt`) is kept in those tests and not replaced by a shared "portable" setup.
3. Behavior tests and the shared vectors run on macOS in CI. A test that cannot run on a host skips with an explicit reason; none passes vacuously.
4. Linux-gated code cannot be compiled on the Windows development host; the Ubuntu and macOS CI jobs judge it.

## 6. Not decided here

1. Whether the CLI, bridge and gateway follow: they stay as they are (out of scope, failing closed on Windows).
2. Hardening for the portable profile (owner and mode checks on macOS) is not proposed. It can be added later as a separate layer without changing store formats if a consumer asks for it.
