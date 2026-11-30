# rmcp embedding fixture

How to put `JackLayer` in front of an `rmcp` `StreamableHttpService` in one process, over TCP.

- Read `src/lib.rs`: `build_service` composes the rmcp service (two tools, `read_note` for any verified caller, `set_note` for admins only, identity from `VerifiedIdentity` in the request parts) with `HandlerBuilder`/`VerifierBuilder`.
- `examples/server.rs` serves it on a loopback port; `tests/embedding.rs` drives it with the Rust client over real TCP (signed call, unsigned refusal, non-admin refusal, replay, signed 501 for event streams, 405 for GET).
- Limits: legacy MCP 2025-11-25, stateless JSON responses, no sessions, no SSE delivery, no cancellation, no modern profile. Keys in `build_service` are TEST ONLY.

## A server that survives a restart

`build_service` keeps users and nonces in memory, so a restart forgets both. `src/durable_server.rs` wires the pieces a real server needs and `examples/durable_server.rs` runs them as three commands kept apart on purpose:

- `durable_server init <dir> <audience>`, once for a new deployment: creates the nonce store (`initialize_unused`), then issues the first administrator's invite with `bootstrap_admin`. It refuses a directory that already holds state. The invite code exists nowhere else and is printed once to the terminal that ran the command; do not capture that output in a service log.
- `durable_server invite <dir>`: issues a new first invite when the earlier one was lost or expired and nobody is enrolled yet; refuses otherwise.
- `durable_server serve <dir> <audience> [bind]`, every start: never creates state and never prints a code. It refuses an incomplete directory (a missing `state.json` or `nonces.db`), so a lost file is reported instead of being mistaken for a first deployment, which would drop replay history or reopen administrator enrollment. It appends native tool events (enroll, rotate, `jack.admin.*`) to `audit.jsonl`: no bodies, codes or keys.

Files in `<dir>`:

- `server.seed`: exactly 32 random bytes made out of band (`openssl rand -out <dir>/server.seed 32`, mode 0600 on Unix; the example refuses anything else). The SDK has no key generator for a file; clients pin the public key.
- `state.json`: `FileState`, the user and invite registry.
- `nonces.db`: the durable nonce store (`SharedDurableNonceStore`), given to the verifier with `with_durable_nonces`. A replayed request is refused after a restart.

Operating notes:

- The audience is the deployment identity and the store is bound to it: pass it explicitly (for example `https://jack.example.org/mcp`), independent of the address that is bound, and keep it identical across restarts. The Host header allowed by the rmcp service is the audience's authority.
- Ctrl-C or SIGTERM stops `serve` cleanly: `DurableHandle::close` refuses new admissions, waits for running ones and writes the clean marker. A process killed without it leaves the nonce store dirty; the next start then fails (`RecoveryRequired`, or `Unavailable` while the owner marker is still present) until an operator recovers it (`docs/operations.md`, "Durable nonce store across SDKs").
- Protecting the data directory is the operator's job. Linux: private 0700 directory owned by the server user. Windows: the SDK does not check who can access the directory; run under a dedicated user and restrict the directory. Portable profile (macOS and every other target, per `docs/design/portable-file-profile.md`): the SDK does not check who can access the directory either; protecting the directory is the operator's responsibility. The example itself has no platform gate.
- Before exposing it to a network, put a connection and request-rate limit in front of the service (tower `ConcurrencyLimitLayer` and `RateLimitLayer`). `JackLayer` verifies every signature, which costs CPU, and does not limit unauthenticated traffic.

`tests/restart.rs`: `init`, serve, enroll with the invite, stop, serve again on the same directory: the enrolled user is still known, no second first-administrator invite can be issued, and the captured signed request is refused with `replayed_nonce`. Further tests: serving refuses a directory missing `nonces.db` or `state.json` and creates nothing; `init` refuses existing state and a seed that is not 32 bytes; a first invite is re-issued only after it expired. A control test shows the in-memory server accepting the same replay after a restart. The signal-driven stop of the example is not covered by a test.

- Isolated crate with its own `Cargo.lock`; CI job `mcp-rmcp-embedding` runs `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`.
