# rmcp embedding fixture

How to put `JackLayer` in front of an `rmcp` `StreamableHttpService` in one process, over TCP.

- Read `src/lib.rs`: `build_service` composes the rmcp service (two tools, `read_note` for any verified caller, `set_note` for admins only, identity from `VerifiedIdentity` in the request parts) with `HandlerBuilder`/`VerifierBuilder`.
- `examples/server.rs` serves it on a loopback port; `tests/embedding.rs` drives it with the Rust client over real TCP (signed call, unsigned refusal, non-admin refusal, replay, signed 501 for event streams, 405 for GET).
- Limits: legacy MCP 2025-11-25, stateless JSON responses, no sessions, no SSE delivery, no cancellation, no modern profile. Keys in `build_service` are TEST ONLY.

## A server that survives a restart (Linux and Windows)

`build_service` keeps users and nonces in memory, so a restart forgets both. `src/durable_server.rs` (`build_durable_service`) wires the pieces a real server needs and `examples/durable_server.rs` runs them:

- `server.seed`: 32 random bytes made out of band (`openssl rand -out <dir>/server.seed 32`), read with `std::fs::read` and `ServerSigningKey::from_seed`. The SDK has no key generator for a file; clients pin the public key.
- `state.json`: `FileState`, the user and invite registry. When it holds no user and no unexpired invite, `bootstrap_admin` issues the first administrator's invite. The code exists nowhere else: the example prints it once. If it is lost, restart after it expires (10 minutes) to get a new one.
- `nonces.db`: the durable nonce store (`SharedDurableNonceStore`), `initialize_unused` on the first start and `open` after, given to the verifier with `with_durable_nonces`. A replayed request is refused after a restart.
- Graceful stop calls `DurableHandle::close`. A process killed without it leaves the nonce store dirty and the next start fails with `RecoveryRequired`; recovery is an operator step (`docs/operations.md`, "Durable nonce store across SDKs").
- The audience is the deployment identity and the store is bound to it: keep it identical across restarts, whatever port is bound.
- Protecting the data directory is the operator's job. Linux: private 0700 directory owned by the server user. Windows: the SDK checks nothing; run under a dedicated user and restrict the directory.
- Before exposing it to a network, put a connection and request-rate limit in front of the service (tower `ConcurrencyLimitLayer` and `RateLimitLayer`). `JackLayer` verifies every signature, which costs CPU, and does not limit unauthenticated traffic.

`tests/restart.rs` stops and restarts the server on one directory: the enrolled user is still known, no second bootstrap invite is issued, and the captured signed request is refused with `replayed_nonce`. A control test shows the in-memory server accepting the same replay after a restart.
- Isolated crate with its own `Cargo.lock`; CI job `mcp-rmcp-embedding` runs `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`.
