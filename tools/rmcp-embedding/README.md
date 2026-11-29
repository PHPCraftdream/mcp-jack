# rmcp embedding fixture

How to put `JackLayer` in front of an `rmcp` `StreamableHttpService` in one process, over TCP.

- Read `src/lib.rs`: `build_service` composes the rmcp service (two tools, `read_note` for any verified caller, `set_note` for admins only, identity from `VerifiedIdentity` in the request parts) with `HandlerBuilder`/`VerifierBuilder`.
- `examples/server.rs` serves it on a loopback port; `tests/embedding.rs` drives it with the Rust client over real TCP (signed call, unsigned refusal, non-admin refusal, replay, signed 501 for event streams, 405 for GET).
- Limits: legacy MCP 2025-11-25, stateless JSON responses, no sessions, no SSE delivery, no cancellation, no modern profile. Keys in the fixture are TEST ONLY.
- Isolated crate with its own `Cargo.lock`; CI job `mcp-rmcp-embedding` runs `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`.
