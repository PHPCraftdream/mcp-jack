#![forbid(unsafe_code)]
//! Minimal same-process rmcp + mcp-jack legacy HTTP embedding fixture.
#[cfg(any(target_os = "linux", windows))]
pub mod durable_server;

/// A cloneable tower service from hyper requests to buffered, signed responses.
pub trait JackHttpService:
    Clone
    + tower::Service<
        http::Request<hyper::body::Incoming>,
        Response = http::Response<http_body_util::Full<bytes::Bytes>>,
        Error = std::convert::Infallible,
        Future: Send,
    >
{
}
impl<T> JackHttpService for T where
    T: Clone
        + tower::Service<
            http::Request<hyper::body::Incoming>,
            Response = http::Response<http_body_util::Full<bytes::Bytes>>,
            Error = std::convert::Infallible,
            Future: Send,
        >
{
}
use rmcp::{
    handler::server::router::tool::ToolRouter, handler::server::wrapper::Parameters, model::*,
    service::RequestContext, tool, tool_handler, tool_router, ErrorData as McpError, RoleServer,
    ServerHandler,
};
use serde::Deserialize;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
#[derive(Debug, Deserialize, rmcp::schemars::JsonSchema)]
pub struct NoteArgs {
    pub text: String,
}
#[derive(Clone, Default)]
pub struct Counts {
    read: Arc<AtomicUsize>,
    change: Arc<AtomicUsize>,
}
impl Counts {
    pub fn read_calls(&self) -> usize {
        self.read.load(Ordering::SeqCst)
    }
    pub fn change_calls(&self) -> usize {
        self.change.load(Ordering::SeqCst)
    }
}
pub struct Handler {
    #[allow(dead_code)]
    router: ToolRouter<Self>,
    counts: Counts,
    note: Arc<Mutex<String>>,
}
impl Handler {
    pub fn new(counts: Counts, note: Arc<Mutex<String>>) -> Self {
        Self {
            router: Self::tool_router(),
            counts,
            note,
        }
    }
}
#[tool_router]
impl Handler {
    #[tool(description = "Read the shared note.")]
    fn read_note(&self) -> Result<CallToolResult, McpError> {
        self.counts.read.fetch_add(1, Ordering::SeqCst);
        let text = self.note.lock().expect("note mutex").clone();
        Ok(CallToolResult::structured(serde_json::json!({"text":text})))
    }
    #[tool(description = "Admin-only update of the shared note.")]
    async fn set_note(
        &self,
        Parameters(NoteArgs { text }): Parameters<NoteArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let admin = context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|p| {
                p.extensions
                    .get::<mcp_jack::server::identity::VerifiedIdentity>()
            })
            .is_some_and(|i| i.admin());
        if !admin {
            return Err(McpError::new(
                ErrorCode::INVALID_REQUEST,
                "admin identity required",
                None,
            ));
        }
        *self.note.lock().expect("note mutex") = text.clone();
        self.counts.change.fetch_add(1, Ordering::SeqCst);
        Ok(CallToolResult::structured(serde_json::json!({"text":text})))
    }
}
#[tool_handler]
impl ServerHandler for Handler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::from_build_env())
            .with_protocol_version(ProtocolVersion::V_2025_11_25)
    }
}
/// Build the shared rmcp + Jack service for one exact authority and audience.
/// TEST ONLY: deterministic signing keys; never use this fixture in deployment.
pub fn build_service(
    authority: String,
    audience: String,
    counts: Counts,
    note: Arc<Mutex<String>>,
    stateful: bool,
    now: mcp_jack::server::verify::Clock,
) -> impl Clone
       + tower::Service<
    http::Request<hyper::body::Incoming>,
    Response = http::Response<http_body_util::Full<bytes::Bytes>>,
    Error = std::convert::Infallible,
    Future: Send,
> {
    use mcp_jack::client::Signer;
    use mcp_jack::{
        server::{
            nonce::NonceStore,
            state::{MemoryState, RegistryEntry, StateStore},
            verify::VerifierBuilder,
        },
        user_key::ServerSigningKey,
    };
    const ALICE: [u8; 32] = [0x11; 32];
    const ROOT: [u8; 32] = [0x22; 32];
    const SERVER: [u8; 32] = [0x33; 32];
    let alice = mcp_jack::client::InMemorySigner::from_seed(&ALICE).expect("test identity seed");
    let root = mcp_jack::client::InMemorySigner::from_seed(&ROOT).expect("test admin seed");
    let state = Arc::new(MemoryState::new());
    let mut seed = |edit: &mut mcp_jack::server::state::StateEdit| {
        for (signer, name, admin) in [(&alice, "alice", false), (&root, "root", true)] {
            let entry: RegistryEntry = serde_json::from_value(serde_json::json!({
                "kid": signer.kid(), "public_key": mcp_jack::encoding::encode_b64url(&signer.public_key()), "name": name, "admin": admin
            })).expect("valid seeded registry entry");
            edit.put_key(entry);
        }
        Ok(())
    };
    state
        .update(&mut seed)
        .expect("seed test identity registry");
    let verifier = Arc::new(
        VerifierBuilder::new(audience, state)
            .now(now)
            .nonces(Arc::new(NonceStore::new()))
            .try_build()
            .expect("test verifier"),
    );
    assemble(
        authority,
        verifier,
        ServerSigningKey::from_bytes(&SERVER),
        counts,
        note,
        stateful,
    )
}

/// Puts `JackLayer` in front of the rmcp service for one exact authority.
fn assemble(
    authority: String,
    verifier: Arc<mcp_jack::server::verify::Verifier>,
    server_key: mcp_jack::user_key::ServerSigningKey,
    counts: Counts,
    note: Arc<Mutex<String>>,
    stateful: bool,
) -> impl JackHttpService {
    use mcp_jack::server::http::HandlerBuilder;
    use tower::Layer;
    let upstream = rmcp::transport::streamable_http_server::StreamableHttpService::new(
        move || Ok(Handler::new(counts.clone(), note.clone())),
        rmcp::transport::streamable_http_server::session::local::LocalSessionManager::default()
            .into(),
        rmcp::transport::streamable_http_server::StreamableHttpServerConfig::default()
            .with_legacy_session_mode(stateful)
            .with_json_response(true)
            .with_allowed_hosts([authority])
            .with_max_request_body_bytes(1 << 20),
    );
    HandlerBuilder::new(verifier, server_key)
        .max_body_bytes(1 << 20)
        .max_response_bytes(1 << 20)
        .build()
        .layer(upstream)
}
