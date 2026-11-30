//! Same-process rmcp + Jack server whose state survives a restart: a registry file, the durable
//! nonce store and a server key read from a file. Linux and Windows only (the SDK's durable
//! store is unavailable elsewhere).
//!
//! The operator protects the data directory. Linux: private 0700, owned by the server user.
//! Windows: the SDK checks nothing; run under a dedicated user and restrict the directory.
use crate::{assemble, Counts, JackHttpService};
use mcp_jack::server::{
    durable_admission::{BoxedDurableClock, SharedDurableNonceStore},
    durable_format::DurableStoreError,
    durable_store::DurableStoreOptions,
    native::{bootstrap_admin, Native, NativeOptions},
    state::StateStore,
    state_file::FileState,
    verify::{Clock, VerifierBuilder},
};
use mcp_jack::user_key::ServerSigningKey;
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

/// Nonce window in seconds; the verifier and the store must agree on it.
const WINDOW: i64 = 30;
/// Lifetime of the first administrator's invite.
const FIRST_INVITE_TTL: i64 = 600;

/// What the caller keeps next to the running service.
pub struct DurableHandle {
    /// Public key clients pin (the file holds the seed, never this).
    pub server_key: [u8; 32],
    /// The first administrator's invite code; `Some` only when this start created it. It exists
    /// nowhere else, so print it once.
    pub first_invite: Option<String>,
    nonces: Arc<SharedDurableNonceStore>,
}

impl DurableHandle {
    /// Graceful stop. Writes the clean marker and releases the owner. A process that dies
    /// without calling it leaves the nonce store dirty, and the next start fails with
    /// `RecoveryRequired` until an operator recovers it.
    pub fn close(&self) -> Result<(), DurableStoreError> {
        self.nonces.close()
    }
}

fn first_admin_invite(
    state: &dyn StateStore,
    now: i64,
) -> Result<Option<String>, mcp_jack::error::JackError> {
    let view = state.view();
    // Nothing to do once a user exists or an unexpired invite is waiting.
    if !view.keys.is_empty() || view.invites.iter().any(|invite| invite.expires_at > now) {
        return Ok(None);
    }
    bootstrap_admin(state, now, FIRST_INVITE_TTL, NativeOptions::default()).map(Some)
}

/// Builds the service over the files in `dir`: `server.seed` (32 raw bytes provisioned out of
/// band), `state.json` (users and invites) and `nonces.db` (replay protection). The audience is
/// the deployment identity: keep it identical across restarts.
pub fn build_durable_service(
    dir: &Path,
    authority: String,
    audience: String,
    counts: Counts,
    note: Arc<Mutex<String>>,
    now: Clock,
) -> Result<(impl JackHttpService, DurableHandle), Box<dyn std::error::Error>> {
    let seed = std::fs::read(dir.join("server.seed"))
        .map_err(|e| format!("server.seed: {e} (provision 32 random bytes out of band)"))?;
    let server_key = ServerSigningKey::from_seed(&seed)?;
    let public_key = server_key.public_key();

    let state = Arc::new(FileState::open(dir.join("state.json"))?);
    let first_invite = first_admin_invite(state.as_ref(), now())?;

    let options = DurableStoreOptions::new(audience.clone(), WINDOW);
    let nonce_path = dir.join("nonces.db");
    let clock = || -> BoxedDurableClock {
        let now = now.clone();
        Box::new(move || now())
    };
    if !nonce_path.exists() {
        SharedDurableNonceStore::initialize_unused(&nonce_path, &options, clock())
            .map_err(|e| format!("initialize nonce store: {e:?}"))?;
    }
    let nonces = Arc::new(
        SharedDurableNonceStore::open(&nonce_path, &options, clock())
            .map_err(|e| format!("open nonce store: {e:?}"))?,
    );

    let verifier = Arc::new(
        VerifierBuilder::new(audience, state)
            .now(now)
            .window_seconds(WINDOW)
            .durable_nonces(nonces.clone())
            .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
            .try_build()?,
    );
    let service = assemble(authority, verifier, server_key, counts, note, false);
    Ok((
        service,
        DurableHandle {
            server_key: public_key,
            first_invite,
            nonces,
        },
    ))
}
