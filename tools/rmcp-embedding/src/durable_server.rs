//! Same-process rmcp + Jack server whose state survives a restart: a registry file, the durable
//! nonce store and a server key read from a file. The durable store is portable; on non-Linux
//! platforms, directory protection is the operator's responsibility.
//!
//! Three operations, kept apart on purpose:
//! - `initialize`: once, for a new deployment. Creates the nonce store and issues the first
//!   administrator's invite. Refuses a directory that already holds state.
//! - `issue_first_admin_invite`: operator action when that invite was lost or expired and no user
//!   was enrolled yet.
//! - `build_durable_service`: every start. Never creates state and never issues an invite; it
//!   refuses an incomplete directory, so a lost file is never mistaken for a first deployment.
//!
//! The operator protects the data directory. Linux: private 0700, owned by the server user.
//! Windows and other non-Linux platforms: the SDK checks nothing; run under a dedicated user and restrict the directory.
use crate::{assemble, Counts, JackHttpService};
use mcp_jack::server::{
    audit::JsonlAuditSink,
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
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

type BoxError = Box<dyn std::error::Error>;

/// Nonce window in seconds; the verifier and the store must agree on it.
const WINDOW: i64 = 30;
/// Lifetime of the first administrator's invite.
const FIRST_INVITE_TTL: i64 = 600;
const SEED_LEN: u64 = 32;

fn seed_path(dir: &Path) -> PathBuf {
    dir.join("server.seed")
}
fn state_path(dir: &Path) -> PathBuf {
    dir.join("state.json")
}
fn nonce_path(dir: &Path) -> PathBuf {
    dir.join("nonces.db")
}
fn audit_path(dir: &Path) -> PathBuf {
    dir.join("audit.jsonl")
}

/// What the caller keeps next to the running service.
pub struct DurableHandle {
    /// Public key clients pin (the file holds the seed, never this).
    pub server_key: [u8; 32],
    nonces: Arc<SharedDurableNonceStore>,
}

impl DurableHandle {
    /// Graceful stop: refuses new admissions, waits for the running ones, writes the clean marker
    /// and releases the owner. A process that dies without calling it leaves the nonce store
    /// dirty; the next start fails (`RecoveryRequired`, or `Unavailable` while the owner marker
    /// is still there) until an operator recovers it.
    pub fn close(&self) -> Result<(), DurableStoreError> {
        self.nonces.close()
    }
}

/// Reads the provisioned server key: a regular file of exactly 32 bytes, not accessible to group
/// or others on Unix. On Windows and other non-Linux platforms, directory protection is the
/// operator's job.
fn read_seed(dir: &Path) -> Result<Vec<u8>, BoxError> {
    let path = seed_path(dir);
    let hint = "provision exactly 32 random bytes out of band";
    let meta = std::fs::metadata(&path).map_err(|e| format!("server.seed: {e} ({hint})"))?;
    if !meta.is_file() || meta.len() != SEED_LEN {
        return Err(format!("server.seed must be a regular file of 32 bytes ({hint})").into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err("server.seed must not be readable by group or others (chmod 600)".into());
        }
    }
    Ok(std::fs::read(&path)?)
}

fn clock(now: &Clock) -> BoxedDurableClock {
    let now = now.clone();
    Box::new(move || now())
}

/// Issues the first administrator's invite when nobody is enrolled yet and no unexpired invite
/// is waiting. The code exists nowhere else: deliver it through a private channel, never into a
/// service log.
pub fn issue_first_admin_invite(dir: &Path, now: i64) -> Result<String, BoxError> {
    let state = FileState::open(state_path(dir))?;
    let view = state.view();
    if !view.keys.is_empty() {
        return Err("users are already enrolled; the first administrator exists".into());
    }
    if view.invites.iter().any(|invite| invite.expires_at > now) {
        return Err("an unexpired invite already exists; use it or wait until it expires".into());
    }
    Ok(bootstrap_admin(
        &state as &dyn StateStore,
        now,
        FIRST_INVITE_TTL,
        NativeOptions::default(),
    )?)
}

/// New deployment, once: the nonce store is created first, then the first invite is issued, so a
/// failure never leaves an invite without a usable store. Refuses a directory that holds any
/// state. Returns the invite code.
pub fn initialize(dir: &Path, audience: &str, now: &Clock) -> Result<String, BoxError> {
    read_seed(dir)?;
    for existing in [
        state_path(dir),
        nonce_path(dir),
        nonce_path(dir).with_extension("db.owner"),
    ] {
        if existing.exists() {
            return Err(format!(
                "{} already exists: refusing to initialize over existing state",
                existing.display()
            )
            .into());
        }
    }
    let options = DurableStoreOptions::new(audience, WINDOW);
    SharedDurableNonceStore::initialize_unused(&nonce_path(dir), &options, clock(now))
        .map_err(|e| format!("initialize nonce store: {e:?}"))?;
    issue_first_admin_invite(dir, now())
}

/// Builds the service over a complete directory: `server.seed`, `state.json` and `nonces.db`.
/// The audience is the deployment identity and is independent of the address the listener binds:
/// keep it identical across restarts. Native tool events are appended to `audit.jsonl`
/// (no bodies, codes or keys).
pub fn build_durable_service(
    dir: &Path,
    authority: String,
    audience: String,
    counts: Counts,
    note: Arc<Mutex<String>>,
    now: Clock,
) -> Result<(impl JackHttpService, DurableHandle), BoxError> {
    let server_key = ServerSigningKey::from_seed(&read_seed(dir)?)?;
    let public_key = server_key.public_key();
    for required in [state_path(dir), nonce_path(dir)] {
        if !required.exists() {
            return Err(format!(
                "{} is missing: not a complete deployment directory; run init for a new \
                 deployment or restore the file from a backup",
                required.display()
            )
            .into());
        }
    }

    let state = Arc::new(FileState::open(state_path(dir))?);
    let options = DurableStoreOptions::new(audience.clone(), WINDOW);
    let nonces = Arc::new(
        SharedDurableNonceStore::open(&nonce_path(dir), &options, clock(&now))
            .map_err(|e| format!("open nonce store: {e:?}"))?,
    );
    let audit = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path(dir))?;

    let verifier = Arc::new(
        VerifierBuilder::new(audience, state)
            .now(now)
            .window_seconds(WINDOW)
            .durable_nonces(nonces.clone())
            .audit(Some(Arc::new(JsonlAuditSink::new(audit))))
            .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
            .try_build()?,
    );
    let service = assemble(authority, verifier, server_key, counts, note, false);
    Ok((
        service,
        DurableHandle {
            server_key: public_key,
            nonces,
        },
    ))
}
