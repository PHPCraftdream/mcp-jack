//! `keygen` and `bootstrap`.

use std::fs;

use crate::commands::files::{self, private_parent, Secret};
use crate::commands::grammar::Invocation;
use crate::commands::output::{self, Fail};
use crate::encoding::encode_b64url;
use crate::server::native::{bootstrap_admin, NativeOptions};
use crate::server::state::{MemoryState, StateStore};
use crate::server::state_file::StateDocument;
use crate::user_key::{self, ClientSigningKey, ServerSigningKey};

const SEED_BYTES: usize = 32;
const BOOTSTRAP_TTL_SECONDS: i64 = 900;

pub(in crate::commands) fn keygen(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let (secret_path, public_path) = (call.value("secret")?, call.value("public")?);
    let mut seed = Secret::new(vec![0; SEED_BYTES]);
    getrandom::fill(seed.bytes_mut()).map_err(|_| Fail::Config)?;
    let public = if call.role == Some("server") {
        let key = ServerSigningKey::from_seed(&seed).map_err(|_| Fail::Config)?;
        output::object(&[
            (
                "server_public_key",
                output::value(encode_b64url(&key.public_key())),
            ),
            ("server_kid", output::value(key.kid())),
        ])
        .into_bytes()
    } else {
        let key = ClientSigningKey::from_seed(&seed).map_err(|_| Fail::Config)?;
        user_key::client::export_public_envelope(&key).map_err(|_| Fail::Config)?
    };
    files::create([(public_path, &public[..]), (secret_path, &seed[..])])?;
    Ok(None)
}

/// The exclusive owner of a new state file, removed when the command ends.
struct StateOwner(String);

impl StateOwner {
    fn acquire(state: &str) -> Result<Self, Fail> {
        let path = format!("{state}.owner");
        files::create([(path.as_str(), b"jack owner\n".as_slice())])?;
        Ok(Self(path))
    }
}

impl Drop for StateOwner {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(in crate::commands) fn bootstrap(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let (state_path, invite_path) = (call.value("state")?, call.value("invite-file")?);
    private_parent(state_path)?;
    private_parent(invite_path)?;
    let _owner = StateOwner::acquire(state_path)?;
    let state = MemoryState::new();
    let now = super::unix_seconds()
        .and_then(|seconds| i64::try_from(seconds).ok())
        .ok_or(Fail::Config)?;
    let code = bootstrap_admin(&state, now, BOOTSTRAP_TTL_SECONDS, NativeOptions::default())
        .map_err(|_| Fail::Config)?;
    let code = Secret::new(code.into_bytes());
    let view = state.view();
    let document = serde_json::to_vec(&StateDocument {
        version: 1,
        keys: view.keys,
        invites: view.invites,
    })
    .map_err(|_| Fail::Config)?;
    files::create([(state_path, &document[..]), (invite_path, &code[..])])?;
    Ok(None)
}
