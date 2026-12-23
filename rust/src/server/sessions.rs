//! The session table of `enc1` (spec `candidate/session-encryption.md`
//! sections 3.1-3.3): in memory only, bounded per key and in total, and
//! checked against the verifier's monotone time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::value::RawValue;
use serde_json::{json, Value};

use crate::encoding::{decode_b64url_fixed, encode_b64url};
use crate::encryption::keys::{random, x25519, x25519_public, Secret, SessionKeys, Transcript};
use crate::encryption::SessionLimits;
use crate::error::{codes, JackError};

struct Session {
    kid: String,
    keys: Arc<SessionKeys>,
    expires_at: i64,
    /// Opening order, for dropping the oldest session of a key.
    opened: u64,
}

#[derive(Default)]
struct Table {
    sessions: HashMap<[u8; 16], Session>,
    opened: u64,
}

impl Table {
    /// Expired keys are erased on every access.
    fn purge(&mut self, now: i64) {
        self.sessions.retain(|_, s| now < s.expires_at);
    }
}

/// The sessions of one server layer.
pub(crate) struct SessionTable {
    limits: SessionLimits,
    table: Mutex<Table>,
}

/// The random values of one opening.
pub(crate) struct OpeningRandom {
    pub(crate) private: Secret,
    pub(crate) sid: [u8; 16],
}

impl OpeningRandom {
    pub(crate) fn draw() -> Option<Self> {
        Some(Self {
            private: Secret::new(random()?),
            sid: random()?,
        })
    }
}

/// The authenticated facts of the opening request.
pub(crate) struct Opener<'a> {
    pub(crate) aud: &'a str,
    pub(crate) kid: &'a str,
    pub(crate) request_sig: &'a str,
    pub(crate) now: i64,
}

fn invalid_params() -> JackError {
    JackError::new(
        400,
        codes::INVALID_PARAMS,
        "an argument is missing, mistyped or out of range",
    )
}

/// The client's X25519 key of `{"suite":"enc1","public_key":...}`.
fn client_key(arguments: Option<&RawValue>) -> Option<[u8; 32]> {
    let members: HashMap<String, Value> = serde_json::from_str(arguments?.get()).ok()?;
    if members.get("suite")?.as_str()? != "enc1" {
        return None;
    }
    let text = members.get("public_key")?.as_str()?;
    decode_b64url_fixed(text, 32).ok()?.try_into().ok()
}

impl SessionTable {
    pub(crate) fn new(limits: SessionLimits) -> Self {
        Self {
            limits,
            table: Mutex::new(Table::default()),
        }
    }

    /// `jack.session.open`: returns the structured content of the result.
    pub(crate) fn open(
        &self,
        opener: &Opener<'_>,
        arguments: Option<&RawValue>,
        random: &OpeningRandom,
    ) -> Result<Value, JackError> {
        let client_public = client_key(arguments).ok_or_else(invalid_params)?;
        let shared = x25519(&random.private, &client_public).ok_or_else(|| {
            JackError::new(400, codes::KEY_REJECTED, "the public key is not acceptable")
        })?;
        let server_public = x25519_public(&random.private);
        let keys = Transcript {
            aud: opener.aud,
            client_kid: opener.kid,
            request_sig: opener.request_sig,
            client_public: &client_public,
            server_public: &server_public,
            sid: &random.sid,
        }
        .derive(&shared);
        let lifetime = self.limits.lifetime_seconds();
        self.insert(
            random.sid,
            opener.kid,
            keys,
            opener.now,
            opener.now.saturating_add(i64::from(lifetime)),
        )?;
        Ok(json!({
            "suite": "enc1",
            "sid": encode_b64url(&random.sid),
            "public_key": encode_b64url(&server_public),
            "expires_in": lifetime,
        }))
    }

    fn insert(
        &self,
        sid: [u8; 16],
        kid: &str,
        keys: SessionKeys,
        now: i64,
        expires_at: i64,
    ) -> Result<(), JackError> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table.purge(now);
        let of_key = || table.sessions.iter().filter(|(_, s)| s.kid == kid);
        let oldest = (of_key().count() >= self.limits.per_key())
            .then(|| of_key().min_by_key(|(_, s)| s.opened).map(|(sid, _)| *sid))
            .flatten();
        if let Some(oldest) = oldest {
            table.sessions.remove(&oldest);
        }
        if table.sessions.len() >= self.limits.total() {
            return Err(JackError::new(
                429,
                codes::SESSION_LIMIT_EXCEEDED,
                "too many encrypted sessions",
            ));
        }
        table.opened += 1;
        let opened = table.opened;
        table.sessions.insert(
            sid,
            Session {
                kid: kid.to_owned(),
                keys: Arc::new(keys),
                expires_at,
                opened,
            },
        );
        Ok(())
    }

    /// The keys of a live session of this `kid`; unknown, expired and foreign
    /// sessions are one answer.
    pub(crate) fn lookup(&self, sid: &[u8; 16], kid: &str, now: i64) -> Option<Arc<SessionKeys>> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table.purge(now);
        table
            .sessions
            .get(sid)
            .filter(|s| s.kid == kid)
            .map(|s| Arc::clone(&s.keys))
    }
}
