use super::{
    ClockTuple, RotationError, RotationTrustStore, TrustSnapshot, MAX_ORDINAL, MAX_RETAINED_KEYS,
    MAX_TIMESTAMP,
};
use crate::auth_header::parse_response_auth;
use crate::client::rotation_auth::{verify_rotation_carrier, RotationCarrier, RotationResponseKey};
use crate::error::{codes, JackError};
use std::collections::BTreeMap;

/// The caller passes the actual status, raw auth value, and signature of a specific request.
/// The transport is responsible for TLS/destination/redirect/deadline/header/body bounds.
pub struct RotationResponse {
    pub status: i64,
    pub headers: Vec<String>,
    pub request_signature: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RotationRefreshResult {
    pub head: super::ResultCursor,
    pub terminal: super::ResultCursor,
    pub complete: bool,
    pub committed: bool,
    pub revision: u64,
}

/// Why `accept_refresh` returned no success, and whether trust had already changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationRefreshError {
    /// No ACK was confirmed by this call. An uncertain CAS is reported here too;
    /// the store then keeps its own dirty gate.
    NotConfirmed(JackError),
    /// The trust update is durably committed, but a later check refused the
    /// response. It is never rolled back.
    Committed {
        error: JackError,
        /// Boxed to keep the error small.
        result: Box<RotationRefreshResult>,
    },
}

impl RotationRefreshError {
    /// The refusal itself.
    pub fn error(&self) -> &JackError {
        match self {
            Self::NotConfirmed(error) | Self::Committed { error, .. } => error,
        }
    }

    /// The committed outcome, if trust changed before the refusal.
    pub fn committed(&self) -> Option<&RotationRefreshResult> {
        match self {
            Self::NotConfirmed(_) => None,
            Self::Committed { result, .. } => Some(result),
        }
    }
}

impl From<JackError> for RotationRefreshError {
    fn from(error: JackError) -> Self {
        Self::NotConfirmed(error)
    }
}

/// Drops the committed outcome: check `committed` first if it matters.
impl From<RotationRefreshError> for JackError {
    fn from(error: RotationRefreshError) -> Self {
        match error {
            RotationRefreshError::NotConfirmed(error)
            | RotationRefreshError::Committed { error, .. } => error,
        }
    }
}

impl std::fmt::Display for RotationRefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.error(), f)
    }
}

impl std::error::Error for RotationRefreshError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error())
    }
}

struct VerifiedResponse {
    status: i64,
    body: Vec<u8>,
    snapshot: TrustSnapshot,
    carrier: RotationCarrier,
}

fn refuse(code: &str) -> JackError {
    JackError::new(0, code, "rotation response refused")
}

fn store_error(error: RotationError) -> JackError {
    refuse(error.code)
}

fn signed_time(value: u64) -> Result<i64, JackError> {
    i64::try_from(value).map_err(|_| refuse("rotation_clock_unavailable"))
}

fn known_keys(
    snapshot: &TrustSnapshot,
) -> Result<BTreeMap<String, RotationResponseKey>, JackError> {
    snapshot
        .keys
        .iter()
        .map(|key| {
            Ok((
                key.kid.clone(),
                RotationResponseKey {
                    public_key: key.public_key,
                    not_before: signed_time(key.not_before)?,
                    known_cutoff: key.known_cutoff.map(signed_time).transpose()?,
                },
            ))
        })
        .collect()
}

/// Only bounded scalar/interval/capacity checks after the authoritative sample.
fn time_valid(
    snapshot: &TrustSnapshot,
    carrier: &RotationCarrier,
    clock: &ClockTuple,
) -> Result<(), JackError> {
    let now = clock.high_water;
    if now > MAX_TIMESTAMP {
        return Err(refuse("rotation_clock_unavailable"));
    }
    let timestamp =
        u64::try_from(carrier.timestamp).map_err(|_| refuse(codes::TIMESTAMP_OUT_OF_WINDOW))?;
    if timestamp > MAX_TIMESTAMP || now.abs_diff(timestamp) > snapshot.window {
        return Err(refuse(codes::TIMESTAMP_OUT_OF_WINDOW));
    }
    let key = snapshot
        .keys
        .iter()
        .find(|key| key.kid == carrier.kid)
        .ok_or_else(|| refuse(codes::UNKNOWN_SERVER_KEY))?;
    if timestamp < key.not_before
        || key
            .known_cutoff
            .is_some_and(|cutoff| timestamp >= cutoff || now >= cutoff)
    {
        return Err(refuse("rotation_key_interval"));
    }
    if snapshot.revision == 0
        || snapshot.revision > MAX_ORDINAL
        || snapshot.keys.len() > MAX_RETAINED_KEYS
    {
        return Err(refuse("rotation_state_changed"));
    }
    let mut pending = 0;
    let mut retired = 0;
    for key in &snapshot.keys {
        if key.not_before > now {
            pending += 1;
        } else if key.known_cutoff.is_some_and(|cutoff| cutoff <= now) {
            retired += 1;
        }
    }
    if pending > 128 || retired > 1024 {
        return Err(refuse("rotation_state_changed"));
    }
    Ok(())
}

/// The store stays caller-owned; the mutable borrow serializes safe operations.
/// No fetch, retry, implicit refresh, or changes to static credentials.
pub struct RotationController<'a, C: FnMut() -> Result<u64, RotationError>> {
    store: &'a mut RotationTrustStore<C>,
}

impl<'a, C: FnMut() -> Result<u64, RotationError>> RotationController<'a, C> {
    pub fn new(store: &'a mut RotationTrustStore<C>) -> Result<Self, JackError> {
        let (snapshot, _) = store.snapshot().map_err(store_error)?;
        store.check_snapshot_clock(&snapshot).map_err(store_error)?;
        Ok(Self { store })
    }

    fn outer(&mut self, response: RotationResponse) -> Result<VerifiedResponse, JackError> {
        let (snapshot, _) = self.store.snapshot().map_err(store_error)?;
        let headers = match response.headers.as_slice() {
            [single] => [single.as_str()],
            [] => return Err(refuse(codes::MISSING_AUTH)),
            _ => return Err(refuse(codes::MALFORMED_AUTH)),
        };
        let auth = parse_response_auth(&headers).map_err(|error| refuse(&error.code))?;
        let known = known_keys(&snapshot)?;
        if !known.contains_key(&auth.kid) {
            return Err(refuse(codes::UNKNOWN_SERVER_KEY));
        }
        if response.body.len() > 1024 * 1024 {
            return Err(refuse("rotation_result_invalid"));
        }
        let raw = self.store.raw_clock().map_err(store_error)?;
        let carrier = verify_rotation_carrier(
            &known,
            response.status,
            &headers,
            &response.request_signature,
            &response.body,
            signed_time(raw)?,
            signed_time(snapshot.window)?,
        )
        .map_err(|error| refuse(&error.code))?;
        let clock = self
            .store
            .check_snapshot_clock(&snapshot)
            .map_err(store_error)?;
        time_valid(&snapshot, &carrier, &clock)?;
        Ok(VerifiedResponse {
            status: response.status,
            body: response.body,
            snapshot,
            carrier,
        })
    }

    fn final_gate(
        &mut self,
        snapshot: &TrustSnapshot,
        carrier: &RotationCarrier,
    ) -> Result<(), JackError> {
        let clock = self
            .store
            .check_snapshot_clock(snapshot)
            .map_err(store_error)?;
        time_valid(snapshot, carrier, &clock)
    }

    /// The owned exact opaque body is returned only after the final gate; this is not a refresh ACK.
    pub fn verify_response(&mut self, response: RotationResponse) -> Result<Vec<u8>, JackError> {
        let owned = self.outer(response)?;
        self.final_gate(&owned.snapshot, &owned.carrier)?;
        Ok(owned.body)
    }

    /// Only the explicitly requested page. A late final error does not roll back a
    /// confirmed ACK; it is returned as [`RotationRefreshError::Committed`].
    pub fn accept_refresh(
        &mut self,
        response: RotationResponse,
        expected_id: &[u8],
        cursor: &super::ResultCursor,
    ) -> Result<RotationRefreshResult, RotationRefreshError> {
        self.accept_opened(response, None, expected_id, cursor)
    }

    /// [`Self::accept_refresh`] for an `enc1` answer: `response` carries the
    /// signed envelope, which is what gets verified, and `plain` the page that
    /// the client decrypted from exactly those bytes.
    #[cfg_attr(not(feature = "client-http"), allow(dead_code))]
    pub(crate) fn accept_opened(
        &mut self,
        response: RotationResponse,
        plain: Option<Vec<u8>>,
        expected_id: &[u8],
        cursor: &super::ResultCursor,
    ) -> Result<RotationRefreshResult, RotationRefreshError> {
        let mut owned = self.outer(response)?;
        if let Some(plain) = plain {
            owned.body = plain;
        }
        if owned.status != 200 {
            return Err(refuse("rotation_result_invalid").into());
        }
        let page = super::decode_result(&owned.body, expected_id).map_err(store_error)?;
        let key = owned
            .snapshot
            .keys
            .iter()
            .find(|key| key.kid == owned.carrier.kid)
            .ok_or_else(|| refuse("rotation_state_unknown"))?;
        if page.current_kid != owned.carrier.kid || page.current_public_key != key.public_key {
            return Err(refuse("rotation_result_invalid").into());
        }
        let timestamp = u64::try_from(owned.carrier.timestamp)
            .map_err(|_| refuse("rotation_result_invalid"))?;
        let (framing, extension) =
            super::refresh_state::prepare(&owned.snapshot, &page, cursor, timestamp)
                .map_err(store_error)?;
        let mut result = RotationRefreshResult {
            head: framing.head,
            terminal: framing.terminal,
            complete: framing.complete,
            committed: false,
            revision: owned.snapshot.revision,
        };
        if extension.is_empty() {
            self.final_gate(&owned.snapshot, &owned.carrier)?;
            return Ok(result);
        }
        let clock = self
            .store
            .check_snapshot_clock(&owned.snapshot)
            .map_err(store_error)?;
        time_valid(&owned.snapshot, &owned.carrier, &clock)?;
        let first = extension
            .first()
            .ok_or_else(|| refuse("rotation_state_unknown"))?;
        if clock.high_water >= first.activates_at {
            return Err(refuse("rotation_bridge_expired").into());
        }
        let desired = super::refresh_state::extended(&owned.snapshot, extension, clock.clone())
            .map_err(store_error)?;
        self.store
            .compare_and_swap(&owned.snapshot, &desired, &clock)
            .map_err(store_error)?;
        result.committed = true;
        result.revision = desired.revision;
        match self.final_gate(&desired, &owned.carrier) {
            Ok(()) => Ok(result),
            Err(error) => Err(RotationRefreshError::Committed {
                error,
                result: Box::new(result),
            }),
        }
    }
}
