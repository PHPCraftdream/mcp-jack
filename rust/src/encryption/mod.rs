//! Encrypted sessions (`enc1`, `spec/candidate/session-encryption.md`): the
//! mode shared by client and server, and the codec both of them use.

pub(crate) mod keys;
pub(crate) mod message;

#[cfg(test)]
mod tests;

/// The encryption setting of one side (spec section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encryption {
    /// Never encrypted.
    #[default]
    Off,
    /// Encrypted when the other side supports it.
    Optional,
    /// Nothing but the two exempt calls goes unencrypted.
    Required,
}

/// Longest session lifetime, seconds (spec section 3.1).
const MAX_LIFETIME_SECONDS: u32 = 3600;
const DEFAULT_PER_KEY: usize = 8;
const DEFAULT_TOTAL: usize = 4096;

/// The bounds of a server's session table (spec section 3.3).
///
/// The per-key quota is counted per registry name of the caller, so that a key
/// rotation does not raise it; beyond it the oldest session of that name is
/// dropped. A session stays usable only by the key that opened it.
///
/// The server has no timer of its own: an expired session is unusable at once,
/// and its keys are erased at the latest with the next authenticated request
/// the server handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    lifetime_seconds: u32,
    per_key: usize,
    total: usize,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            lifetime_seconds: MAX_LIFETIME_SECONDS,
            per_key: DEFAULT_PER_KEY,
            total: DEFAULT_TOTAL,
        }
    }
}

impl SessionLimits {
    /// A lifetime of 1..=3600 seconds and at least one session per key and in total.
    pub fn new(
        lifetime_seconds: u32,
        per_key: usize,
        total: usize,
    ) -> Result<Self, SessionLimitsError> {
        if !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime_seconds) || per_key == 0 || total == 0 {
            return Err(SessionLimitsError);
        }
        Ok(Self {
            lifetime_seconds,
            per_key,
            total,
        })
    }

    pub fn lifetime_seconds(&self) -> u32 {
        self.lifetime_seconds
    }

    /// Sessions per registry name of a caller.
    pub fn per_key(&self) -> usize {
        self.per_key
    }

    pub fn total(&self) -> usize {
        self.total
    }
}

/// Session limits outside their ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimitsError;

impl std::fmt::Display for SessionLimitsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("jack: session lifetime must be 1..=3600 seconds and both limits at least 1")
    }
}

impl std::error::Error for SessionLimitsError {}

/// Entry points of the fuzz campaign (`tests/parse_fuzz`); not part of the API.
#[doc(hidden)]
pub mod fuzz_hooks {
    use super::keys::Secret;
    use super::message;

    const KEY: [u8; 32] = [7; 32];

    /// Parses a plaintext of section 4.1; `Some` carries the header count and body length.
    pub fn decode_plaintext(bytes: &[u8], response: bool) -> Option<(usize, usize)> {
        let direction = if response {
            message::Direction::Response
        } else {
            message::Direction::Request
        };
        message::decode_plaintext(bytes, direction).map(|m| (m.headers.len(), m.body.len()))
    }

    /// Runs every envelope and frame parser over one input; returns whether any accepted it.
    pub fn open_envelope(bytes: &[u8]) -> bool {
        let key = Secret::new(KEY);
        let request = message::request_sid("POST", bytes).is_some()
            && message::open_request(&key, "POST", "/mcp", bytes).is_some();
        let response = message::open_response(&key, &[1; 16], &[2; 64], 200, bytes).is_ok();
        let frame = std::str::from_utf8(bytes)
            .ok()
            .and_then(|wire| message::open_frame(&key, 0, wire))
            .is_some();
        request || response || frame
    }
}
