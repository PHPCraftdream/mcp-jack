//! The enrollment proof check shared by the verifier and the native tools
//! (spec 03 section 3.2; Go: server/internal/invite).

use std::collections::HashMap;

use serde_json::value::RawValue;

use crate::ed25519::verify;
use crate::encoding::{decode_b64url_fixed, key_id};
use crate::signing::enroll_proof_string;

/// The invite part of the `jack.enroll` arguments.
pub(crate) struct InviteProof {
    /// The id of the invite the submitted key names.
    pub(crate) invite_id: String,
    name: String,
    key: Vec<u8>,
    signature: Vec<u8>,
}

impl InviteProof {
    /// Reads the proof. It checks the encodings only, so the caller can look the
    /// invite up before [`InviteProof::verifies`].
    pub(crate) fn parse(args: &HashMap<String, Box<RawValue>>) -> Option<Self> {
        let text = |name: &str| serde_json::from_str::<String>(args.get(name)?.get()).ok();
        let key = decode_b64url_fixed(&text("invite_key")?, 32).ok()?;
        Some(Self {
            invite_id: key_id(&key),
            name: text("name")?,
            signature: decode_b64url_fixed(&text("invite_proof")?, 64).ok()?,
            key,
        })
    }

    /// Whether the proof was made for this audience, key and time.
    pub(crate) fn verifies(&self, aud: &str, kid: &str, ts: i64) -> bool {
        let signed = enroll_proof_string(aud, kid, &self.name, ts);
        verify(&self.key, signed.as_bytes(), &self.signature)
    }
}
