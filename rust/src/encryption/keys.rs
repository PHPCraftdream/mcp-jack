//! Key agreement and key derivation of `enc1` (spec section 3.2). Every random
//! value is an argument; [`random`] is the one place that draws them.

use curve25519_dalek::MontgomeryPoint;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::encoding::encode_b64url;

/// 32 bytes of key material, overwritten on drop (best effort without `unsafe`).
pub(crate) struct Secret([u8; 32]);

impl Secret {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// The two directional keys of one session.
#[derive(Debug)]
pub(crate) struct SessionKeys {
    pub(crate) c2s: Secret,
    pub(crate) s2c: Secret,
}

/// Operating-system randomness; `None` when the source fails.
pub(crate) fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes)
}

pub(crate) fn x25519_public(private: &Secret) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*private.bytes()).to_bytes()
}

/// The X25519 shared secret; `None` for an all-zero result, checked without an
/// early exit (spec section 3.1).
pub(crate) fn x25519(private: &Secret, peer: &[u8; 32]) -> Option<Secret> {
    let shared = Secret::new(
        MontgomeryPoint(*peer)
            .mul_clamped(*private.bytes())
            .to_bytes(),
    );
    let folded = shared.bytes().iter().fold(0u8, |acc, byte| acc | byte);
    (std::hint::black_box(folded) != 0).then_some(shared)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Secret {
    // HMAC accepts a key of any length.
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(part);
    }
    Secret::new(mac.finalize().into_bytes().into())
}

pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Secret {
    hmac_sha256(salt, &[ikm])
}

/// RFC 5869 expand with one output block: every `enc1` key is 32 bytes.
pub(crate) fn hkdf_expand(prk: &Secret, info: &[&[u8]]) -> Secret {
    let mut parts = info.to_vec();
    parts.push(&[1]);
    hmac_sha256(prk.bytes(), &parts)
}

/// The public values the session keys are bound to (spec section 3.2).
pub(crate) struct Transcript<'a> {
    pub(crate) aud: &'a str,
    pub(crate) client_kid: &'a str,
    /// The `sig` of the opening request as sent.
    pub(crate) request_sig: &'a str,
    pub(crate) client_public: &'a [u8; 32],
    pub(crate) server_public: &'a [u8; 32],
    pub(crate) sid: &'a [u8; 16],
}

impl Transcript<'_> {
    pub(crate) fn text(&self) -> String {
        [
            "mcp-jack/enc1/transcript",
            self.aud,
            self.client_kid,
            self.request_sig,
            &encode_b64url(self.client_public),
            &encode_b64url(self.server_public),
            &encode_b64url(self.sid),
        ]
        .join("\n")
    }

    pub(crate) fn derive(&self, shared: &Secret) -> SessionKeys {
        let salt: [u8; 32] = Sha256::digest(self.text().as_bytes()).into();
        let prk = hkdf_extract(&salt, shared.bytes());
        SessionKeys {
            c2s: hkdf_expand(&prk, &[b"mcp-jack/enc1/c2s"]),
            s2c: hkdf_expand(&prk, &[b"mcp-jack/enc1/s2c"]),
        }
    }
}
