//! The configuration and receipt documents of spec 07 section 5.

use std::time::Duration;

use serde_json::{Map, Value};

use super::files::path_ok;
use super::output::Fail;
use crate::encoding::{decode_b64url_fixed, key_id};
use crate::encryption::Encryption;
use crate::rotation::{MAX_RETAINED_KEYS, MAX_SIGNER_REFERENCE_BYTES};
use crate::server::durable_format::DurableReceipt;

/// The largest configuration or receipt file.
pub(super) const MAX_DOCUMENT_BYTES: usize = 16_384;

/// Nesting bound of a configuration or receipt, the SDK's own for a request body.
const MAX_DEPTH: usize = 128;

/// The members of one strict JSON object; every member must be taken.
pub(super) struct Members(Map<String, Value>);

impl Members {
    /// UTF-8 without a byte order mark, one object, no duplicate member at any
    /// depth, no unpaired surrogate and no trailing data.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, Fail> {
        if std::str::from_utf8(bytes).is_err()
            || crate::server::verify::unacceptable_nesting(bytes, MAX_DEPTH)
        {
            return Err(Fail::Config);
        }
        let value = serde_json::from_slice(bytes).map_err(|_| Fail::Config)?;
        Self::of(value)
    }

    fn of(value: Value) -> Result<Self, Fail> {
        match value {
            Value::Object(members) => Ok(Self(members)),
            _ => Err(Fail::Config),
        }
    }

    fn take(&mut self, name: &str) -> Result<Value, Fail> {
        self.0.remove(name).ok_or(Fail::Config)
    }

    fn string(&mut self, name: &str) -> Result<String, Fail> {
        match self.take(name)? {
            Value::String(text) => Ok(text),
            _ => Err(Fail::Config),
        }
    }

    /// A string of 1..=`maximum` bytes.
    fn bounded(&mut self, name: &str, maximum: usize) -> Result<String, Fail> {
        let text = self.string(name)?;
        if text.is_empty() || text.len() > maximum {
            return Err(Fail::Config);
        }
        Ok(text)
    }

    fn path(&mut self, name: &str) -> Result<String, Fail> {
        let path = self.string(name)?;
        if !path_ok(&path) {
            return Err(Fail::Config);
        }
        Ok(path)
    }

    /// An integer literal: a fraction or an exponent is not one.
    fn unsigned(&mut self, name: &str) -> Result<u64, Fail> {
        self.take(name)?.as_u64().ok_or(Fail::Config)
    }

    fn signed(&mut self, name: &str) -> Result<i64, Fail> {
        self.take(name)?.as_i64().ok_or(Fail::Config)
    }

    fn within(&mut self, name: &str, minimum: u64, maximum: u64) -> Result<u64, Fail> {
        let number = self.unsigned(name)?;
        if !(minimum..=maximum).contains(&number) {
            return Err(Fail::Config);
        }
        Ok(number)
    }

    fn end(self) -> Result<(), Fail> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Fail::Config)
        }
    }
}

/// A canonical Ed25519 public key with its matching key id.
fn pinned_key(text: &str, kid: &str) -> Result<[u8; 32], Fail> {
    let key: [u8; 32] = decode_b64url_fixed(text, 32)
        .map_err(|_| Fail::Config)?
        .try_into()
        .map_err(|_| Fail::Config)?;
    crate::ed25519::validate_public_key(&key).map_err(|_| Fail::Config)?;
    if key_id(&key) != kid {
        return Err(Fail::Config);
    }
    Ok(key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyFormat {
    RawSeed,
    PrivateEnvelope,
    Credential,
}

#[derive(Debug)]
pub(super) struct ClientDocument {
    pub(super) endpoint: String,
    pub(super) aud: String,
    pub(super) server_public_key: String,
    pub(super) server_key: [u8; 32],
    pub(super) server_kid: String,
    pub(super) key_file: String,
    pub(super) key_format: KeyFormat,
    pub(super) timeout: Duration,
    pub(super) modern: bool,
    pub(super) encryption: Encryption,
}

pub(super) fn client(bytes: &[u8]) -> Result<ClientDocument, Fail> {
    let mut members = Members::parse(bytes)?;
    members.within("version", 1, 1)?;
    let endpoint = members.string("endpoint")?;
    let aud = members.string("aud")?;
    if aud.is_empty() {
        return Err(Fail::Config);
    }
    let server_public_key = members.string("server_public_key")?;
    let server_kid = members.string("server_kid")?;
    let server_key = pinned_key(&server_public_key, &server_kid)?;
    let key_file = members.path("key_file")?;
    let key_format = match members.string("key_format")?.as_str() {
        "raw-seed" => KeyFormat::RawSeed,
        "private-envelope" => KeyFormat::PrivateEnvelope,
        "credential" => KeyFormat::Credential,
        _ => return Err(Fail::Config),
    };
    let timeout = Duration::from_millis(members.within("call_timeout_ms", 100, 30_000)?);
    let modern = if members.0.contains_key("era") {
        match members.string("era")?.as_str() {
            "modern" => true,
            // Commands do not probe: `auto` uses the legacy form.
            "legacy" | "auto" => false,
            _ => return Err(Fail::Config),
        }
    } else {
        false
    };
    let encryption = if members.0.contains_key("encryption") {
        match members.string("encryption")?.as_str() {
            "off" => Encryption::Off,
            "optional" => Encryption::Optional,
            "required" => Encryption::Required,
            _ => return Err(Fail::Config),
        }
    } else {
        Encryption::Off
    };
    crate::client::url::check_mode(&endpoint, encryption).map_err(|_| Fail::Config)?;
    members.end()?;
    Ok(ClientDocument {
        endpoint,
        aud,
        server_public_key,
        server_key,
        server_kid,
        key_file,
        key_format,
        timeout,
        modern,
        encryption,
    })
}

#[derive(Debug)]
pub(super) struct NonceDocument {
    pub(super) path: String,
    pub(super) deployment_id: String,
    pub(super) window: i64,
}

pub(super) fn nonce(bytes: &[u8]) -> Result<NonceDocument, Fail> {
    let mut members = Members::parse(bytes)?;
    members.within("version", 1, 1)?;
    let path = members.path("path")?;
    let deployment_id = members.bounded("deployment_id", 1024)?;
    let window = i64::try_from(members.within("window", 1, 120)?).map_err(|_| Fail::Config)?;
    members.end()?;
    Ok(NonceDocument {
        path,
        deployment_id,
        window,
    })
}

#[derive(Debug)]
pub(super) struct SignerDocument {
    pub(super) reference: String,
    pub(super) kid: String,
    pub(super) seed_file: String,
}

#[derive(Debug)]
pub(super) struct ServerKeyDocument {
    pub(super) store_file: String,
    pub(super) endpoint: String,
    pub(super) aud: String,
    pub(super) window: u64,
    pub(super) anchor_kid: String,
    pub(super) anchor_key: [u8; 32],
    pub(super) anchor_reference: String,
    pub(super) signers: Vec<SignerDocument>,
}

/// An absolute `http` or `https` URL without user information and fragment.
pub(super) fn server_endpoint_ok(endpoint: &str) -> bool {
    if endpoint.len() > 2048
        || endpoint
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\' || byte == b'#')
    {
        return false;
    }
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    // The other SDKs refuse a broken escape and a port that is not a number.
    let escapes = endpoint.split('%').skip(1).all(|after| {
        after
            .as_bytes()
            .get(..2)
            .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    });
    let port = match authority.rsplit_once(']') {
        Some((_, after)) => after.strip_prefix(':'),
        None => authority.rsplit_once(':').map(|(_, port)| port),
    };
    if !escapes || port.is_some_and(|port| !port.bytes().all(|byte| byte.is_ascii_digit())) {
        return false;
    }
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        && !authority.is_empty()
        && !authority.starts_with(':')
        && !authority.contains(['@', ' '])
}

fn signers(value: Value) -> Result<Vec<SignerDocument>, Fail> {
    let Value::Array(entries) = value else {
        return Err(Fail::Config);
    };
    if entries.len() > MAX_RETAINED_KEYS {
        return Err(Fail::Config);
    }
    let mut seen = std::collections::HashSet::new();
    let mut signers = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut members = Members::of(entry)?;
        let reference = members.bounded("reference", MAX_SIGNER_REFERENCE_BYTES)?;
        let kid = members.string("kid")?;
        decode_b64url_fixed(&kid, 32).map_err(|_| Fail::Config)?;
        let seed_file = members.path("seed_file")?;
        members.end()?;
        if !seen.insert((reference.clone(), kid.clone())) {
            return Err(Fail::Config);
        }
        signers.push(SignerDocument {
            reference,
            kid,
            seed_file,
        });
    }
    Ok(signers)
}

pub(super) fn server_key(bytes: &[u8]) -> Result<ServerKeyDocument, Fail> {
    let mut members = Members::parse(bytes)?;
    members.within("version", 1, 1)?;
    let store_file = members.path("store_file")?;
    let endpoint = members.string("endpoint")?;
    if !server_endpoint_ok(&endpoint) {
        return Err(Fail::Config);
    }
    let aud = members.bounded("aud", 1024)?;
    let window = members.within("window", 1, 120)?;
    let anchor_kid = members.string("anchor_kid")?;
    let anchor_key = pinned_key(&members.string("anchor_public_key")?, &anchor_kid)?;
    let anchor_reference = members.bounded("anchor_reference", MAX_SIGNER_REFERENCE_BYTES)?;
    let signers = match members.0.remove("signers") {
        Some(value) => signers(value)?,
        None => Vec::new(),
    };
    members.end()?;
    Ok(ServerKeyDocument {
        store_file,
        endpoint,
        aud,
        window,
        anchor_kid,
        anchor_key,
        anchor_reference,
        signers,
    })
}

/// One receipt in the form `nonce-inspect` writes it.
pub(super) fn receipt(bytes: &[u8]) -> Result<DurableReceipt, Fail> {
    let mut members = Members::parse(bytes)?;
    let version = u8::try_from(members.unsigned("version")?).map_err(|_| Fail::Config)?;
    let deployment = members.string("deployment_id")?;
    let store_generation = members.unsigned("store_generation")?;
    let owner_generation = members.unsigned("owner_generation")?;
    let intent_id = members.string("intent_id")?;
    let operation_id: [u8; 16] = decode_b64url_fixed(&members.string("operation_id")?, 16)
        .map_err(|_| Fail::Config)?
        .try_into()
        .map_err(|_| Fail::Config)?;
    let kid = members.string("kid")?;
    let nonce = members.string("nonce")?;
    let signature = members.string("signature")?;
    let request_hash = members.string("request_hash")?;
    let timestamp = members.signed("timestamp")?;
    let retain_until = members.signed("retain_until")?;
    let high_water = members.signed("high_water")?;
    members.end()?;
    Ok(DurableReceipt::new(
        version,
        deployment,
        store_generation,
        owner_generation,
        intent_id,
        operation_id,
        kid,
        nonce,
        signature,
        request_hash,
        timestamp,
        retain_until,
        high_water,
    ))
}
