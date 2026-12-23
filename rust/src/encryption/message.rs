//! The wire formats of `enc1` (spec section 4): the plaintext header block,
//! the request and response envelopes and the stream frames.

use std::collections::HashSet;
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};

use super::keys::{hkdf_expand, Secret, SessionKeys};
use crate::encoding::{decode_b64url, encode_b64url};

pub(crate) const REQUEST_MAGIC: &[u8; 4] = b"JKE1";
pub(crate) const RESPONSE_MAGIC: &[u8; 4] = b"JKR1";
pub(crate) const MAX_HEADER_BLOCK: usize = 16_384;
const MIN_REQUEST_ENVELOPE: usize = 52;
const MIN_RESPONSE_ENVELOPE: usize = 36;
const TAG_BYTES: usize = 16;
/// The outer `Content-Type` of an envelope; unsigned and informative.
pub(crate) const CONTENT_TYPE: &str = "application/jack-encrypted";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Request,
    Response,
}

/// A decoded plaintext: the protected headers and the body.
pub(crate) struct Plaintext<'a> {
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: &'a [u8],
}

/// Whether a header of this lowercase name travels inside the envelope.
pub(crate) fn is_protected(name: &str, direction: Direction) -> bool {
    name.starts_with("mcp-") || (direction == Direction::Response && name == "content-type")
}

fn valid_name(name: &str, direction: Direction) -> bool {
    let allowed = (name.starts_with("mcp-") && name.len() > 4)
        || (direction == Direction::Response && name == "content-type");
    allowed
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
}

/// Visible ASCII, SP and HTAB only, without leading or trailing whitespace.
fn valid_value(value: &str) -> bool {
    let edge = |c: char| c == ' ' || c == '\t';
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        && !value.starts_with(edge)
        && !value.ends_with(edge)
}

fn valid_headers<'a>(
    pairs: impl Iterator<Item = (&'a str, &'a str)>,
    direction: Direction,
) -> bool {
    let mut seen = HashSet::new();
    for (name, value) in pairs {
        if !valid_name(name, direction) || !valid_value(value) || !seen.insert(name) {
            return false;
        }
    }
    true
}

/// `uint32be(len(H)) || H || body`; `None` when the headers violate section 4.1.
pub(crate) fn encode_plaintext(
    headers: &[(String, String)],
    body: &[u8],
    direction: Direction,
) -> Option<Vec<u8>> {
    let pairs = || headers.iter().map(|(n, v)| (n.as_str(), v.as_str()));
    if !valid_headers(pairs(), direction) {
        return None;
    }
    let block: Vec<[&str; 2]> = pairs().map(|(n, v)| [n, v]).collect();
    let block = serde_json::to_vec(&block).ok()?;
    if block.len() > MAX_HEADER_BLOCK {
        return None;
    }
    let length = u32::try_from(block.len()).ok()?;
    let mut out = Vec::with_capacity(4 + block.len() + body.len());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&block);
    out.extend_from_slice(body);
    Some(out)
}

pub(crate) fn decode_plaintext(bytes: &[u8], direction: Direction) -> Option<Plaintext<'_>> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    if length > MAX_HEADER_BLOCK || length > rest.len() {
        return None;
    }
    let (block, body) = rest.split_at(length);
    let pairs: Vec<Vec<String>> = serde_json::from_slice(block).ok()?;
    let mut headers = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let [name, value]: [String; 2] = pair.try_into().ok()?;
        headers.push((name, value));
    }
    let borrowed = headers.iter().map(|(n, v)| (n.as_str(), v.as_str()));
    valid_headers(borrowed, direction).then_some(Plaintext { headers, body })
}

fn cipher(key: &Secret) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&Key::from(*key.bytes()))
}

/// `None` only for a message beyond the cipher's length limit.
fn seal(key: &Secret, nonce: [u8; 12], aad: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    cipher(key)
        .encrypt(&Nonce::from(nonce), Payload { msg: message, aad })
        .ok()
}

fn open(key: &Secret, nonce: [u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    cipher(key)
        .decrypt(&Nonce::from(nonce), Payload { msg: sealed, aad })
        .ok()
}

fn request_key(c2s: &Secret, mid: &[u8; 16]) -> Secret {
    hkdf_expand(c2s, &[b"mcp-jack/enc1/request\n", mid])
}

fn request_aad(method: &str, target: &str, sid: &[u8; 16]) -> Vec<u8> {
    format!(
        "mcp-jack/enc1/request\n{method}\n{target}\n{}",
        encode_b64url(sid)
    )
    .into_bytes()
}

pub(crate) fn seal_request(
    c2s: &Secret,
    sid: &[u8; 16],
    mid: &[u8; 16],
    method: &str,
    target: &str,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    // Each key encrypts exactly one message, so the nonce is fixed.
    let sealed = seal(
        &request_key(c2s, mid),
        [0; 12],
        &request_aad(method, target, sid),
        plaintext,
    )?;
    Some([REQUEST_MAGIC.as_slice(), sid, mid, &sealed].concat())
}

/// Step 2 of section 6: the session id of a `POST` envelope of legal length.
pub(crate) fn request_sid(method: &str, envelope: &[u8]) -> Option<[u8; 16]> {
    if method != "POST" || envelope.len() < MIN_REQUEST_ENVELOPE {
        return None;
    }
    envelope.get(4..20)?.try_into().ok()
}

/// The plaintext of an envelope whose length [`request_sid`] accepted.
pub(crate) fn open_request(
    c2s: &Secret,
    method: &str,
    target: &str,
    envelope: &[u8],
) -> Option<Vec<u8>> {
    let (magic, rest) = envelope.split_first_chunk::<4>()?;
    let (sid, rest) = rest.split_first_chunk::<16>()?;
    let (mid, sealed) = rest.split_first_chunk::<16>()?;
    if magic != REQUEST_MAGIC {
        return None;
    }
    open(
        &request_key(c2s, mid),
        [0; 12],
        &request_aad(method, target, sid),
        sealed,
    )
}

fn response_key(s2c: &Secret, request_sig: &[u8; 64], rid: &[u8; 16]) -> Secret {
    hkdf_expand(s2c, &[b"mcp-jack/enc1/response\n", request_sig, rid])
}

fn response_aad(status: u16, sid: &[u8; 16]) -> Vec<u8> {
    format!("mcp-jack/enc1/response\n{status}\n{}", encode_b64url(sid)).into_bytes()
}

#[cfg_attr(not(feature = "http"), allow(dead_code))]
pub(crate) fn seal_response(
    s2c: &Secret,
    sid: &[u8; 16],
    rid: &[u8; 16],
    request_sig: &[u8; 64],
    status: u16,
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let sealed = seal(
        &response_key(s2c, request_sig, rid),
        [0; 12],
        &response_aad(status, sid),
        plaintext,
    )?;
    Some([RESPONSE_MAGIC.as_slice(), rid, &sealed].concat())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseError {
    /// Not a response envelope at all.
    Plaintext,
    /// Too short, or it does not decrypt.
    Bad,
}

/// The plaintext of a response envelope; its format is checked by the caller.
pub(crate) fn open_response(
    s2c: &Secret,
    sid: &[u8; 16],
    request_sig: &[u8; 64],
    status: u16,
    envelope: &[u8],
) -> Result<Vec<u8>, ResponseError> {
    if !envelope.starts_with(RESPONSE_MAGIC) {
        return Err(ResponseError::Plaintext);
    }
    if envelope.len() < MIN_RESPONSE_ENVELOPE {
        return Err(ResponseError::Bad);
    }
    let (rid, sealed) = envelope[4..]
        .split_first_chunk::<16>()
        .ok_or(ResponseError::Bad)?;
    open(
        &response_key(s2c, request_sig, rid),
        [0; 12],
        &response_aad(status, sid),
        sealed,
    )
    .ok_or(ResponseError::Bad)
}

/// What a server needs to encrypt the answers of one opened request.
#[derive(Debug)]
#[cfg_attr(not(feature = "http"), allow(dead_code))]
pub(crate) struct ResponseContext {
    pub(crate) keys: Arc<SessionKeys>,
    pub(crate) sid: [u8; 16],
    pub(crate) request_sig: [u8; 64],
}

#[cfg_attr(not(feature = "http"), allow(dead_code))]
impl ResponseContext {
    /// The key of the one stream this request may open (section 4.4).
    pub(crate) fn stream_key(&self, stream_sid: &[u8; 16]) -> Secret {
        stream_key(&self.keys.s2c, &self.request_sig, stream_sid)
    }
}

pub(crate) fn stream_key(s2c: &Secret, request_sig: &[u8; 64], stream_sid: &[u8; 16]) -> Secret {
    hkdf_expand(s2c, &[b"mcp-jack/enc1/stream\n", request_sig, stream_sid])
}

fn frame_params(seq: u64) -> ([u8; 12], Vec<u8>) {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    (nonce, format!("mcp-jack/enc1/stream\n{seq}").into_bytes())
}

/// The `data` value of one encrypted `message` frame.
pub(crate) fn seal_frame(key: &Secret, seq: u64, data: &[u8]) -> Option<String> {
    let (nonce, aad) = frame_params(seq);
    seal(key, nonce, &aad, data).map(|sealed| encode_b64url(&sealed))
}

/// The inverse of [`seal_frame`]. Decryption must not let through what a
/// plain frame may not carry (section 4.4): empty, not UTF-8 or a raw CR.
pub(crate) fn open_frame(key: &Secret, seq: u64, wire: &str) -> Option<Vec<u8>> {
    let sealed = decode_b64url(wire).ok()?;
    let (nonce, aad) = frame_params(seq);
    open(key, nonce, &aad, &sealed).filter(|data| {
        !data.is_empty() && !data.contains(&b'\r') && std::str::from_utf8(data).is_ok()
    })
}

/// The longest encoded frame whose decrypted value is `plain` bytes long.
pub(crate) fn encoded_frame_len(plain: usize) -> usize {
    plain
        .saturating_add(TAG_BYTES)
        .saturating_mul(4)
        .div_ceil(3)
}
