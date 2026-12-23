//! One `enc1` session of the client: the opening exchange of section 3 and the
//! envelopes of section 4.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::client::error::parse_error_body;
use crate::client::transport::{
    body_too_large, is_event_stream, HttpRequest, HttpResponse, TransportError, MAX_BODY_BYTES,
};
use crate::client::url::request_target;
use crate::encoding::{decode_b64url_fixed, encode_b64url};
use crate::encryption::keys::{random, x25519, x25519_public, Secret, SessionKeys, Transcript};
use crate::encryption::message::{self, Direction, ResponseError};
use crate::error::{codes, JackError};

/// The longest a session is renewed ahead of its end, seconds.
const RENEW_MARGIN_SECONDS: i64 = 30;

pub(super) struct Session {
    pub(super) sid: [u8; 16],
    pub(super) keys: Arc<SessionKeys>,
    /// The session is renewed from this time on.
    pub(super) good_until: i64,
}

pub(super) fn local_error(code: &str, message: &str) -> TransportError {
    TransportError::Protocol(JackError::new(0, code, message))
}

fn client_error(message: &str) -> TransportError {
    TransportError::Client(format!("jack client: {message}"))
}

fn bad_response() -> TransportError {
    local_error(
        codes::ENCRYPTION_BAD_RESPONSE,
        "the encrypted answer is not acceptable",
    )
}

/// The client's half of one opening, with a key used for nothing else.
pub(super) struct Opening {
    private: Secret,
    public: [u8; 32],
}

impl Opening {
    pub(super) fn new() -> Result<Self, TransportError> {
        let private = Secret::new(random().ok_or_else(|| client_error("no randomness"))?);
        let public = x25519_public(&private);
        Ok(Self { private, public })
    }

    /// The `arguments` of `jack.session.open`.
    pub(super) fn arguments(&self) -> Value {
        json!({ "public_key": encode_b64url(&self.public), "suite": "enc1" })
    }

    /// Reads the verified answer; `None` is the signed "not supported" of
    /// section 5.2.
    pub(super) fn finish(
        self,
        response: &HttpResponse,
        request_sig: &str,
        aud: &str,
        client_kid: &str,
        opened_at: i64,
    ) -> Result<Option<Session>, TransportError> {
        if response.status != 200 {
            let (code, _) = parse_error_body(&response.body);
            if response.status == 403 && code == codes::OPERATION_DENIED {
                return Ok(None);
            }
            let code = if code.is_empty() {
                codes::ENCRYPTION_BAD_RESPONSE.to_owned()
            } else {
                code
            };
            return Err(TransportError::Protocol(JackError::new(
                response.status,
                code,
                "the server refused to open an encrypted session",
            )));
        }
        let (sid, server_public, expires_in) =
            open_result(&response.body).ok_or_else(bad_response)?;
        // An all-zero result is an unusable answer like any other.
        let shared = x25519(&self.private, &server_public).ok_or_else(bad_response)?;
        let keys = Transcript {
            aud,
            client_kid,
            request_sig,
            client_public: &self.public,
            server_public: &server_public,
            sid: &sid,
        }
        .derive(&shared);
        let margin = (expires_in / 10).min(RENEW_MARGIN_SECONDS);
        Ok(Some(Session {
            sid,
            keys: Arc::new(keys),
            good_until: opened_at.saturating_add(expires_in - margin),
        }))
    }
}

/// `sid`, the server key and `expires_in` of a successful open result.
fn open_result(body: &[u8]) -> Option<([u8; 16], [u8; 32], i64)> {
    let message: Value = serde_json::from_slice(body).ok()?;
    let result = message.get("result")?;
    if result
        .get("isError")
        .is_some_and(|v| v != &Value::Bool(false))
    {
        return None;
    }
    let structured = result.get("structuredContent")?;
    if structured.get("suite")?.as_str()? != "enc1" {
        return None;
    }
    let bytes = |name: &str, size| decode_b64url_fixed(structured.get(name)?.as_str()?, size).ok();
    let sid = bytes("sid", 16)?.try_into().ok()?;
    let public = bytes("public_key", 32)?.try_into().ok()?;
    let expires_in = structured.get("expires_in")?.as_i64()?;
    (1..=3600)
        .contains(&expires_in)
        .then_some((sid, public, expires_in))
}

/// A `POST` ready to be encrypted: the outer headers and the plaintext.
pub(super) struct Prepared {
    url: String,
    target: String,
    headers: Vec<(String, String)>,
    plaintext: Vec<u8>,
}

impl Prepared {
    /// Moves the `Mcp-*` headers inside. Refuses locally, before anything is
    /// signed or sent, what the envelope cannot carry.
    pub(super) fn new(req: &HttpRequest) -> Result<Self, TransportError> {
        let target = request_target(&req.url).map_err(|e| TransportError::Client(e.to_string()))?;
        let mut outer = Vec::with_capacity(req.headers.len() + 1);
        let mut inner = Vec::new();
        for (name, value) in &req.headers {
            let lower = name.to_ascii_lowercase();
            if message::is_protected(&lower, Direction::Request) {
                inner.push((lower, value.clone()));
            } else if lower != "content-type" {
                outer.push((name.clone(), value.clone()));
            }
        }
        outer.push(("Content-Type".to_owned(), message::CONTENT_TYPE.to_owned()));
        let plaintext = message::encode_plaintext(&inner, &req.body, Direction::Request)
            .ok_or_else(|| {
                local_error(
                    codes::ENCRYPTION_REQUIRED,
                    "the MCP headers cannot be encrypted",
                )
            })?;
        Ok(Self {
            url: req.url.clone(),
            target,
            headers: outer,
            plaintext,
        })
    }

    /// The envelope under a fresh message id; resends are encrypted anew.
    pub(super) fn seal(&self, session: &Session) -> Result<HttpRequest, TransportError> {
        let mid = random().ok_or_else(|| client_error("no randomness"))?;
        let body = message::seal_request(
            &session.keys.c2s,
            &session.sid,
            &mid,
            "POST",
            &self.target,
            &self.plaintext,
        )
        .ok_or_else(|| client_error("the request is too large to encrypt"))?;
        Ok(HttpRequest {
            method: "POST".to_owned(),
            url: self.url.clone(),
            headers: self.headers.clone(),
            body,
        })
    }
}

/// Whether a refusal says a new session is due.
fn is_session_unknown(response: &HttpResponse) -> bool {
    response.status == 409
        && parse_error_body(&response.body).0 == codes::ENCRYPTION_SESSION_UNKNOWN
}

/// The signed plain refusals of section 6, steps 1-4: the only plain answers
/// with a body.
fn is_plain_refusal(response: &HttpResponse) -> bool {
    let (code, _) = parse_error_body(&response.body);
    matches!(
        (response.status, code.as_str()),
        (400, codes::INVALID_REQUEST)
            | (409, codes::ENCRYPTION_SESSION_UNKNOWN)
            | (400, codes::DECRYPTION_FAILED)
            | (
                503,
                "durability_unavailable" | "state_changed" | "capacity_exhausted" | "clock_unsafe"
            )
    )
}

/// The answer to an encrypted request: what the caller gets, and whether it is
/// the signed plain word that the request was not executed for want of a
/// session. An application's own `409` of the same code arrives encrypted and
/// is never that.
pub(super) struct Answer {
    pub(super) response: HttpResponse,
    pub(super) resend: bool,
}

impl Answer {
    fn done(response: HttpResponse) -> Self {
        Self {
            response,
            resend: false,
        }
    }
}

/// The answer to an encrypted request, already verified: decrypted, with the
/// protected headers back in place.
pub(super) fn open_answer(
    session: &Session,
    request_sig: &[u8; 64],
    mut response: HttpResponse,
    refuse_stream: bool,
) -> Result<Answer, TransportError> {
    // Outer MCP headers are unauthenticated and never used.
    response
        .headers
        .retain(|(n, _)| !message::is_protected(&n.to_ascii_lowercase(), Direction::Request));
    if response.body.is_empty() {
        return Ok(Answer::done(response));
    }
    let plaintext = match message::open_response(
        &session.keys.s2c,
        &session.sid,
        request_sig,
        response.status,
        &response.body,
    ) {
        Ok(plaintext) => plaintext,
        Err(ResponseError::Plaintext) if is_plain_refusal(&response) => {
            let resend = is_session_unknown(&response);
            return Ok(Answer { response, resend });
        }
        Err(ResponseError::Plaintext) => {
            return Err(local_error(
                codes::ENCRYPTION_PLAINTEXT_RESPONSE,
                "an answer that had to be encrypted is not",
            ))
        }
        Err(ResponseError::Bad) => return Err(bad_response()),
    };
    let decoded =
        message::decode_plaintext(&plaintext, Direction::Response).ok_or_else(bad_response)?;
    // The answer cap is that of the body the caller gets.
    if decoded.body.len() > MAX_BODY_BYTES {
        return Err(body_too_large());
    }
    response
        .headers
        .retain(|(n, _)| !n.eq_ignore_ascii_case("content-type"));
    response.headers.extend(decoded.headers);
    response.body = decoded.body.to_vec();
    if refuse_stream && is_event_stream(response.header_values("Content-Type")) {
        return Err(TransportError::Streaming);
    }
    Ok(Answer::done(response))
}
