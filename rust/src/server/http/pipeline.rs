//! What happens to one buffered request: authentication, the `enc1` rules of
//! `candidate/session-encryption.md` sections 5 and 6, the era decision of
//! spec 04 and the dispatch.

use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use http::{HeaderMap, HeaderName, HeaderValue};
use http_body_util::{BodyExt, Full};
use tower_service::Service;

use super::modern::header_fields;
use super::wire::error_body;
use super::{BoxError, JackService};
use crate::encoding::decode_b64url_fixed;
use crate::encryption::message::{self, Direction, ResponseContext};
use crate::encryption::Encryption;
use crate::error::codes;
use crate::server::modern::{
    classify_request, request_era, Era, ModernOutcome, ModernRequest, Profile,
};
use crate::server::sessions::{Opener, OpeningRandom};
use crate::server::verify::{
    exempt_from_encryption, Authentication, PendingRequest, Request, Signed, VerifyResult,
    TOOL_SESSION_OPEN,
};

/// The request as the rules after authentication see it.
struct Admitted {
    parts: http::request::Parts,
    body: Bytes,
    authentication: Authentication,
}

impl<S, ResBody> JackService<S>
where
    S: Service<http::Request<Full<Bytes>>, Response = http::Response<ResBody>>
        + Clone
        + Send
        + 'static,
    S::Error: Send + 'static,
    S::Future: Send + 'static,
    ResBody: BodyExt + Send + 'static,
    ResBody::Error: Into<BoxError>,
{
    pub(super) async fn process(
        &mut self,
        parts: http::request::Parts,
        buffered: Bytes,
        vreq: Request,
        head: bool,
    ) -> Result<http::Response<Full<Bytes>>, S::Error> {
        // The legacy profile without encryption keeps the one-shot path,
        // byte-identical to 0.1.x.
        if self.profile == Profile::Legacy && self.encryption == Encryption::Off {
            let mut res = self.verifier.verify(&vreq);
            let response = if !res.accepted {
                self.reject(&res, head)
            } else if res.native {
                self.native(&res, Era::Legacy, head)
            } else {
                self.forward(parts, buffered, &res, false, head).await?
            };
            // The durable admission is finished only after the response is
            // produced, on every path (Go middleware: `defer res.Done()`).
            res.finish_admission();
            return Ok(response);
        }
        let Admitted {
            parts,
            body,
            authentication,
        } = match self.admit(parts, buffered, &vreq, head) {
            Ok(admitted) => admitted,
            Err(response) => return Ok(response),
        };
        let method = vreq.method;
        let target = vreq.target;
        let response = match authentication {
            Authentication::Refused(mut res) => {
                // The verifier emits the 0.1.x generic body message on
                // every profile, so the legacy bytes (and their
                // signatures) stay untouched. On the era-aware profiles a
                // body-classification refusal is replaced by the fixed
                // message of spec 04 `S6` when the engine, asked with the
                // same profile/method/target/headers/body, reports
                // `ClassificationRefusal` AND the era it decides for the
                // same request is modern. The classification runs BEFORE
                // `S3`, so a legacy-era request under `Both` keeps the
                // 0.1.x bytes even though its body triggers the same
                // classification.
                let response =
                    if res.http_status == 400 && res.code == crate::error::codes::INVALID_REQUEST {
                        let headers = header_fields(&parts.headers);
                        let request = ModernRequest {
                            method: &method,
                            target: &target,
                            headers: &headers,
                            body: &body,
                        };
                        match classify_request(self.profile, &request) {
                            ModernOutcome::ClassificationRefusal { message }
                                if request_era(self.profile, &request) == Era::Modern =>
                            {
                                self.invalid_request(&res, message, head)
                            }
                            // Header/era refusals are not body classification,
                            // and the verifier's refusal stands as it is; the
                            // same holds for a legacy-era classification.
                            _ => self.reject(&res, head),
                        }
                    } else {
                        self.reject(&res, head)
                    };
                res.finish_admission();
                response
            }
            Authentication::Pending(pending) => {
                let headers = header_fields(&parts.headers);
                let classified = classify_request(
                    self.profile,
                    &ModernRequest {
                        method: &method,
                        target: &target,
                        headers: &headers,
                        body: &body,
                    },
                );
                match classified {
                    // Unreachable after authentication classified the body;
                    // kept for parity with the engine. The pending request
                    // is answered here, so it must not be dispatched, and
                    // it carries no native effect.
                    ModernOutcome::ClassificationRefusal { message } => {
                        let mut res = pending.into_refusal_base();
                        let response = self.invalid_request(&res, message, head);
                        res.finish_admission();
                        response
                    }
                    ModernOutcome::Refuse(refusal) => {
                        let mut res = pending.into_refusal_base();
                        let response = self.refuse_modern(&res, &refusal, head);
                        res.finish_admission();
                        response
                    }
                    ModernOutcome::Forward { era, headers: _ } => {
                        // Only the modern era filters the inner header
                        // list: `S8` removes the session headers, and the
                        // forward path re-derives exactly that removal
                        // from the ORIGINAL entries so value bytes and
                        // repetition survive. The engine's header list
                        // above is validation input only. A legacy-era
                        // request under `Both` keeps the map as received,
                        // byte-identical to 0.1.x.
                        let modern = era == Era::Modern;
                        let mut res = self.dispatch(pending);
                        let response = if !res.accepted {
                            self.reject(&res, head)
                        } else if res.native {
                            self.native(&res, era, head)
                        } else {
                            self.forward(parts, body, &res, modern, head).await?
                        };
                        res.finish_admission();
                        response
                    }
                }
            }
        };
        Ok(response)
    }

    /// Authenticates the request as received, then applies the mode: an
    /// envelope is opened, and a `required` server refuses anything else but
    /// the two exempt calls. `Err` is the finished refusal.
    // allow(result_large_err): the Err arm is a complete HTTP response.
    #[allow(clippy::result_large_err)]
    fn admit(
        &self,
        parts: http::request::Parts,
        body: Bytes,
        vreq: &Request,
        head: bool,
    ) -> Result<Admitted, http::Response<Full<Bytes>>> {
        if self.encryption == Encryption::Off {
            let authentication = self.verifier.authenticate(vreq);
            return Ok(Admitted {
                parts,
                body,
                authentication,
            });
        }
        let signed = match self.verifier.authenticate_signature(vreq) {
            Ok(signed) => signed,
            Err(res) => {
                return Ok(Admitted {
                    parts,
                    body,
                    authentication: Authentication::Refused(res),
                })
            }
        };
        // Every authenticated request, plain ones included, erases what expired.
        self.sessions
            .purge_expired(self.verifier.effective_now(signed.now));
        if body.starts_with(message::REQUEST_MAGIC) {
            return self.unseal(signed, parts, &body, vreq, head);
        }
        if self.encryption == Encryption::Required && !exempt_from_encryption(&vreq.method, &body) {
            return Err(self.refuse(
                signed,
                403,
                codes::ENCRYPTION_REQUIRED,
                "this server accepts encrypted requests only",
                head,
            ));
        }
        let authentication = self.verifier.classify(vreq, signed);
        Ok(Admitted {
            parts,
            body,
            authentication,
        })
    }

    /// Steps 2-5 of section 6. The refusals of steps 2-4 are signed plain
    /// JSON; after them every answer is encrypted.
    #[allow(clippy::result_large_err)]
    fn unseal(
        &self,
        mut signed: Signed,
        mut parts: http::request::Parts,
        envelope: &[u8],
        vreq: &Request,
        head: bool,
    ) -> Result<Admitted, http::Response<Full<Bytes>>> {
        let Some(sid) = message::request_sid(&vreq.method, envelope) else {
            return Err(self.refuse(
                signed,
                400,
                codes::INVALID_REQUEST,
                "an encrypted request is a POST with a complete envelope",
                head,
            ));
        };
        let now = self.verifier.effective_now(signed.now);
        let Some(keys) = self.sessions.lookup(&sid, &signed.auth.kid, now) else {
            return Err(self.refuse(
                signed,
                409,
                codes::ENCRYPTION_SESSION_UNKNOWN,
                "the encrypted session is unknown",
                head,
            ));
        };
        // The parser already accepted the signature, so its length is 64.
        let request_sig: Option<[u8; 64]> = decode_b64url_fixed(&signed.auth.sig, 64)
            .ok()
            .and_then(|sig| sig.try_into().ok());
        let opened = message::open_request(&keys.c2s, &vreq.method, &vreq.target, envelope);
        let decoded = opened
            .as_deref()
            .and_then(|plain| message::decode_plaintext(plain, Direction::Request))
            .and_then(|plain| Some((protected_headers(&plain.headers)?, plain.body)));
        let (Some((headers, plaintext)), Some(request_sig)) = (decoded, request_sig) else {
            return Err(self.refuse(
                signed,
                400,
                codes::DECRYPTION_FAILED,
                "the request does not decrypt",
                head,
            ));
        };
        let body = Bytes::copy_from_slice(plaintext);
        replace_headers(&mut parts.headers, headers, body.len());
        signed.res.seal = Some(Arc::new(ResponseContext {
            keys,
            sid,
            request_sig,
        }));
        let inner = Request {
            method: vreq.method.clone(),
            target: vreq.target.clone(),
            auth_values: Vec::new(),
            body: body.to_vec(),
        };
        let authentication = self.verifier.classify(&inner, signed);
        Ok(Admitted {
            parts,
            body,
            authentication,
        })
    }

    /// A signed refusal of an authenticated request that is not dispatched.
    fn refuse(
        &self,
        signed: Signed,
        status: u16,
        code: &str,
        text: &str,
        head: bool,
    ) -> http::Response<Full<Bytes>> {
        let mut res = signed.res;
        let body = if head {
            Bytes::new()
        } else {
            Bytes::from(error_body(code, text))
        };
        let response = self.signed(head, status, &res, body);
        res.finish_admission();
        response
    }

    /// The verifier's dispatch, except that `jack.session.open` is answered here
    /// while encryption is on. With it off the tool stays undefined.
    fn dispatch(&self, pending: PendingRequest) -> VerifyResult {
        let mut res = if self.encryption == Encryption::Off {
            self.verifier.dispatch(pending)
        } else {
            match pending.into_call(TOOL_SESSION_OPEN) {
                Ok(call) => {
                    let arguments = match &call.action {
                        crate::server::verify::PendingAction::Native { arguments, .. } => {
                            arguments.as_deref()
                        }
                        _ => None,
                    };
                    let mut res = call.res;
                    let outcome = if res.seal.is_some() {
                        Err(crate::error::JackError::new(
                            403,
                            codes::OPERATION_DENIED,
                            "operation is not permitted",
                        ))
                    } else {
                        // Only an enrollment reaches a tool without a registry
                        // entry, so an opening always has its name.
                        match (call.caller.as_ref(), OpeningRandom::draw()) {
                            (Some(caller), Some(random)) => {
                                let opener = Opener {
                                    aud: &call.aud,
                                    kid: &call.kid,
                                    name: &caller.name,
                                    request_sig: &res.request_sig,
                                    now: self.verifier.effective_now(call.now),
                                };
                                self.sessions.open(&opener, arguments, &random)
                            }
                            _ => Err(crate::error::JackError::new(
                                500,
                                "internal_error",
                                "internal error",
                            )),
                        }
                    };
                    match outcome {
                        Ok(structured) => {
                            res.accepted = true;
                            res.structured = Some(structured);
                        }
                        Err(error) => {
                            res.http_status = error.http_status;
                            res.code = error.code;
                            res.message = error.message;
                        }
                    }
                    res
                }
                Err(pending) => self.verifier.dispatch(pending),
            }
        };
        if res.seal.is_some() {
            if let Some(identity) = res.identity.as_mut() {
                identity.mark_encrypted();
            }
        }
        res
    }

    /// Signs one answer of an opened envelope: the protected headers and the
    /// body become the response envelope. `None` when they cannot be carried.
    pub(super) fn seal_answer(
        context: &ResponseContext,
        status: u16,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<(HeaderMap, Bytes)> {
        // These statuses cannot carry an envelope (section 4.3): the body and
        // whatever belongs inside are dropped, never sent outside.
        let bodiless = matches!(status, 204 | 205 | 304);
        let mut outer = HeaderMap::new();
        let mut protected = Vec::new();
        for (name, value) in headers {
            if !message::is_protected(name.as_str(), Direction::Response) {
                outer.append(name.clone(), value.clone());
            } else if name.as_str() != "mcp-" {
                protected.push((name.as_str().to_owned(), value.to_str().ok()?.to_owned()));
            }
        }
        if bodiless || (protected.is_empty() && body.is_empty()) {
            return Some((outer, Bytes::new()));
        }
        let plaintext = message::encode_plaintext(&protected, body, Direction::Response)?;
        let envelope = message::seal_response(
            &context.keys.s2c,
            &context.sid,
            &crate::encryption::keys::random()?,
            &context.request_sig,
            status,
            &plaintext,
        )?;
        outer.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(message::CONTENT_TYPE),
        );
        Some((outer, envelope.into()))
    }
}

/// The inner headers as typed values.
fn protected_headers(pairs: &[(String, String)]) -> Option<Vec<(HeaderName, HeaderValue)>> {
    pairs
        .iter()
        .map(|(name, value)| {
            Some((
                HeaderName::from_bytes(name.as_bytes()).ok()?,
                HeaderValue::from_str(value).ok()?,
            ))
        })
        .collect()
}

/// Outer `Mcp-*` headers are discarded and the inner ones take their place; the
/// wrapped service sees the decrypted JSON and its length.
fn replace_headers(headers: &mut HeaderMap, inner: Vec<(HeaderName, HeaderValue)>, length: usize) {
    let outer: Vec<HeaderName> = headers
        .keys()
        .filter(|name| message::is_protected(name.as_str(), Direction::Request))
        .cloned()
        .collect();
    for name in outer {
        headers.remove(name);
    }
    for (name, value) in inner {
        headers.append(name, value);
    }
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.remove(TRANSFER_ENCODING);
    if headers.contains_key(CONTENT_LENGTH) {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    }
}

#[cfg(test)]
mod tests;
