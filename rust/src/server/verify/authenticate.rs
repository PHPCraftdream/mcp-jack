//! Phase 1 of the pipeline: authentication (spec 01 section 4) and then the
//! body classification (spec 02 section 2). They are separate steps because an
//! `enc1` envelope is authenticated as received and classified after it was
//! decrypted, with the same authenticated result.

use super::body::{classify_body, MessageKind, RpcMessage};
use super::pending::{PendingAction, PendingState};
use super::{
    enrollment_key, entry_active, fail, rejection_from, Authentication, PendingRequest, Request,
    Verifier, VerifyResult, INVALID_BODY_MESSAGE, TOOL_ENROLL,
};
use crate::auth_header::{parse_request_auth, RequestAuth};
use crate::encoding::decode_b64url_fixed;
use crate::error::codes;
use crate::server::durable_admission::{reserve_durable, CallerSnapshot};
use crate::server::nonce::NonceDecision;
use crate::server::state::RegistryEntry;
use crate::signing::request_signing_string;
use std::sync::Arc;

/// The tool that opens an encrypted session.
pub(crate) const TOOL_SESSION_OPEN: &str = "jack.session.open";

/// The calls a `required` side sends and accepts unencrypted (enc1 section 5.3).
pub(crate) fn exempt_from_encryption(method: &str, body: &[u8]) -> bool {
    method == "POST"
        && classify_body(body)
            .and_then(|msg| msg.tool)
            .is_some_and(|tool| tool == TOOL_SESSION_OPEN || tool == TOOL_ENROLL)
}

/// A request that passed steps 1-8 and was not classified yet.
pub(crate) struct Signed {
    pub(crate) res: VerifyResult,
    pub(crate) auth: RequestAuth,
    pub(crate) now: i64,
    pub(crate) caller: Option<RegistryEntry>,
}

impl Verifier {
    /// Phase 1: steps 1-8 of spec 01 section 4 (parse, key resolution, window,
    /// signature, durable reservation or nonce record) plus the body
    /// classification of spec 02 section 2. Stops at the first failing step; a
    /// rejection never reveals more than its code.
    ///
    /// NO native tool runs and NO audit event is written here: a caller that
    /// refuses the request afterwards (the modern rules `S1`-`S12` of spec 04)
    /// has produced no side effect beyond the recorded nonce or the committed
    /// durable reservation, which is exactly what the one-shot path consumed
    /// before it authorized as well.
    pub fn authenticate(&self, req: &Request) -> Authentication {
        match self.authenticate_signature(req) {
            Ok(signed) => self.classify(req, signed),
            Err(res) => Authentication::Refused(res),
        }
    }

    /// Steps 1-8 alone; the body is only hashed.
    // allow(result_large_err): the Err arm is the rare rejection path.
    #[allow(clippy::result_large_err)]
    pub(crate) fn authenticate_signature(&self, req: &Request) -> Result<Signed, VerifyResult> {
        let now = (self.cfg.now)();
        let effective = self.effective_now(now);
        let auth_values: Vec<&str> = req.auth_values.iter().map(String::as_str).collect();

        let auth = match parse_request_auth(&auth_values) {
            Ok(auth) => auth,
            Err(err) => return Err(rejection_from(&err)),
        };

        // Step 4-5: resolve the verify key — either the registered entry or,
        // via the enrollment exception, a valid submitted key hashing to kid.
        let caller = self.cfg.state.lookup(&auth.kid);
        let verify_key = match caller.as_ref() {
            Some(entry) => {
                if !entry_active(entry, effective) {
                    return Err(fail(
                        VerifyResult::default(),
                        401,
                        codes::KEY_INACTIVE,
                        "key is not active",
                    ));
                }
                match decode_b64url_fixed(&entry.public_key, 32) {
                    Ok(key) => key,
                    // Registry data is operator-owned; a malformed key there
                    // is a server fault, not a client rejection.
                    Err(_) => {
                        return Err(fail(
                            VerifyResult::default(),
                            500,
                            "internal_error",
                            "registry holds an invalid public key",
                        ))
                    }
                }
            }
            None => enrollment_key(
                req,
                &auth,
                &self.cfg.aud,
                self.cfg.state.as_ref(),
                effective,
            )?,
        };

        // Step 6: window. abs_diff cannot overflow where `now - ts` would.
        let window = self.window();
        if effective.abs_diff(auth.ts) > window.unsigned_abs() {
            return Err(fail(
                VerifyResult::default(),
                401,
                codes::TIMESTAMP_OUT_OF_WINDOW,
                "timestamp is outside the acceptance window",
            ));
        }

        // Step 7: signature. The parser already checked the sig encoding;
        // the branch is kept to mirror Go and survive refactors.
        let sig = match decode_b64url_fixed(&auth.sig, 64) {
            Ok(sig) => sig,
            Err(_) => {
                return Err(fail(
                    VerifyResult::default(),
                    401,
                    codes::BAD_SIGNATURE,
                    "malformed signature",
                ))
            }
        };
        let signing = request_signing_string(
            &req.method,
            &req.target,
            &self.cfg.aud,
            &auth.kid,
            auth.ts,
            &auth.nonce,
            &req.body,
        );
        if !crate::ed25519::verify(&verify_key, signing.as_bytes(), &sig) {
            return Err(fail(
                VerifyResult::default(),
                401,
                codes::BAD_SIGNATURE,
                "signature does not verify",
            ));
        }

        // Candidate durable profile: reserve AFTER signature verification and
        // BEFORE any authorization/state change/dispatch (spec section 2); the
        // volatile store below is skipped. The committed lease is finished by
        // the HTTP adapter after the response is produced, or by the `Drop` of
        // a pending request that is never dispatched.
        if let Some(store) = self.durable.as_ref() {
            if self.durable_window_invalid {
                return Err(fail(
                    VerifyResult::default(),
                    500,
                    "internal_error",
                    "server: durable window must be between 1 and 120 seconds",
                ));
            }
            let snapshot = match caller.as_ref() {
                Some(entry) => CallerSnapshot::registered(entry.clone()),
                None => CallerSnapshot::enrolled(auth.kid.clone()),
            };
            let window = self.window();
            let outcome = reserve_durable(
                store,
                &auth,
                &signing,
                window,
                snapshot,
                Arc::clone(&self.cfg.state),
                &self.cfg.now,
            );
            return match outcome.final_now {
                Some(now) => Ok(Signed {
                    res: outcome.result,
                    auth,
                    now,
                    caller,
                }),
                None => Err(outcome.result),
            };
        }

        // Step 8: the nonce is recorded only after the signature verified, so
        // requests that fail verification cannot fill the cache (spec 01 section 4).
        match self
            .cfg
            .nonces
            .admit_nonce(&auth.kid, &auth.nonce, effective, auth.ts + window)
        {
            Ok(NonceDecision::Recorded) => {}
            Ok(NonceDecision::Replay) => {
                return Err(fail(
                    VerifyResult::default(),
                    401,
                    codes::REPLAYED_NONCE,
                    "nonce was already used",
                ));
            }
            Err(_) => {
                return Err(fail(
                    VerifyResult::default(),
                    503,
                    "durability_unavailable",
                    "nonce admission unavailable",
                ));
            }
        }

        let res = VerifyResult {
            kid: auth.kid.clone(),
            nonce_recorded: true,
            request_sig: auth.sig.clone(),
            ..Default::default()
        };
        Ok(Signed {
            res,
            auth,
            now: effective,
            caller,
        })
    }

    /// Phase 1 tail: the body shape rules of spec 02 section 2 on top of an
    /// authenticated result, producing either the body rejection or the
    /// dispatch action of a [`PendingRequest`].
    pub(crate) fn classify(&self, req: &Request, signed: Signed) -> Authentication {
        let Signed {
            mut res,
            auth,
            now,
            caller,
        } = signed;
        let auth = &auth;
        // A body to classify exists only on `POST` (spec 02 section 2 item 2),
        // so a non-`POST` request carries no JSON-RPC here. The HTTP adapter
        // refuses a non-`GET`/non-`POST` method before verification in the
        // legacy profile; the modern profile answers it with the signed 405 of
        // spec 04 `S2` after the era decision instead.
        if req.method != "POST" {
            return self.pending(PendingAction::Forward, res, auth, now, caller);
        }

        let Some(msg) = classify_body(&req.body) else {
            return Authentication::Refused(fail(
                res,
                400,
                codes::INVALID_REQUEST,
                INVALID_BODY_MESSAGE,
            ));
        };
        res.rpc_id = msg.id;
        if msg.kind == MessageKind::Response {
            return self.pending(PendingAction::Forward, res, auth, now, caller);
        }
        let RpcMessage {
            tool, arguments, ..
        } = msg;
        if let Some(tool) = &tool {
            res.tool = tool.clone();
        }

        // Only a jack.* tool is a candidate for the native lane; everything
        // else is ordinary MCP traffic and gets forwarded unchanged.
        match tool.filter(|t| t.starts_with("jack.")) {
            Some(tool) => {
                // Set BEFORE any denial: a denied native call is still native.
                res.native = true;
                self.pending(
                    PendingAction::Native { tool, arguments },
                    res,
                    auth,
                    now,
                    caller,
                )
            }
            None => self.pending(PendingAction::Forward, res, auth, now, caller),
        }
    }

    /// Wraps a classified request as the pending half of [`Authentication`],
    /// stamped with this verifier's issuer id.
    fn pending(
        &self,
        action: PendingAction,
        res: VerifyResult,
        auth: &RequestAuth,
        now: i64,
        caller: Option<RegistryEntry>,
    ) -> Authentication {
        Authentication::Pending(PendingRequest {
            issuer: self.issuer,
            state: Some(PendingState {
                res,
                kid: auth.kid.clone(),
                ts: auth.ts,
                now,
                aud: self.cfg.aud.clone(),
                caller,
                action,
            }),
        })
    }
}
