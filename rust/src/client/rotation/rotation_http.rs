//! Candidate rotation HTTP client: one explicit signed `jack.server.key`
//! page POST per call (Go: client/rotation/http.go; TS: rotation-http.ts +
//! rotation-http-wire.ts). Same URL policy, TLS policy and no-follow rules as
//! the shared HttpTransport; no proxy, retry, pagination or hidden refresh.

use crate::client::auth::{random_nonce, sign_request};
use crate::client::http_transport::HttpTransport;
use crate::client::signer::Signer;
use crate::client::transport::{
    system_clock, HttpRequest, HttpResponse, TransportError, ENVELOPE_OVERHEAD_BYTES,
    MAX_BODY_BYTES,
};
use crate::client::url;
use crate::client::{ClientEncryption, Wire};
use crate::encryption::Encryption;
use crate::error::JackError;
use crate::rotation::{
    Checkpoint, OwnedBinding, ResultCursor, RotationController, RotationError,
    RotationRefreshError, RotationRefreshResult, RotationResponse, RotationTrustStore,
    TrustSnapshot, MAX_ORDINAL, MAX_RESULT_BODY_BYTES, MAX_RETAINED_KEYS,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Request-side sanity bound (Go: exchange refuses len(body) > 1<<20).
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;
/// The constructor accepts only a deadline of 1..=30 seconds (Go: NewHTTP).
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

fn refuse(code: &'static str) -> RotationError {
    RotationError { code }
}

/// RotationError -> sanitized JackError, like the controller store_error.
fn gate(error: RotationError) -> JackError {
    JackError::new(0, error.code, "rotation response refused")
}

fn signed_time(value: u64) -> Result<i64, RotationError> {
    i64::try_from(value).map_err(|_| refuse("rotation_clock_unavailable"))
}

/// Pre-send bounded state check (Go: capacityValid); the controller repeats it
/// after the response on a fresh guard.
fn capacity_valid(snapshot: &TrustSnapshot, now: u64) -> bool {
    if snapshot.revision == 0
        || snapshot.revision > MAX_ORDINAL
        || snapshot.keys.len() > MAX_RETAINED_KEYS
    {
        return false;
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
    pending <= 128 && retired <= 1024
}

/// Fixed JSON-RPC envelope; id = 1, expected response id "1" (Go/TS parity).
fn refresh_body(after_ordinal: u64, after_hash: &str) -> Vec<u8> {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "jack.server.key",
            "arguments": {
                "after_ordinal": after_ordinal,
                "after_hash": after_hash,
            },
        },
    })
    .to_string()
    .into_bytes()
}

/// Caller-pinned profile (the same independent values as RotationStoreOptions),
/// signer, and bounded deadline. The store stays caller-owned: each call takes
/// `&mut store` and holds no borrow between calls.
pub struct RotationHttpClient {
    binding: OwnedBinding,
    window: u64,
    checkpoint: Checkpoint,
    /// Origin-form target, byte-for-byte as configured (path?query, no fragment).
    target: String,
    signer: Arc<dyn Signer>,
    transport: HttpTransport,
    timeout: Duration,
    encryption: ClientEncryption,
}

impl RotationHttpClient {
    /// Pins profile and builds the shared-policy HttpTransport; no store access.
    pub fn new(
        binding: OwnedBinding,
        window: u64,
        checkpoint: Checkpoint,
        signer: Arc<dyn Signer>,
        timeout: Duration,
    ) -> Result<Self, RotationError> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(refuse("rotation_state_unknown"));
        }
        if !(1..=120).contains(&window) {
            return Err(refuse("rotation_state_unknown"));
        }
        // The mode is set later; every request checks the endpoint under it.
        if url::check_syntax(&binding.endpoint).is_err() {
            return Err(refuse("rotation_state_unknown"));
        }
        let target = match url::request_target(&binding.endpoint) {
            Ok(target) => target,
            Err(_) => return Err(refuse("rotation_state_unknown")),
        };
        let transport = match HttpTransport::builder().timeout(timeout).build() {
            Ok(transport) => transport,
            Err(_) => return Err(refuse("rotation_state_unknown")),
        };
        Ok(Self {
            binding,
            window,
            checkpoint,
            target,
            signer,
            transport,
            timeout,
            encryption: ClientEncryption::new(Encryption::Off),
        })
    }

    /// The `enc1` setting, [`Encryption::Off`] by default; forgets any session.
    /// An `http` endpoint on another host needs [`Encryption::Required`].
    pub fn with_encryption(mut self, mode: Encryption) -> Self {
        self.encryption = ClientEncryption::new(mode);
        self
    }

    /// Transport failures never look like a trust outcome (Go:
    /// ErrRequestUnavailable); a stream cannot be fully read, hence cannot be
    /// verified.
    fn wire_error(error: TransportError) -> JackError {
        match error {
            TransportError::Streaming => {
                JackError::new(0, "rotation_result_invalid", "rotation response refused")
            }
            TransportError::Protocol(error) => error,
            _ => JackError::new(
                0,
                "rotation_request_unavailable",
                "rotation response refused",
            ),
        }
    }

    /// Signs one request with the store's time, sends it once and returns the
    /// unverified answer. `Jack-Auth` is added here.
    fn post<C: FnMut() -> Result<u64, RotationError>>(
        &self,
        store: &mut RotationTrustStore<C>,
        snapshot: &TrustSnapshot,
        mut request: HttpRequest,
        limit: usize,
        deadline: Instant,
    ) -> Result<RotationResponse, JackError> {
        if request.body.len() > MAX_REQUEST_BODY_BYTES {
            return Err(gate(refuse("rotation_result_invalid")));
        }
        // Fresh durable guard sample; Go signs with its HighWater.
        let clock = store.check_snapshot_clock(snapshot).map_err(gate)?;
        if !capacity_valid(snapshot, clock.high_water) {
            return Err(gate(refuse("rotation_state_changed")));
        }
        let ts = signed_time(clock.high_water).map_err(gate)?;
        let nonce = random_nonce()
            .map_err(|_| refuse("rotation_state_unknown"))
            .map_err(gate)?;
        let signed = sign_request(
            self.signer.as_ref(),
            &self.binding.aud,
            "POST",
            &self.target,
            &request.body,
            &nonce,
            ts,
        )
        .map_err(|_| gate(refuse("rotation_state_unknown")))?;
        // TS dispatch re-check (rotation-http.ts send()): signer callback must
        // not send a request after store lifetime loss.
        let dispatch = store.check_snapshot_clock(snapshot).map_err(gate)?;
        if !capacity_valid(snapshot, dispatch.high_water) {
            return Err(gate(refuse("rotation_state_changed")));
        }
        let dispatch_now = signed_time(dispatch.high_water).map_err(gate)?;
        if dispatch_now.abs_diff(ts) > snapshot.window {
            return Err(gate(refuse("timestamp_out_of_window")));
        }
        // Before `MCP-Protocol-Version`, where it stays with encryption off.
        let at = request
            .headers
            .iter()
            .position(|(name, _)| name == "MCP-Protocol-Version")
            .unwrap_or(request.headers.len());
        request
            .headers
            .insert(at, ("Jack-Auth".to_owned(), signed.header_value));
        let response = self
            .transport
            .round_trip_until(request, deadline)
            .map_err(Self::wire_error)?;
        // Strict status/header handling (rotation-http-wire.ts exchange()).
        // HttpTransport never follows redirects; the whole 3xx range is
        // refused (Go: ErrRedirectRefused).
        if (300..400).contains(&response.status) {
            return Err(gate(refuse("rotation_redirect_refused")));
        }
        if response.header("Content-Encoding").is_some() {
            return Err(gate(refuse("rotation_result_invalid")));
        }
        // HttpTransport already buffers/caps at 1 MiB internally; the per-call
        // limit is checked here.
        if response.body.len() > limit {
            return Err(gate(refuse("rotation_result_invalid")));
        }
        Ok(RotationResponse {
            status: i64::from(response.status),
            headers: response
                .header_values("Jack-Auth")
                .into_iter()
                .map(str::to_owned)
                .collect(),
            request_signature: signed.auth.sig,
            body: response.body,
        })
    }

    fn request(&self, body: Vec<u8>) -> HttpRequest {
        let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        HttpRequest {
            method: "POST".to_owned(),
            url: self.binding.endpoint.clone(),
            headers: vec![
                header("Connection", "close"),
                header("Accept-Encoding", "identity"),
                header("Accept", "application/json, text/event-stream"),
                header("Content-Type", "application/json"),
                header("MCP-Protocol-Version", "2025-11-25"),
            ],
            body,
        }
    }

    /// One call, inside a session when the mode says so. Returns the signed
    /// answer as received, the page decrypted from it if it was an envelope,
    /// and the requested cursor.
    fn refresh_wire<C: FnMut() -> Result<u64, RotationError>>(
        &self,
        store: &mut RotationTrustStore<C>,
    ) -> Result<(RotationResponse, Option<Vec<u8>>, ResultCursor), JackError> {
        let (snapshot, _) = store.snapshot().map_err(gate)?;
        // Pinned-profile drift check (Go: state()). Checkpoint has no
        // PartialEq, so the five fields are compared manually.
        if snapshot.binding != self.binding
            || snapshot.window != self.window
            || snapshot.checkpoint.ordinal != self.checkpoint.ordinal
            || snapshot.checkpoint.hash != self.checkpoint.hash
            || snapshot.checkpoint.kid != self.checkpoint.kid
            || snapshot.checkpoint.public_key != self.checkpoint.public_key
            || snapshot.checkpoint.published_at != self.checkpoint.published_at
        {
            return Err(gate(refuse("rotation_state_unknown")));
        }
        let body = refresh_body(snapshot.head.ordinal, &snapshot.head.hash);
        // One deadline for the opening, the call and its one resend.
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| gate(refuse("rotation_state_unknown")))?;
        let mut wire = RotationWire {
            client: self,
            store,
            snapshot: &snapshot,
            deadline,
            last: None,
        };
        let reply = self
            .encryption
            .round_trip(&mut wire, self.request(body))
            .map_err(Self::wire_error)?;
        let response = wire
            .last
            .ok_or_else(|| gate(refuse("rotation_request_unavailable")))?;
        // An envelope never equals its plaintext.
        let plain = (reply.body != response.body).then_some(reply.body);
        if plain.as_ref().unwrap_or(&response.body).len() > MAX_RESULT_BODY_BYTES {
            return Err(gate(refuse("rotation_result_invalid")));
        }
        Ok((response, plain, snapshot.head))
    }

    /// Exactly one `jack.server.key` page for the current ACKed cursor and the
    /// controller's acceptance of it. No pagination and no reset; the response
    /// never extends trust by itself. With encryption on the call may be preceded
    /// by `jack.session.open` and, after `encryption_session_unknown`, repeated
    /// once. An error does not roll back an already-confirmed ACK
    /// ([`RotationRefreshError::Committed`]).
    pub fn refresh<C: FnMut() -> Result<u64, RotationError>>(
        &self,
        store: &mut RotationTrustStore<C>,
    ) -> Result<RotationRefreshResult, RotationRefreshError> {
        let (response, plain, cursor) = self.refresh_wire(store)?;
        let mut controller = RotationController::new(store)?;
        controller.accept_opened(response, plain, b"1", &cursor)
    }

    /// Only the wire half: one POST and the raw RotationResponse (status,
    /// Jack-Auth header values, request signature, body) plus the requested cursor —
    /// for caller-owned controller handling. Refused with `encryption_required`,
    /// before anything is signed, unless the mode is off: a signed envelope and
    /// its plaintext do not fit one [`RotationResponse`]. Use [`Self::refresh`].
    pub fn refresh_response<C: FnMut() -> Result<u64, RotationError>>(
        &self,
        store: &mut RotationTrustStore<C>,
    ) -> Result<(RotationResponse, ResultCursor), JackError> {
        if self.encryption.mode() != Encryption::Off {
            return Err(gate(refuse("encryption_required")));
        }
        let (response, _, cursor) = self.refresh_wire(store)?;
        Ok((response, cursor))
    }
}

/// The rotation client as the wire of its sessions: the store's time signs, and
/// every answer is verified against the rotation-known server keys.
struct RotationWire<'a, C: FnMut() -> Result<u64, RotationError>> {
    client: &'a RotationHttpClient,
    store: &'a mut RotationTrustStore<C>,
    snapshot: &'a TrustSnapshot,
    deadline: Instant,
    /// The answer to the last request that was not an opening, as received.
    last: Option<RotationResponse>,
}

impl<C: FnMut() -> Result<u64, RotationError>> RotationWire<'_, C> {
    fn post(
        &mut self,
        request: HttpRequest,
        limit: usize,
    ) -> Result<RotationResponse, TransportError> {
        self.client
            .post(self.store, self.snapshot, request, limit, self.deadline)
            .map_err(TransportError::Protocol)
    }

    fn verified(
        &mut self,
        response: &RotationResponse,
    ) -> Result<(HttpResponse, String), TransportError> {
        let copy = RotationResponse {
            status: response.status,
            headers: response.headers.clone(),
            request_signature: response.request_signature.clone(),
            body: response.body.clone(),
        };
        let body = RotationController::new(self.store)
            .and_then(|mut controller| controller.verify_response(copy))
            .map_err(TransportError::Protocol)?;
        Ok((
            answer(response.status, body)?,
            response.request_signature.clone(),
        ))
    }
}

fn answer(status: i64, body: Vec<u8>) -> Result<HttpResponse, TransportError> {
    let status = u16::try_from(status)
        .map_err(|_| TransportError::Protocol(gate(refuse("rotation_result_invalid"))))?;
    Ok(HttpResponse::new(status, Vec::new(), body))
}

impl<C: FnMut() -> Result<u64, RotationError>> Wire for RotationWire<'_, C> {
    fn now(&self) -> i64 {
        (system_clock())()
    }

    fn aud(&self) -> &str {
        &self.client.binding.aud
    }

    fn kid(&self) -> &str {
        self.client.signer.kid()
    }

    fn open(&mut self, request: HttpRequest) -> Result<(HttpResponse, String), TransportError> {
        let response = self.post(request, MAX_BODY_BYTES)?;
        self.verified(&response)
    }

    fn send(&mut self, request: HttpRequest) -> Result<(HttpResponse, String), TransportError> {
        let limit = MAX_RESULT_BODY_BYTES + ENVELOPE_OVERHEAD_BYTES;
        let response = self.post(request, limit)?;
        let verified = self.verified(&response);
        self.last = Some(response);
        verified
    }

    fn plain(&mut self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        // A page is verified by the controller when it is accepted. A refusal is
        // verified here too: it may change what the next call does.
        let response = self.post(request, MAX_RESULT_BODY_BYTES)?;
        let reply = if response.status == 403 {
            self.verified(&response)?.0
        } else {
            answer(response.status, response.body.clone())?
        };
        self.last = Some(response);
        Ok(reply)
    }

    fn refuse_stream(&self) -> bool {
        false
    }
}
