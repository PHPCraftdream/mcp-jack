//! The client side of `enc1` (spec `candidate/session-encryption.md`): it sits
//! on the signing transport, so every request the SDK signs passes through it.

mod session;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{json, Value};

use crate::client::modern::build_mirrors;
use crate::client::signer::Signer;
use crate::client::stream::StreamSource;
use crate::client::transport::{
    raw_signature, HttpRequest, HttpResponse, OpenStreamResult, SigningTransport, Transport,
    TransportError,
};
use crate::encryption::Encryption;
use crate::error::codes;
use crate::server::verify::exempt_from_encryption;
use session::{is_session_unknown, local_error, open_answer, Opening, Prepared, Session};

/// How long an `optional` client remembers a verified "not supported".
const UNSUPPORTED_MEMORY_SECONDS: i64 = 3600;
const SESSION_OPEN: &str = "jack.session.open";

/// The outcome of the last opening, shared with the callers that waited for it.
#[derive(Default)]
struct SlotState {
    session: Option<Arc<Session>>,
    failure: Option<TransportError>,
}

#[derive(Default)]
struct Slot {
    attempts: AtomicU64,
    state: Mutex<SlotState>,
}

/// The mode and the sessions of one client object.
pub(crate) struct ClientEncryption {
    mode: Encryption,
    /// One session per signing key and endpoint.
    slots: Mutex<HashMap<(String, String), Arc<Slot>>>,
    /// Endpoints that answered "not supported", with the end of the memory.
    unsupported: Mutex<HashMap<String, i64>>,
    /// Set by the first opened session: no plain request after it.
    opened: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section leaves the value consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unavailable() -> TransportError {
    local_error(
        codes::ENCRYPTION_UNAVAILABLE,
        "the server does not support encryption",
    )
}

/// How one request goes out.
enum Plan {
    Plain,
    Sealed(Prepared),
    /// The envelope cannot carry the headers: the request can only go out in the
    /// clear, after the server verifiably said it does not support `enc1`.
    PlainOnly(TransportError),
}

/// The opening request in the era of the request it precedes. It carries that
/// request's outer headers, which a proxy may need, but of the `Mcp-*` ones only
/// what this very call requires: an MCP session id must never leave unencrypted
/// (spec section 3.1).
fn open_request(like: &HttpRequest, arguments: Value) -> Result<HttpRequest, TransportError> {
    let mut params = json!({ "arguments": arguments, "name": SESSION_OPEN });
    let mut headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    headers.extend(
        like.headers
            .iter()
            .filter(|(name, _)| {
                let name = name.to_ascii_lowercase();
                !["mcp-", "content-", "jack-"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            })
            .cloned(),
    );
    if like.header("Accept").is_none() {
        headers.push((
            "Accept".to_owned(),
            "application/json, text/event-stream".to_owned(),
        ));
    }
    if like.header("Mcp-Method").is_some() {
        let mirrors = build_mirrors(crate::modern::MODERN_MIN, "tools/call", &params)
            .map_err(|e| TransportError::Client(format!("jack client: {e}")))?;
        params["_meta"] = mirrors.meta;
        headers.extend(mirrors.headers);
    } else if let Some(version) = like.header("MCP-Protocol-Version") {
        headers.push(("MCP-Protocol-Version".to_owned(), version.to_owned()));
    }
    let body = json!({ "id": 1, "jsonrpc": "2.0", "method": "tools/call", "params": params });
    Ok(HttpRequest {
        method: "POST".to_owned(),
        url: like.url.clone(),
        headers,
        body: body.to_string().into_bytes(),
    })
}

/// One opening exchange. `None` is the server's signed "not supported".
fn exchange_open<T: Transport>(
    signing: &SigningTransport<T>,
    signer: &dyn Signer,
    opening: Opening,
    request: HttpRequest,
) -> Result<Option<Session>, TransportError> {
    let opened_at = (signing.now)();
    // Verified whatever it declares: an unusable answer is judged by `finish`.
    let (response, request_sig) = signing.signed_round_trip(signer, None, request, false)?;
    opening.finish(
        &response,
        &request_sig,
        &signing.aud,
        signer.kid(),
        opened_at,
    )
}

/// One sealed request and its opened answer.
fn exchange_sealed<T: Transport>(
    signing: &SigningTransport<T>,
    signer: &dyn Signer,
    pinned_ts: Option<i64>,
    prepared: &Prepared,
    session: &Session,
    refuse_stream: bool,
) -> Result<HttpResponse, TransportError> {
    let request = prepared.seal(session)?;
    let (response, request_sig) =
        signing.signed_round_trip(signer, pinned_ts, request, refuse_stream)?;
    open_answer(
        session,
        &raw_signature(&request_sig)?,
        response,
        refuse_stream,
    )
}

/// The exchange of a management command (spec 07 section 6): one opening, one
/// request, nothing repeated. `request` builds the call of a tool.
#[cfg(feature = "commands")]
pub(crate) fn one_shot<T: Transport>(
    signing: &SigningTransport<T>,
    mode: Encryption,
    signer: &dyn Signer,
    pinned_ts: Option<i64>,
    request: HttpRequest,
    build_open: impl FnOnce(Value) -> Option<HttpRequest>,
) -> Result<HttpResponse, TransportError> {
    let plain = |request| {
        signing
            .signed_round_trip(signer, pinned_ts, request, false)
            .map(|(response, _)| response)
    };
    if mode == Encryption::Off || exempt_from_encryption(&request.method, &request.body) {
        return plain(request);
    }
    let prepared = Prepared::new(&request)?;
    let opening = Opening::new()?;
    let open = build_open(opening.arguments()).ok_or_else(unavailable)?;
    match exchange_open(signing, signer, opening, open)? {
        Some(session) => exchange_sealed(signing, signer, pinned_ts, &prepared, &session, false),
        None if mode == Encryption::Optional => plain(request),
        None => Err(unavailable()),
    }
}

impl ClientEncryption {
    pub(crate) fn new(mode: Encryption) -> Self {
        Self {
            mode,
            slots: Mutex::new(HashMap::new()),
            unsupported: Mutex::new(HashMap::new()),
            opened: AtomicBool::new(false),
        }
    }

    /// Decides from the request itself; a refusal here has signed and sent
    /// nothing.
    fn plan(&self, req: &HttpRequest, now: i64) -> Result<Plan, TransportError> {
        if self.mode == Encryption::Off || exempt_from_encryption(&req.method, &req.body) {
            return Ok(Plan::Plain);
        }
        let may_be_plain = self.mode == Encryption::Optional && !self.opened.load(Ordering::SeqCst);
        if req.method != "POST" {
            return if may_be_plain {
                Ok(Plan::Plain)
            } else {
                Err(local_error(
                    codes::ENCRYPTION_REQUIRED,
                    "only a POST can be encrypted",
                ))
            };
        }
        if may_be_plain && self.remembered_unsupported(&req.url, now) {
            return Ok(Plan::Plain);
        }
        match Prepared::new(req) {
            Ok(prepared) => Ok(Plan::Sealed(prepared)),
            Err(refusal) if may_be_plain => Ok(Plan::PlainOnly(refusal)),
            Err(refusal) => Err(refusal),
        }
    }

    fn remembered_unsupported(&self, url: &str, now: i64) -> bool {
        lock(&self.unsupported).get(url).is_some_and(|t| now < *t)
    }

    /// Erases the keys of ended sessions, of other keys and endpoints too. A
    /// slot busy opening is skipped: its holder replaces the session anyway.
    fn erase_ended(&self, now: i64) {
        for slot in lock(&self.slots).values() {
            if let Ok(mut state) = slot.state.try_lock() {
                if state.session.as_ref().is_some_and(|s| now >= s.good_until) {
                    state.session = None;
                }
            }
        }
    }

    fn slot(&self, kid: &str, url: &str) -> Arc<Slot> {
        let mut slots = lock(&self.slots);
        Arc::clone(slots.entry((kid.to_owned(), url.to_owned())).or_default())
    }

    /// The live session of this key and endpoint, opening one if needed.
    /// `None` means the request goes out in the clear.
    fn session<T: Transport>(
        &self,
        signing: &SigningTransport<T>,
        signer: &dyn Signer,
        like: &HttpRequest,
    ) -> Result<Option<Arc<Session>>, TransportError> {
        self.erase_ended((signing.now)());
        let slot = self.slot(signer.kid(), &like.url);
        let seen = slot.attempts.load(Ordering::SeqCst);
        // Held across the opening, so concurrent first requests share it.
        let mut state = lock(&slot.state);
        let now = (signing.now)();
        if let Some(session) = state.session.as_ref().filter(|s| now < s.good_until) {
            return Ok(Some(Arc::clone(session)));
        }
        state.session = None;
        let may_be_plain = self.mode == Encryption::Optional && !self.opened.load(Ordering::SeqCst);
        // A caller that waited for a "not supported" opening takes its answer.
        if may_be_plain && self.remembered_unsupported(&like.url, now) {
            return Ok(None);
        }
        if slot.attempts.load(Ordering::SeqCst) != seen {
            if let Some(failure) = &state.failure {
                return Err(failure.clone());
            }
        }
        let outcome = Opening::new().and_then(|opening| {
            let request = open_request(like, opening.arguments())?;
            exchange_open(signing, signer, opening, request)
        });
        let outcome = outcome.and_then(|session| match session {
            Some(session) => Ok(Some(Arc::new(session))),
            // Only a verified refusal reaches here, and only an `optional`
            // client that never had a session may continue in the clear.
            None if self.mode == Encryption::Optional && !self.opened.load(Ordering::SeqCst) => {
                let until = now.saturating_add(UNSUPPORTED_MEMORY_SECONDS);
                lock(&self.unsupported).insert(like.url.clone(), until);
                Ok(None)
            }
            None => Err(unavailable()),
        });
        state.failure = outcome.as_ref().err().cloned();
        if let Ok(Some(session)) = &outcome {
            state.session = Some(Arc::clone(session));
            self.opened.store(true, Ordering::SeqCst);
        }
        slot.attempts.fetch_add(1, Ordering::SeqCst);
        outcome
    }

    /// Forgets a session the server no longer knows, unless another caller
    /// already replaced it.
    fn discard(&self, signer: &dyn Signer, url: &str, stale: &Session) {
        let slot = self.slot(signer.kid(), url);
        let mut state = lock(&slot.state);
        if state.session.as_ref().is_some_and(|s| s.sid == stale.sid) {
            state.session = None;
        }
    }

    pub(crate) fn round_trip_as<T: Transport>(
        &self,
        signing: &SigningTransport<T>,
        signer: &dyn Signer,
        pinned_ts: Option<i64>,
        req: HttpRequest,
    ) -> Result<HttpResponse, TransportError> {
        let prepared = match self.plan(&req, (signing.now)())? {
            Plan::Plain => return signing.round_trip_as(signer, pinned_ts, req),
            Plan::Sealed(prepared) => prepared,
            Plan::PlainOnly(refusal) => {
                return match self.session(signing, signer, &req)? {
                    None => signing.round_trip_as(signer, pinned_ts, req),
                    Some(_) => Err(refusal),
                }
            }
        };
        let mut resent = false;
        loop {
            let Some(session) = self.session(signing, signer, &req)? else {
                return signing.round_trip_as(signer, pinned_ts, req);
            };
            let response = exchange_sealed(signing, signer, pinned_ts, &prepared, &session, true)?;
            if resent || !is_session_unknown(&response) {
                return Ok(response);
            }
            self.discard(signer, &req.url, &session);
            resent = true;
        }
    }

    fn open_stream_as<T: Transport + StreamSource>(
        &self,
        signing: &SigningTransport<T>,
        signer: &dyn Signer,
        req: HttpRequest,
    ) -> Result<OpenStreamResult, TransportError> {
        let prepared = match self.plan(&req, (signing.now)())? {
            Plan::Plain => return signing.open_stream_as(signer, req),
            Plan::Sealed(prepared) => prepared,
            Plan::PlainOnly(refusal) => {
                return match self.session(signing, signer, &req)? {
                    None => signing.open_stream_as(signer, req),
                    Some(_) => Err(refusal),
                }
            }
        };
        let mut resent = false;
        loop {
            let Some(session) = self.session(signing, signer, &req)? else {
                return signing.open_stream_as(signer, req);
            };
            let request = prepared.seal(&session)?;
            let keys = Some(Arc::clone(&session.keys));
            let (result, request_sig) = signing.signed_open_stream(signer, request, keys)?;
            let response = match result {
                OpenStreamResult::Stream(stream) => return Ok(OpenStreamResult::Stream(stream)),
                OpenStreamResult::Response(response) => {
                    open_answer(&session, &raw_signature(&request_sig)?, response, false)?
                }
            };
            if resent || !is_session_unknown(&response) {
                return Ok(OpenStreamResult::Response(response));
            }
            self.discard(signer, &req.url, &session);
            resent = true;
        }
    }
}

/// A [`SigningTransport`] with an `enc1` setting, for callers that plug the
/// transport in directly. With [`Encryption::Off`] it behaves exactly like the
/// transport it wraps.
pub struct EncryptingTransport<T> {
    signing: SigningTransport<T>,
    encryption: ClientEncryption,
}

impl<T: Transport> EncryptingTransport<T> {
    /// Wraps a signing transport. Sessions live as long as this object.
    pub fn new(signing: SigningTransport<T>, mode: Encryption) -> Self {
        Self {
            signing,
            encryption: ClientEncryption::new(mode),
        }
    }

    pub fn mode(&self) -> Encryption {
        self.encryption.mode
    }

    /// The wrapped transport; calling it directly never encrypts.
    pub fn signing(&self) -> &SigningTransport<T> {
        &self.signing
    }

    /// [`SigningTransport::round_trip_as`], encrypted as the mode says.
    pub fn round_trip_as(
        &self,
        signer: &dyn Signer,
        pinned_ts: Option<i64>,
        req: HttpRequest,
    ) -> Result<HttpResponse, TransportError> {
        self.encryption
            .round_trip_as(&self.signing, signer, pinned_ts, req)
    }
}

impl<T: Transport + StreamSource> EncryptingTransport<T> {
    /// [`SigningTransport::open_stream`], encrypted as the mode says.
    pub fn open_stream(&self, req: HttpRequest) -> Result<OpenStreamResult, TransportError> {
        self.open_stream_as(self.signing.signer.as_ref(), req)
    }

    pub fn open_stream_as(
        &self,
        signer: &dyn Signer,
        req: HttpRequest,
    ) -> Result<OpenStreamResult, TransportError> {
        self.encryption.open_stream_as(&self.signing, signer, req)
    }
}

impl<T: Transport> Transport for EncryptingTransport<T> {
    fn round_trip(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.round_trip_as(self.signing.signer.as_ref(), None, req)
    }
}
