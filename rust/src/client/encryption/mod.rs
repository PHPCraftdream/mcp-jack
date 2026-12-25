//! The client side of `enc1` (spec `candidate/session-encryption.md`): it sits
//! on the signing transport, so every request the SDK signs passes through it.

mod exempt;
mod session;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{json, Value};

use crate::client::error::parse_error_body;
use crate::client::modern::build_mirrors;
use crate::client::signer::Signer;
use crate::client::stream::StreamSource;
use crate::client::transport::{
    is_envelope, raw_signature, HttpRequest, HttpResponse, OpenStreamResult, SigningTransport,
    Transport, TransportError,
};
use crate::client::url::{self, UrlRefusal};
use crate::encryption::Encryption;
use crate::error::codes;
use exempt::{is_exempt, with_own_headers};
use session::{local_error, open_answer, Answer, Opening, Prepared, Session};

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

/// The URL policy for one request on the wire. `http` to another host may carry
/// only an envelope or one of the two exempt calls (spec section 5.5), and beside
/// them no `Mcp-*` header that belongs inside. A transport does not know the mode;
/// the callers that do check it first.
pub(crate) fn check_destination(req: &HttpRequest) -> Result<(), TransportError> {
    match url::check(&req.url) {
        Ok(_) => Ok(()),
        Err(UrlRefusal::HttpsRequired) if is_protected(req) => check_credentials(req),
        Err(refusal) => Err(TransportError::Client(refusal.message().to_owned())),
    }
}

fn is_protected(req: &HttpRequest) -> bool {
    let carries = |prefix: &str| {
        req.headers
            .iter()
            .any(|(name, _)| name.to_ascii_lowercase().starts_with(prefix))
    };
    if is_envelope(&req.body) {
        return req.method == "POST" && !carries("mcp-");
    }
    is_exempt(req) && !carries("mcp-session-id")
}

/// Encryption does not cover the outer headers, so none that carries a
/// credential goes over `http` to another host.
fn check_credentials(req: &HttpRequest) -> Result<(), TransportError> {
    if url::check(&req.url) != Err(UrlRefusal::HttpsRequired) {
        return Ok(());
    }
    let credential = req.headers.iter().find(|(name, _)| {
        ["authorization", "proxy-authorization", "cookie"]
            .iter()
            .any(|secret| name.eq_ignore_ascii_case(secret))
    });
    match credential {
        Some((name, _)) => Err(local_error(
            codes::ENCRYPTION_REQUIRED,
            &format!("the {name} header would be readable over http"),
        )),
        None => Ok(()),
    }
}

/// How one request goes out.
enum Plan {
    Plain,
    /// One of the two calls that are never encrypted.
    Exempt,
    Sealed(Prepared),
    /// The envelope cannot carry the headers: the request can only go out in the
    /// clear, after the server verifiably said it does not support `enc1`.
    PlainOnly(TransportError),
    /// Answered here: nothing is signed or sent.
    Refused(HttpResponse),
}

/// The local answer to a method that cannot be encrypted (spec section 5.4). A
/// status rather than an error, because official MCP clients end the session on
/// a transport error of their standalone `GET` and accept a `405`.
fn method_refusal() -> HttpResponse {
    let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    HttpResponse::new(
        405,
        vec![
            header("Allow", "POST"),
            header("Content-Type", "application/json"),
        ],
        br#"{"error":{"code":"encryption_required","message":"only a POST can be encrypted"}}"#
            .to_vec(),
    )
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

/// How one caller of the sessions signs, sends and verifies. Every answer it
/// returns from `open` and `send` is verified.
pub(crate) trait Wire {
    fn now(&self) -> i64;
    fn aud(&self) -> &str;
    fn kid(&self) -> &str;
    /// The opening: the verified answer and the `sig` of the request.
    fn open(&mut self, request: HttpRequest) -> Result<(HttpResponse, String), TransportError>;
    /// The envelope: the verified answer and the `sig` of the request.
    fn send(&mut self, request: HttpRequest) -> Result<(HttpResponse, String), TransportError>;
    /// A request that goes out in the clear.
    fn plain(&mut self, request: HttpRequest) -> Result<HttpResponse, TransportError>;
    /// Whether a decrypted `text/event-stream` answer is refused.
    fn refuse_stream(&self) -> bool;
}

/// A signing transport as the wire of its sessions.
struct SigningWire<'a, T> {
    signing: &'a SigningTransport<T>,
    signer: &'a dyn Signer,
    pinned_ts: Option<i64>,
    refuse_stream: bool,
}

impl<T: Transport> Wire for SigningWire<'_, T> {
    fn now(&self) -> i64 {
        (self.signing.now)()
    }

    fn aud(&self) -> &str {
        &self.signing.aud
    }

    fn kid(&self) -> &str {
        self.signer.kid()
    }

    fn open(&mut self, request: HttpRequest) -> Result<(HttpResponse, String), TransportError> {
        // Verified whatever it declares: an unusable answer is judged by `finish`.
        self.signing
            .signed_round_trip(self.signer, None, request, false)
    }

    fn send(&mut self, request: HttpRequest) -> Result<(HttpResponse, String), TransportError> {
        self.signing
            .signed_round_trip(self.signer, self.pinned_ts, request, self.refuse_stream)
    }

    fn plain(&mut self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.signing
            .signed_round_trip(self.signer, self.pinned_ts, request, self.refuse_stream)
            .map(|(response, _)| response)
    }

    fn refuse_stream(&self) -> bool {
        self.refuse_stream
    }
}

/// One opening exchange. `None` is the server's signed "not supported".
fn exchange_open(
    wire: &mut impl Wire,
    opening: Opening,
    request: HttpRequest,
) -> Result<Option<Session>, TransportError> {
    let opened_at = wire.now();
    let (response, request_sig) = wire.open(request)?;
    opening.finish(&response, &request_sig, wire.aud(), wire.kid(), opened_at)
}

/// One sealed request and its opened answer.
fn exchange_sealed(
    wire: &mut impl Wire,
    prepared: &Prepared,
    session: &Session,
) -> Result<Answer, TransportError> {
    let request = prepared.seal(session)?;
    let (response, request_sig) = wire.send(request)?;
    let refuse_stream = wire.refuse_stream();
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
    let mut wire = SigningWire {
        signing,
        signer,
        pinned_ts,
        refuse_stream: false,
    };
    if mode == Encryption::Off {
        return wire.plain(request);
    }
    if is_exempt(&request) {
        return wire.plain(with_own_headers(request));
    }
    let prepared = Prepared::new(&request)?;
    let opening = Opening::new()?;
    let open = build_open(opening.arguments()).ok_or_else(unavailable)?;
    match exchange_open(&mut wire, opening, open)? {
        Some(session) => {
            exchange_sealed(&mut wire, &prepared, &session).map(|answer| answer.response)
        }
        None if mode == Encryption::Optional => wire.plain(request),
        None => Err(unavailable()),
    }
}

impl ClientEncryption {
    pub(crate) fn mode(&self) -> Encryption {
        self.mode
    }

    pub(crate) fn new(mode: Encryption) -> Self {
        Self {
            mode,
            slots: Mutex::new(HashMap::new()),
            unsupported: Mutex::new(HashMap::new()),
            opened: AtomicBool::new(false),
        }
    }

    /// `http` to another host needs the `required` mode (spec section 5.5).
    fn check_mode(&self, req: &HttpRequest) -> Result<(), TransportError> {
        url::check_mode(&req.url, self.mode)
            .map_err(|refusal| TransportError::Client(refusal.message().to_owned()))
    }

    /// Decides from the request itself; a refusal here has signed and sent
    /// nothing.
    fn plan(&self, req: &HttpRequest, now: i64) -> Result<Plan, TransportError> {
        self.check_mode(req)?;
        // Before the opening, whose failure is shared with waiting callers.
        check_credentials(req)?;
        if self.mode == Encryption::Off {
            return Ok(Plan::Plain);
        }
        // Whatever the request is, keys past their session are erased with it.
        self.erase_ended(now);
        if is_exempt(req) {
            return Ok(Plan::Exempt);
        }
        let may_be_plain = self.mode == Encryption::Optional && !self.opened.load(Ordering::SeqCst);
        if req.method != "POST" {
            return Ok(if may_be_plain {
                Plan::Plain
            } else {
                Plan::Refused(method_refusal())
            });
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

    /// A verified plain `403 encryption_required` answering a plain request: the
    /// server changed its mind, so the next call asks again. Nothing is resent.
    fn heed(&self, url: &str, response: &HttpResponse) {
        if response.status == 403
            && parse_error_body(&response.body).0 == codes::ENCRYPTION_REQUIRED
        {
            lock(&self.unsupported).remove(url);
        }
    }

    fn plain(
        &self,
        wire: &mut impl Wire,
        request: HttpRequest,
    ) -> Result<HttpResponse, TransportError> {
        let url = request.url.clone();
        let response = wire.plain(request)?;
        self.heed(&url, &response);
        Ok(response)
    }

    fn plain_stream<T: Transport + StreamSource>(
        &self,
        signing: &SigningTransport<T>,
        signer: &dyn Signer,
        request: HttpRequest,
    ) -> Result<OpenStreamResult, TransportError> {
        let url = request.url.clone();
        let (result, _) = signing.signed_open_stream(signer, request, None)?;
        if let OpenStreamResult::Response(response) = &result {
            self.heed(&url, response);
        }
        Ok(result)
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
    fn session(
        &self,
        wire: &mut impl Wire,
        like: &HttpRequest,
    ) -> Result<Option<Arc<Session>>, TransportError> {
        self.erase_ended(wire.now());
        let slot = self.slot(wire.kid(), &like.url);
        let seen = slot.attempts.load(Ordering::SeqCst);
        // Held across the opening, so concurrent first requests share it.
        let mut state = lock(&slot.state);
        let now = wire.now();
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
            exchange_open(wire, opening, request)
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
    fn discard(&self, kid: &str, url: &str, stale: &Session) {
        let slot = self.slot(kid, url);
        let mut state = lock(&slot.state);
        if state.session.as_ref().is_some_and(|s| s.sid == stale.sid) {
            state.session = None;
        }
    }

    /// One request over `wire`, in a session when the mode says so.
    pub(crate) fn round_trip(
        &self,
        wire: &mut impl Wire,
        req: HttpRequest,
    ) -> Result<HttpResponse, TransportError> {
        let prepared = match self.plan(&req, wire.now())? {
            Plan::Plain => return self.plain(wire, req),
            Plan::Exempt => return self.plain(wire, with_own_headers(req)),
            Plan::Refused(response) => return Ok(response),
            Plan::Sealed(prepared) => prepared,
            Plan::PlainOnly(refusal) => {
                return match self.session(wire, &req)? {
                    None => self.plain(wire, req),
                    Some(_) => Err(refusal),
                }
            }
        };
        let mut resent = false;
        loop {
            let Some(session) = self.session(wire, &req)? else {
                return self.plain(wire, req);
            };
            let answer = exchange_sealed(wire, &prepared, &session)?;
            if resent || !answer.resend {
                return Ok(answer.response);
            }
            self.discard(wire.kid(), &req.url, &session);
            resent = true;
        }
    }

    pub(crate) fn round_trip_as<T: Transport>(
        &self,
        signing: &SigningTransport<T>,
        signer: &dyn Signer,
        pinned_ts: Option<i64>,
        req: HttpRequest,
    ) -> Result<HttpResponse, TransportError> {
        if self.mode == Encryption::Off {
            self.check_mode(&req)?;
            return signing.round_trip_as(signer, pinned_ts, req);
        }
        let mut wire = SigningWire {
            signing,
            signer,
            pinned_ts,
            refuse_stream: true,
        };
        self.round_trip(&mut wire, req)
    }

    fn open_stream_as<T: Transport + StreamSource>(
        &self,
        signing: &SigningTransport<T>,
        signer: &dyn Signer,
        req: HttpRequest,
    ) -> Result<OpenStreamResult, TransportError> {
        let mut wire = SigningWire {
            signing,
            signer,
            pinned_ts: None,
            refuse_stream: false,
        };
        let prepared = match self.plan(&req, wire.now())? {
            Plan::Plain => return self.plain_stream(signing, signer, req),
            Plan::Exempt => return self.plain_stream(signing, signer, with_own_headers(req)),
            Plan::Refused(response) => return Ok(OpenStreamResult::Response(response)),
            Plan::Sealed(prepared) => prepared,
            Plan::PlainOnly(refusal) => {
                return match self.session(&mut wire, &req)? {
                    None => self.plain_stream(signing, signer, req),
                    Some(_) => Err(refusal),
                }
            }
        };
        let mut resent = false;
        loop {
            let Some(session) = self.session(&mut wire, &req)? else {
                return self.plain_stream(signing, signer, req);
            };
            let request = prepared.seal(&session)?;
            let keys = Some(Arc::clone(&session.keys));
            let (result, request_sig) = signing.signed_open_stream(signer, request, keys)?;
            let answer = match result {
                OpenStreamResult::Stream(stream) => return Ok(OpenStreamResult::Stream(stream)),
                OpenStreamResult::Response(response) => {
                    open_answer(&session, &raw_signature(&request_sig)?, response, false)?
                }
            };
            if resent || !answer.resend {
                return Ok(OpenStreamResult::Response(answer.response));
            }
            self.discard(signer.kid(), &req.url, &session);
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
