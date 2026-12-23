//! Spec section 9 item 3 against the layer: every refusal of section 6 with its
//! exact code, built with the codec so that each envelope is properly signed.

use std::convert::Infallible;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{json, Value};
use tower::{Layer, ServiceExt};

use crate::client::auth::{random_nonce, sign_request, SignedRequest};
use crate::client::signer::{InMemorySigner, Signer};
use crate::encoding::{decode_b64url_fixed, encode_b64url};
use crate::encryption::keys::{x25519, x25519_public, Secret, SessionKeys, Transcript};
use crate::encryption::message::{self, Direction};
use crate::encryption::{Encryption, SessionLimits};
use crate::rotation::RotationError;
use crate::server::http::{HandlerBuilder, JackLayer, RotatingHandlerBuilder};
use crate::server::nonce::NonceStore;
use crate::server::response_keys::{
    ResponseKeyAuthorization, ResponseKeyRequest, ResponseKeys, ResponseSigner,
};
use crate::server::state::{MemoryState, RegistryEntry, StateStore};
use crate::server::verify::VerifierBuilder;
use crate::user_key::ServerSigningKey;

const AUD: &str = "https://enc.test/mcp";
const NOW: i64 = 1_767_225_600;
const PING: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

struct World {
    layer: JackLayer,
    now: Arc<AtomicI64>,
    alice: InMemorySigner,
    bob: InMemorySigner,
    handled: Arc<AtomicUsize>,
    state: Arc<MemoryState>,
}

struct Answer {
    status: u16,
    body: Vec<u8>,
}

impl Answer {
    fn code(&self) -> String {
        let value: Value = serde_json::from_slice(&self.body).expect("plain JSON");
        value["error"]["code"].as_str().expect("code").to_owned()
    }
}

struct Session {
    sid: [u8; 16],
    keys: SessionKeys,
}

impl World {
    fn new(mode: Encryption) -> Self {
        Self::with_limits(mode, SessionLimits::default())
    }

    fn with_limits(mode: Encryption, limits: SessionLimits) -> Self {
        Self::build(mode, limits, None)
    }

    /// With `keys` the layer is the rotating one.
    fn build(mode: Encryption, limits: SessionLimits, keys: Option<Arc<dyn ResponseKeys>>) -> Self {
        let alice = InMemorySigner::from_seed(&[1; 32]).expect("seed");
        let bob = InMemorySigner::from_seed(&[2; 32]).expect("seed");
        let state = Arc::new(MemoryState::new());
        state
            .update(&mut |edit| {
                for (name, key) in [("alice", &alice), ("bob", &bob)] {
                    edit.put_key(RegistryEntry {
                        kid: key.kid().to_owned(),
                        public_key: encode_b64url(&key.public_key()),
                        name: name.to_owned(),
                        admin: false,
                        not_before: None,
                        not_after: None,
                    });
                }
                Ok(())
            })
            .expect("registry");
        let now = Arc::new(AtomicI64::new(NOW));
        let clock = Arc::clone(&now);
        let verifier = VerifierBuilder::new(AUD, Arc::clone(&state) as _)
            .nonces(Arc::new(NonceStore::new()))
            .now(Arc::new(move || clock.load(Ordering::SeqCst)))
            .try_build()
            .expect("verifier");
        let verifier = Arc::new(verifier);
        let layer = match keys {
            None => HandlerBuilder::new(verifier, ServerSigningKey::from_bytes(&[3; 32]))
                .encryption(mode)
                .session_limits(limits)
                .build(),
            Some(keys) => RotatingHandlerBuilder::new(verifier, keys)
                .encryption(mode)
                .session_limits(limits)
                .build(),
        };
        Self {
            layer,
            now,
            alice,
            bob,
            handled: Arc::new(AtomicUsize::new(0)),
            state,
        }
    }

    fn sign(&self, who: &InMemorySigner, method: &str, target: &str, body: &[u8]) -> SignedRequest {
        let nonce = random_nonce().expect("nonce");
        let ts = self.now.load(Ordering::SeqCst);
        sign_request(who, AUD, method, target, body, &nonce, ts).expect("signs")
    }

    async fn deliver(
        &self,
        auth: &SignedRequest,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> Answer {
        let handled = Arc::clone(&self.handled);
        let inner = tower::service_fn(move |_: http::Request<Full<Bytes>>| {
            handled.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from_static(b"{}")))) }
        });
        let request = http::Request::builder()
            .method(method)
            .uri(target)
            .header("Jack-Auth", &auth.header_value)
            .body(Full::new(Bytes::copy_from_slice(body)))
            .expect("request");
        let response = self.layer.layer(inner).oneshot(request).await.unwrap();
        assert!(
            response.headers().contains_key("Jack-Auth"),
            "unsigned answer"
        );
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            body: body.to_vec(),
        }
    }

    async fn send(&self, who: &InMemorySigner, method: &str, target: &str, body: &[u8]) -> Answer {
        let auth = self.sign(who, method, target, body);
        self.deliver(&auth, method, target, body).await
    }

    fn open_body(public_key: &str) -> Vec<u8> {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "jack.session.open",
            "arguments": {"suite": "enc1", "public_key": public_key},
        }})
        .to_string()
        .into_bytes()
    }

    async fn open(&self, who: &InMemorySigner) -> Result<Session, (u16, String)> {
        let private = Secret::new([9; 32]);
        let public = x25519_public(&private);
        let body = Self::open_body(&encode_b64url(&public));
        let auth = self.sign(who, "POST", "/mcp", &body);
        let answer = self.deliver(&auth, "POST", "/mcp", &body).await;
        if answer.status != 200 {
            return Err((answer.status, answer.code()));
        }
        let value: Value = serde_json::from_slice(&answer.body).unwrap();
        let result = &value["result"]["structuredContent"];
        let bytes =
            |name: &str, size| decode_b64url_fixed(result[name].as_str().unwrap(), size).unwrap();
        let sid: [u8; 16] = bytes("sid", 16).try_into().unwrap();
        let server: [u8; 32] = bytes("public_key", 32).try_into().unwrap();
        let shared = x25519(&private, &server).expect("shared");
        let keys = Transcript {
            aud: AUD,
            client_kid: who.kid(),
            request_sig: &auth.auth.sig,
            client_public: &public,
            server_public: &server,
            sid: &sid,
        }
        .derive(&shared);
        Ok(Session { sid, keys })
    }
}

fn envelope(session: &Session, target: &str, body: &[u8]) -> Vec<u8> {
    let plain = message::encode_plaintext(&[], body, Direction::Request).unwrap();
    let mid = crate::encryption::keys::random().unwrap();
    message::seal_request(
        &session.keys.c2s,
        &session.sid,
        &mid,
        "POST",
        target,
        &plain,
    )
    .unwrap()
}

/// The decrypted answer to `auth`.
fn opened(session: &Session, auth: &SignedRequest, answer: &Answer) -> (u16, String) {
    let sig: [u8; 64] = decode_b64url_fixed(&auth.auth.sig, 64)
        .unwrap()
        .try_into()
        .unwrap();
    let plain = message::open_response(
        &session.keys.s2c,
        &session.sid,
        &sig,
        answer.status,
        &answer.body,
    )
    .expect("encrypted answer");
    let decoded = message::decode_plaintext(&plain, Direction::Response).unwrap();
    (
        answer.status,
        String::from_utf8(decoded.body.to_vec()).unwrap(),
    )
}

fn refused(answer: &Answer) -> (u16, String) {
    (answer.status, answer.code())
}

#[tokio::test]
async fn every_changed_field_has_its_code() {
    let w = World::new(Encryption::Optional);
    let session = w.open(&w.alice).await.expect("open");
    let good = envelope(&session, "/mcp", PING);
    for (index, status, code) in [
        // A broken magic is no envelope: an unacceptable plain body.
        (0, 400, "invalid_request"),
        (4, 409, "encryption_session_unknown"),
        (20, 400, "decryption_failed"),
        (36, 400, "decryption_failed"),
        (good.len() - 1, 400, "decryption_failed"),
    ] {
        let mut changed = good.clone();
        changed[index] ^= 1;
        let answer = w.send(&w.alice, "POST", "/mcp", &changed).await;
        assert_eq!(refused(&answer), (status, code.to_owned()), "byte {index}");
    }
    let short = w.send(&w.alice, "POST", "/mcp", &good[..51]).await;
    assert_eq!(refused(&short), (400, "invalid_request".to_owned()));
    let get = w.send(&w.alice, "GET", "/mcp", &good).await;
    assert_eq!(refused(&get), (400, "invalid_request".to_owned()));
    let target = w.send(&w.alice, "POST", "/other", &good).await;
    assert_eq!(refused(&target), (400, "decryption_failed".to_owned()));
    let foreign = w.send(&w.bob, "POST", "/mcp", &good).await;
    assert_eq!(
        refused(&foreign),
        (409, "encryption_session_unknown".to_owned())
    );
    assert_eq!(w.handled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_replayed_envelope_is_not_executed_again() {
    let w = World::new(Encryption::Required);
    let session = w.open(&w.alice).await.expect("open");
    let body = envelope(&session, "/mcp", PING);
    let auth = w.sign(&w.alice, "POST", "/mcp", &body);
    let first = w.deliver(&auth, "POST", "/mcp", &body).await;
    assert_eq!(opened(&session, &auth, &first), (200, "{}".to_owned()));
    let replay = w
        .layer
        .layer(tower::service_fn(|_: http::Request<Full<Bytes>>| async {
            Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::new())))
        }))
        .oneshot(
            http::Request::post("/mcp")
                .header("Jack-Auth", &auth.header_value)
                .body(Full::new(Bytes::from(body.clone())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), 401);
    let text = replay.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&text).contains("replayed_nonce"));
    assert_eq!(w.handled.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_all_zero_exchange_is_refused() {
    let w = World::new(Encryption::Optional);
    let body = World::open_body(&encode_b64url(&[0; 32]));
    let answer = w.send(&w.alice, "POST", "/mcp", &body).await;
    assert_eq!(refused(&answer), (400, "key_rejected".to_owned()));
    let body = World::open_body("short");
    let answer = w.send(&w.alice, "POST", "/mcp", &body).await;
    assert_eq!(refused(&answer), (400, "invalid_params".to_owned()));
}

#[tokio::test]
async fn sessions_expire_and_do_not_come_back_with_the_clock() {
    let limits = SessionLimits::new(10, 8, 8).unwrap();
    let w = World::with_limits(Encryption::Required, limits);
    let session = w.open(&w.alice).await.expect("open");
    w.now.store(NOW + 9, Ordering::SeqCst);
    let body = envelope(&session, "/mcp", PING);
    assert_eq!(w.send(&w.alice, "POST", "/mcp", &body).await.status, 200);
    w.now.store(NOW + 10, Ordering::SeqCst);
    let body = envelope(&session, "/mcp", PING);
    let expired = w.send(&w.alice, "POST", "/mcp", &body).await;
    assert_eq!(
        refused(&expired),
        (409, "encryption_session_unknown".to_owned())
    );
}

/// A request that fails authentication: the server's time moves, nothing else.
async fn unauthenticated(w: &World) {
    let request = http::Request::post("/mcp")
        .header("Jack-Auth", "junk")
        .body(Full::new(Bytes::from_static(PING)))
        .expect("request");
    let inner = tower::service_fn(|_: http::Request<Full<Bytes>>| async {
        Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::new())))
    });
    let response = w.layer.layer(inner).oneshot(request).await.unwrap();
    assert_eq!(response.status(), 401);
}

#[tokio::test]
async fn a_clock_step_back_does_not_revive_a_session() {
    let limits = SessionLimits::new(10, 8, 8).unwrap();
    let w = World::with_limits(Encryption::Required, limits);
    let session = w.open(&w.alice).await.expect("open");
    w.now.store(NOW + 10, Ordering::SeqCst);
    unauthenticated(&w).await;
    assert_eq!(w.layer.sessions.held(), 1, "not yet erased");
    w.now.store(NOW, Ordering::SeqCst);
    let body = envelope(&session, "/mcp", PING);
    assert_eq!(w.send(&w.alice, "POST", "/mcp", &body).await.status, 409);
}

#[tokio::test]
async fn a_plain_authenticated_request_erases_expired_keys() {
    for mode in [Encryption::Optional, Encryption::Required] {
        let limits = SessionLimits::new(10, 8, 8).unwrap();
        let w = World::with_limits(mode, limits);
        w.open(&w.alice).await.expect("open");
        w.now.store(NOW + 10, Ordering::SeqCst);
        unauthenticated(&w).await;
        assert_eq!(w.layer.sessions.held(), 1, "{mode:?}");
        w.send(&w.bob, "GET", "/mcp", b"").await;
        assert_eq!(w.layer.sessions.held(), 0, "{mode:?}");
    }
}

impl World {
    /// Replaces alice's key under her name, as `jack.key.rotate` does.
    fn rotate(&mut self, seed: u8) {
        let next = InMemorySigner::from_seed(&[seed; 32]).expect("seed");
        let old = self.alice.kid().to_owned();
        self.state
            .update(&mut |edit| {
                edit.remove_key(&old);
                edit.put_key(RegistryEntry {
                    kid: next.kid().to_owned(),
                    public_key: encode_b64url(&next.public_key()),
                    name: "alice".to_owned(),
                    admin: false,
                    not_before: None,
                    not_after: None,
                });
                Ok(())
            })
            .expect("registry");
        self.alice = next;
    }
}

#[tokio::test]
async fn a_key_rotation_does_not_raise_the_quota() {
    let limits = SessionLimits::new(3600, 2, 3).unwrap();
    let mut w = World::with_limits(Encryption::Required, limits);
    let mut held = Vec::new();
    for seed in [1, 4, 5, 6] {
        if seed != 1 {
            w.rotate(seed);
        }
        held.push(w.open(&w.alice).await.expect("open"));
        held.push(w.open(&w.alice).await.expect("open"));
        assert_eq!(w.layer.sessions.held(), 2, "seed {seed}");
    }
    w.open(&w.bob).await.expect("another user still gets one");
    // The newest is usable by its own key only.
    let newest = held.pop().expect("session");
    let body = envelope(&newest, "/mcp", PING);
    assert_eq!(w.send(&w.alice, "POST", "/mcp", &body).await.status, 200);
    let body = envelope(&newest, "/mcp", PING);
    assert_eq!(w.send(&w.bob, "POST", "/mcp", &body).await.status, 409);
}

#[tokio::test]
async fn sessions_are_bounded_per_key_and_in_total() {
    let limits = SessionLimits::new(3600, 2, 3).unwrap();
    let w = World::with_limits(Encryption::Required, limits);
    let oldest = w.open(&w.alice).await.expect("first");
    let kept = w.open(&w.alice).await.expect("second");
    let newest = w.open(&w.alice).await.expect("third drops the first");
    for (session, status) in [(&oldest, 409), (&kept, 200), (&newest, 200)] {
        let body = envelope(session, "/mcp", PING);
        assert_eq!(w.send(&w.alice, "POST", "/mcp", &body).await.status, status);
    }
    w.open(&w.bob).await.expect("the last free slot");
    let full = w.open(&w.bob).await.map(|_| ());
    assert_eq!(full, Err((429, "session_limit_exceeded".to_owned())));
}

#[tokio::test]
async fn an_opening_inside_an_envelope_is_denied_encrypted() {
    let w = World::new(Encryption::Required);
    let session = w.open(&w.alice).await.expect("open");
    let inner = World::open_body(&encode_b64url(&x25519_public(&Secret::new([8; 32]))));
    let body = envelope(&session, "/mcp", &inner);
    let auth = w.sign(&w.alice, "POST", "/mcp", &body);
    let answer = w.deliver(&auth, "POST", "/mcp", &body).await;
    let (status, text) = opened(&session, &auth, &answer);
    assert_eq!(status, 403);
    assert!(text.contains("operation_denied"), "{text}");
}

#[tokio::test]
async fn a_required_server_refuses_plain_requests() {
    let w = World::new(Encryption::Required);
    let denied = (403, "encryption_required".to_owned());
    for (method, body) in [("POST", PING), ("GET", b"".as_slice()), ("POST", b"[1]")] {
        let answer = w.send(&w.alice, method, "/mcp", body).await;
        assert_eq!(refused(&answer), denied, "{method} {body:?}");
    }
    assert_eq!(w.handled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_server_with_encryption_off_knows_neither_the_tool_nor_the_envelope() {
    let w = World::new(Encryption::Off);
    let public = encode_b64url(&x25519_public(&Secret::new([8; 32])));
    let open = w
        .send(&w.alice, "POST", "/mcp", &World::open_body(&public))
        .await;
    assert_eq!(refused(&open), (403, "operation_denied".to_owned()));
    let magic = w
        .send(
            &w.alice,
            "POST",
            "/mcp",
            &[b"JKE1".as_slice(), &[0; 60]].concat(),
        )
        .await;
    assert_eq!(refused(&magic), (400, "invalid_request".to_owned()));
}

#[tokio::test]
async fn a_status_without_a_body_carries_no_envelope() {
    let w = World::new(Encryption::Required);
    let session = w.open(&w.alice).await.expect("open");
    for status in [204, 205, 304] {
        let body = envelope(&session, "/mcp", PING);
        let auth = w.sign(&w.alice, "POST", "/mcp", &body);
        let inner = tower::service_fn(move |_: http::Request<Full<Bytes>>| async move {
            let response = http::Response::builder()
                .status(status)
                .header("Content-Type", "application/json")
                .header("Mcp-Session-Id", "hidden")
                .header("X-Visible", "yes")
                .body(Full::new(Bytes::from_static(b"{}")))
                .expect("response");
            Ok::<_, Infallible>(response)
        });
        let request = http::Request::post("/mcp")
            .header("Jack-Auth", &auth.header_value)
            .body(Full::new(Bytes::from(body)))
            .expect("request");
        let response = w.layer.layer(inner).oneshot(request).await.unwrap();
        assert_eq!(response.status(), status);
        let headers = response.headers().clone();
        assert!(headers.contains_key("Jack-Auth"), "{status}");
        assert_eq!(headers["X-Visible"], "yes", "{status}");
        assert!(!headers.contains_key("Content-Type"), "{status}");
        assert!(!headers.contains_key("Mcp-Session-Id"), "{status}");
        let sent = response.into_body().collect().await.unwrap().to_bytes();
        assert!(sent.is_empty(), "{status}");
    }
}

/// The body and the plaintext of every authorization asked for.
type Seen = Vec<(Vec<u8>, Option<Vec<u8>>)>;

struct Signing(ServerSigningKey);

impl ResponseSigner for Signing {
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RotationError> {
        Ok(self.0.sign(message).to_vec())
    }
}

#[derive(Default)]
struct Recording(Mutex<Seen>);

impl ResponseKeys for Recording {
    fn authorize_response(
        &self,
        input: &ResponseKeyRequest,
    ) -> Result<ResponseKeyAuthorization, RotationError> {
        let plaintext = input.plaintext.map(<[u8]>::to_vec);
        self.0
            .lock()
            .unwrap()
            .push((input.body.to_vec(), plaintext));
        Ok(ResponseKeyAuthorization {
            signer: Arc::new(Signing(ServerSigningKey::from_bytes(&[3; 32]))),
            timestamp: NOW as u64,
            final_gate: Box::new(|| Ok(())),
            release: Box::new(|| {}),
        })
    }
}

#[tokio::test]
async fn the_signing_gate_gets_what_was_sealed() {
    let keys = Arc::new(Recording::default());
    let gate: Arc<dyn ResponseKeys> = Arc::clone(&keys) as _;
    let w = World::build(Encryption::Optional, SessionLimits::default(), Some(gate));
    let last = || keys.0.lock().unwrap().pop().expect("an authorization");

    let session = w.open(&w.alice).await.expect("open");
    assert_eq!(last().1, None, "the opening is not encrypted");
    w.send(&w.alice, "POST", "/mcp", PING).await;
    assert_eq!(last().1, None, "a plain request");

    let body = envelope(&session, "/mcp", PING);
    w.send(&w.alice, "POST", "/mcp", &body).await;
    let (signed, plaintext) = last();
    assert!(signed.starts_with(b"JKR1"));
    assert_eq!(plaintext.as_deref(), Some(b"{}".as_slice()));

    // Two equal protected headers cannot be carried: the sealed 500 replaces it.
    let body = envelope(&session, "/mcp", PING);
    let auth = w.sign(&w.alice, "POST", "/mcp", &body);
    let inner = tower::service_fn(|_: http::Request<Full<Bytes>>| async {
        let response = http::Response::builder()
            .header("Mcp-Session-Id", "a")
            .header("Mcp-Session-Id", "b")
            .body(Full::new(Bytes::from_static(b"{}")))
            .expect("response");
        Ok::<_, Infallible>(response)
    });
    let request = http::Request::post("/mcp")
        .header("Jack-Auth", &auth.header_value)
        .body(Full::new(Bytes::from(body)))
        .expect("request");
    let response = w.layer.layer(inner).oneshot(request).await.unwrap();
    assert_eq!(response.status(), 500);
    let (signed, plaintext) = last();
    assert!(signed.starts_with(b"JKR1"));
    let plaintext = String::from_utf8(plaintext.expect("sealed")).unwrap();
    assert!(plaintext.contains("internal_error"), "{plaintext}");
}
