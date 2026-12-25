//! Spec section 5.5: an encrypted port over plain HTTP needs the keys of both
//! sides and no certificate.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::json;

use mcp_jack::client::http_transport::HttpTransport;
use mcp_jack::client::signer::{InMemorySigner, Signer};
use mcp_jack::client::transport::{
    HttpRequest, OpenStreamResult, SigningTransport, Transport, TransportError,
};
use mcp_jack::client::{ClientEra, ClientError, EncryptingTransport, RpcClientBuilder};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::Encryption;

use crate::harness::*;

const REMOTE: &str = "http://port.example.test:8080/mcp";

/// Leads the remote name to the server, after the SDK has signed and checked.
fn remote(server: String) -> Probe {
    Probe::new().editing(move |request| request.url.clone_from(&server))
}

struct Counting {
    inner: Arc<dyn Signer>,
    calls: Arc<AtomicUsize>,
}

impl Signer for Counting {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.sign(message)
    }
    fn public_key(&self) -> [u8; 32] {
        self.inner.public_key()
    }
    fn kid(&self) -> &str {
        self.inner.kid()
    }
}

#[test]
fn works_without_a_certificate() {
    let server = Server::start(Options::mode(Encryption::Required));
    let capture = Capture::to(server.address());
    for era in [ClientEra::Legacy, ClientEra::Modern] {
        let probe = remote(capture.url());
        let client = server.client(REMOTE, probe.clone(), Encryption::Required, era);
        let echoed = client.call_tool_raw("svc.echo", Some(&json!({"note": "ARGUMENT-MARKER"})));
        assert_eq!(
            echoed.expect("call"),
            json!({"echo": {"note": "ARGUMENT-MARKER"}})
        );
        assert!(probe.sent().iter().all(|r| r.url == REMOTE), "{era:?}");
    }
    let transport = server.transport(remote(capture.url()), Encryption::Required);
    match transport.open_stream(call(REMOTE, "svc.events", true)) {
        Ok(OpenStreamResult::Stream(mut stream)) => {
            assert!(stream.next().expect("message").is_ok());
        }
        other => panic!("no stream: {:?}", other.err()),
    }
    assert!(server.handled().iter().all(|h| h.encrypted));
    assert!(capture.contains("JKE1"));
    for marker in MARKERS {
        assert!(!capture.contains(marker), "{marker} is readable");
    }
}

fn enrollment(url: &str) -> HttpRequest {
    let mut request = call(url, "jack.enroll", false);
    request.body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "jack.enroll",
        "arguments": {
            "invite_key": encode_b64url(&[1; 32]),
            "invite_proof": encode_b64url(&[2; 64]),
            "name": "newbie",
            "public_key": encode_b64url(&[3; 32]),
        },
    }})
    .to_string()
    .into_bytes();
    request
}

/// The first call of a new client: no session is possible yet.
#[test]
fn an_enrollment_goes_out_without_a_session() {
    let server = Server::start(Options::mode(Encryption::Required));
    let probe = remote(server.url());
    let transport = server.transport(probe.clone(), Encryption::Required);
    let mut request = enrollment(REMOTE);
    for name in ["Mcp-Session-Id", "Mcp-Param-Text"] {
        let header = (name.to_owned(), "ARGUMENT-MARKER".to_owned());
        request.headers.push(header);
    }
    // The key is registered already; only the way the call went matters.
    let _ = transport.round_trip(request);
    let sent = probe.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(server.arrived(), 1);
    assert!(sent[0].headers.iter().all(
        |(name, value)| !name.to_lowercase().starts_with("mcp-") && value != "ARGUMENT-MARKER"
    ));
}

#[test]
fn refused_before_a_signature() {
    let server = Server::start(Options::mode(Encryption::Optional));
    let signs = Arc::new(AtomicUsize::new(0));
    let probe = remote(server.url());
    let transport = |mode| {
        let mut signing = server.signing(probe.clone());
        signing.signer = Arc::new(Counting {
            inner: signer(),
            calls: Arc::clone(&signs),
        });
        EncryptingTransport::new(signing, mode)
    };
    for mode in [Encryption::Off, Encryption::Optional] {
        // The enrollment too, although `required` sends it in the clear.
        for request in [call(REMOTE, "svc.echo", false), enrollment(REMOTE)] {
            assert!(
                transport(mode).round_trip(request.clone()).is_err(),
                "{mode:?}"
            );
            assert!(transport(mode).open_stream(request).is_err(), "{mode:?}");
        }
        let built = RpcClientBuilder::new(
            REMOTE,
            AUD,
            signer(),
            server_public(),
            Arc::new(probe.clone()),
        )
        .encryption(mode)
        .try_build();
        assert!(built.is_err(), "{mode:?}");
    }
    for name in ["Authorization", "Proxy-Authorization", "cookie"] {
        let request = || {
            let mut request = call(REMOTE, "svc.echo", false);
            request.headers.push((name.to_owned(), "secret".to_owned()));
            request
        };
        let required = transport(Encryption::Required);
        for error in [
            required.round_trip(request()).expect_err(name),
            required.open_stream(request()).err().expect(name),
        ] {
            assert_eq!(transport_code(&error), "encryption_required", "{name}");
        }
    }
    // The signing transport alone is a client without encryption.
    let mut forged = call(REMOTE, "svc.echo", false);
    forged.body = b"JKE1 ARGUMENT-MARKER".to_vec();
    for request in [enrollment(REMOTE), forged] {
        let bare = transport(Encryption::Required);
        assert!(bare.signing().round_trip(request.clone()).is_err());
        assert!(bare.signing().open_stream(request).is_err());
    }
    // Lowering the mode of a built client does not open the way.
    let lowered = server
        .client(
            REMOTE,
            probe.clone(),
            Encryption::Required,
            ClientEra::Legacy,
        )
        .with_encryption(Encryption::Optional);
    assert!(lowered.call_tool_raw("svc.echo", None).is_err());
    assert_eq!(signs.load(Ordering::SeqCst), 0);
    assert_eq!(probe.sent().len() + server.arrived(), 0);
}

/// The transports know no mode: they pass only what is protected by itself.
#[test]
fn the_wire_refuses_unprotected_content() {
    let http = HttpTransport::new().expect("transport");
    let request = |body: &[u8]| HttpRequest {
        method: "POST".to_owned(),
        // Nothing listens there; a request that passes the check fails to connect.
        url: "http://localhost:1/mcp".to_owned(),
        headers: Vec::new(),
        body: body.to_vec(),
    };
    let plain = http.round_trip(request(b"{}")).expect_err("plain");
    assert!(
        matches!(&plain, TransportError::Client(m) if m.contains("https required")),
        "{plain:?}"
    );
    let mut beside = request(b"JKE1....");
    beside
        .headers
        .push(("Mcp-Name".to_owned(), "content".to_owned()));
    let mut fetched = request(b"JKE1....");
    fetched.method = "PUT".to_owned();
    for unprotected in [beside, fetched] {
        let error = http.round_trip(unprotected).expect_err("unprotected");
        assert!(
            matches!(&error, TransportError::Client(m) if m.contains("https required")),
            "{error:?}"
        );
    }
    let sealed = http
        .round_trip(request(b"JKE1...."))
        .expect_err("no server");
    assert!(
        !matches!(&sealed, TransportError::Client(m) if m.contains("https required")),
        "{sealed:?}"
    );
}

#[test]
fn a_wrong_server_key_ends_after_the_opening() {
    let server = Server::start(Options::mode(Encryption::Required));
    let probe = remote(server.url());
    let stranger = InMemorySigner::from_seed(&[44; 32]).expect("seed");
    let mut signing = SigningTransport::new(probe.clone(), AUD, signer(), stranger.public_key());
    signing.now = server.time.clock();
    let transport = EncryptingTransport::new(signing, Encryption::Required);
    let error = transport
        .round_trip(call(REMOTE, "svc.echo", false))
        .expect_err("wrong key");
    assert_eq!(transport_code(&error), "unknown_server_key");
    let sent = probe.sent();
    assert_eq!(sent.len(), 1);
    assert!(is_open(&sent[0].body));
    assert!(server.handled().is_empty());
}
