//! `HttpTransport::open_stream` against a scripted loopback socket (spec 05
//! sections 1.4, 3.7 and 4.4). Peers are synchronised by socket events; the
//! generous `PATIENCE` only bounds a broken run.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use mcp_jack::auth_header::parse_request_auth;
use mcp_jack::client::stream::{ChunkRead, StreamSource, VerifiedStream};
use mcp_jack::client::transport::{
    HttpRequest, OpenStreamResult, SigningTransport, TransportError,
};
use mcp_jack::client::url::request_target;
use mcp_jack::encoding::key_id;
use mcp_jack::stream::{StaticStreamSigner, StreamBuilder, StreamCode};
use mcp_jack::user_key::ServerSigningKey;

use super::{make_transport, oracle, post, signing_transport};
use crate::common::harness::FIXTURE_NOW;

const PATIENCE: Duration = Duration::from_secs(30);
const MESSAGE: &str = r#"{"jsonrpc":"2.0","method":"notifications/progress"}"#;
const SEED: [u8; 32] = [42; 32];

/// What the peer read from the client.
struct Seen {
    /// The `sig` of the request's `Jack-Auth`, empty for an unsigned request.
    request_sig: String,
}

/// Accepts one connection, reads the whole request and runs `script`.
fn peer(script: impl FnOnce(TcpStream, Seen) + Send + 'static) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        socket.set_read_timeout(Some(PATIENCE)).expect("timeout");
        socket.set_write_timeout(Some(PATIENCE)).expect("timeout");
        let seen = read_request(&mut socket);
        script(socket, seen);
    });
    (url, handle)
}

fn read_request(socket: &mut TcpStream) -> Seen {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = socket.read(&mut chunk).expect("request");
        assert_ne!(n, 0, "the request ended early");
        bytes.extend_from_slice(&chunk[..n]);
        let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
        let field = |name: &str| {
            head.split("\r\n")
                .filter_map(|line| line.split_once(':'))
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_owned())
        };
        let length: usize = field("content-length").map_or(0, |v| v.parse().expect("length"));
        if bytes.len() < end + 4 + length {
            continue;
        }
        let request_sig = field("jack-auth").map_or_else(String::new, |value| {
            parse_request_auth(&[value.as_str()])
                .expect("request auth")
                .sig
        });
        return Seen { request_sig };
    }
}

fn send(socket: &mut TcpStream, bytes: &[u8]) {
    socket.write_all(bytes).expect("peer write");
}

fn send_chunk(socket: &mut TcpStream, data: &[u8]) {
    send(socket, format!("{:x}\r\n", data.len()).as_bytes());
    send(socket, data);
    send(socket, b"\r\n");
}

fn send_stream_head(socket: &mut TcpStream, extra: &str) {
    send(
        socket,
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n{extra}\r\n"
        )
        .as_bytes(),
    );
}

/// Blocks until the client closes or resets the connection.
fn await_close(socket: &mut TcpStream) {
    let mut chunk = [0u8; 4096];
    loop {
        match socket.read(&mut chunk) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!("the client kept the connection open")
            }
            Err(_) => return,
        }
    }
}

fn server_public_key() -> [u8; 32] {
    ServerSigningKey::from_bytes(&SEED)
        .verifying_key()
        .to_bytes()
}

/// A signed open header plus one signed message frame for `request_sig`.
fn signed_stream(request_sig: &str) -> (String, Vec<u8>) {
    let signer = StaticStreamSigner::new(ServerSigningKey::from_bytes(&SEED), None);
    let (mut builder, open) = StreamBuilder::open(
        200,
        request_sig,
        &key_id(&server_public_key()),
        FIXTURE_NOW,
        "q9nUNYuH-Xf_cgJBVu4_Dg",
        &signer,
    )
    .expect("open header");
    let (_, frame) = builder.frame(FIXTURE_NOW, MESSAGE, &signer).expect("frame");
    (
        format!("Jack-Auth: {}\r\n", open.jack_auth),
        frame.into_bytes(),
    )
}

fn client(timeout: Duration) -> SigningTransport<mcp_jack::client::http_transport::HttpTransport> {
    let mut client = signing_transport(make_transport(timeout, None), &oracle());
    client.server_key = server_public_key();
    client
}

fn verified(url: &str) -> Box<VerifiedStream> {
    match client(PATIENCE).open_stream(post(url, b"{}")) {
        Ok(OpenStreamResult::Stream(stream)) => stream,
        Ok(OpenStreamResult::Response(response)) => panic!("buffered {}", response.status),
        Err(error) => panic!("open_stream: {error}"),
    }
}

fn open_error(url: &str, timeout: Duration) -> String {
    let error = make_transport(timeout, None)
        .open_stream(post(url, b"{}"))
        .err()
        .expect("open_stream must fail");
    match error {
        TransportError::Transport(message) => message,
        other => panic!("unexpected {other:?}"),
    }
}

fn later() -> Instant {
    Instant::now() + PATIENCE
}

#[test]
fn a_cut_connection_is_truncation_after_the_verified_frames() {
    let (url, server) = peer(|mut socket, seen| {
        let (auth, frame) = signed_stream(&seen.request_sig);
        send_stream_head(&mut socket, &auth);
        send_chunk(&mut socket, &frame);
    });
    let mut stream = verified(&url);
    assert_eq!(stream.next(), Some(Ok(MESSAGE.to_owned())));
    let failure = stream.next().expect("terminal").expect_err("failure");
    assert_eq!(failure.code, StreamCode::Truncated);
    assert!(stream.next().is_none());
    server.join().expect("peer");
}

#[test]
fn a_cut_body_is_a_read_error_not_an_end() {
    let (url, server) = peer(|mut socket, _| {
        send_stream_head(&mut socket, "");
        send_chunk(&mut socket, b"abc");
    });
    let mut response = make_transport(PATIENCE, None)
        .open_stream(post(&url, b"{}"))
        .unwrap_or_else(|e| panic!("open: {e}"));
    assert!(matches!(
        response.body.next_chunk(later()),
        Ok(ChunkRead::Data(data)) if data == b"abc"
    ));
    assert!(matches!(
        response.body.next_chunk(later()),
        Err(TransportError::Transport(message)) if message.contains("response body")
    ));
    server.join().expect("peer");
}

#[test]
fn the_open_deadline_bounds_a_silent_server_and_closes_the_connection() {
    let (url, server) = peer(|mut socket, _| await_close(&mut socket));
    let message = open_error(&url, Duration::from_secs(2));
    assert!(message.contains("stream-open timeout"), "{message}");
    server.join().expect("peer");
}

#[test]
fn a_read_timeout_keeps_the_stream_and_the_open_deadline_does_not_cut_it() {
    let timeout = Duration::from_secs(3);
    let (release, released) = mpsc::channel::<()>();
    let (url, server) = peer(move |mut socket, _| {
        send_stream_head(&mut socket, "");
        released.recv_timeout(PATIENCE).expect("release");
        send_chunk(&mut socket, b"late");
        send(&mut socket, b"0\r\n\r\n");
        await_close(&mut socket);
    });
    let mut response = make_transport(timeout, None)
        .open_stream(post(&url, b"{}"))
        .unwrap_or_else(|e| panic!("open: {e}"));
    assert!(matches!(
        response.body.next_chunk(Instant::now()),
        Ok(ChunkRead::Timeout)
    ));
    // Waits beyond the transport timeout, which only bounds the response head.
    assert!(matches!(
        response.body.next_chunk(Instant::now() + timeout),
        Ok(ChunkRead::Timeout)
    ));
    release.send(()).expect("peer is waiting");
    assert!(matches!(
        response.body.next_chunk(later()),
        Ok(ChunkRead::Data(data)) if data == b"late"
    ));
    for _ in 0..2 {
        assert!(matches!(
            response.body.next_chunk(later()),
            Ok(ChunkRead::End)
        ));
    }
    drop(response);
    server.join().expect("peer");
}

#[test]
fn dropping_an_idle_body_closes_the_connection() {
    let (url, server) = peer(|mut socket, _| {
        send_stream_head(&mut socket, "");
        await_close(&mut socket);
    });
    let response = make_transport(PATIENCE, None)
        .open_stream(post(&url, b"{}"))
        .unwrap_or_else(|e| panic!("open: {e}"));
    drop(response);
    server.join().expect("peer");
}

#[test]
fn dropping_an_unread_body_with_pending_data_closes_the_connection() {
    let (url, server) = peer(|mut socket, _| {
        send_stream_head(&mut socket, "");
        for _ in 0..3 {
            send_chunk(&mut socket, b"unread");
        }
        await_close(&mut socket);
    });
    let mut response = make_transport(PATIENCE, None)
        .open_stream(post(&url, b"{}"))
        .unwrap_or_else(|e| panic!("open: {e}"));
    assert!(matches!(
        response.body.next_chunk(later()),
        Ok(ChunkRead::Data(_))
    ));
    drop(response);
    server.join().expect("peer");
}

#[test]
fn a_failure_before_the_head_keeps_its_cause() {
    let (url, server) = peer(|socket, _| drop(socket));
    let message = open_error(&url, PATIENCE);
    assert!(message.contains("HTTP request:"), "{message}");
    server.join().expect("peer");

    let (url, server) = peer(|mut socket, _| {
        send(
            &mut socket,
            b"HTTP/1.1 200 OK\r\nX-Bad: \xff\r\nContent-Length: 0\r\n\r\n",
        );
        await_close(&mut socket);
    });
    let message = open_error(&url, PATIENCE);
    assert!(message.contains("non-UTF-8 response header"), "{message}");
    server.join().expect("peer");
}

#[test]
fn a_redirect_is_refused_and_not_followed() {
    let target = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    target.set_nonblocking(true).expect("nonblocking");
    let location = format!("http://{}/mcp", target.local_addr().expect("address"));
    let (url, server) = peer(move |mut socket, _| {
        send(
            &mut socket,
            format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
        );
        await_close(&mut socket);
    });
    let error = client(PATIENCE)
        .open_stream(post(&url, b"{}"))
        .err()
        .expect("redirect refused");
    assert!(
        error.to_string().contains("redirect (status 307)"),
        "{error}"
    );
    server.join().expect("peer");
    assert_eq!(
        target.accept().expect_err("no connection").kind(),
        ErrorKind::WouldBlock
    );
}

/// The SDK asks for no encoding and decodes none, so compressed bytes never verify.
const COMPRESSED: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xab\x56\x02\x00\xff\n\n";

#[test]
fn a_compressed_stream_delivers_nothing() {
    let (url, server) = peer(|mut socket, seen| {
        let (auth, _) = signed_stream(&seen.request_sig);
        send_stream_head(&mut socket, &format!("Content-Encoding: gzip\r\n{auth}"));
        send_chunk(&mut socket, COMPRESSED);
        send(&mut socket, b"0\r\n\r\n");
        await_close(&mut socket);
    });
    let mut stream = verified(&url);
    assert!(matches!(stream.next(), Some(Err(_))));
    assert_eq!(stream.frames_verified(), 0);
    assert!(stream.next().is_none());
    drop(stream);
    server.join().expect("peer");
}

#[test]
fn a_compressed_buffered_answer_fails_verification() {
    let signing = oracle();
    let server_key = signing.pub_key;
    let (url, server) = peer(move |mut socket, seen| {
        let auth = signing.sign_response(&seen.request_sig, 200, br#"{"ok":true}"#);
        send(
            &mut socket,
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nJack-Auth: {auth}\r\nContent-Length: {}\r\n\r\n",
                COMPRESSED.len()
            )
            .as_bytes(),
        );
        send(&mut socket, COMPRESSED);
        await_close(&mut socket);
    });
    let mut client = client(PATIENCE);
    client.server_key = server_key;
    assert!(matches!(
        client.open_stream(post(&url, b"{}")),
        Err(TransportError::Protocol(_))
    ));
    server.join().expect("peer");
}

#[test]
fn a_refused_request_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).expect("nonblocking");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    assert!(request_target(&url).is_ok());
    let transport = make_transport(PATIENCE, None);
    let request = |method: &str, headers: &[(&str, &str)], body: &[u8]| HttpRequest {
        method: method.to_owned(),
        url: url.clone(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body: body.to_vec(),
    };
    let cases = [
        (request("CONNECT", &[], b""), "CONNECT is refused"),
        (request("B@D", &[], b""), "invalid method"),
        (request("GET", &[], b"x"), "request body is refused"),
        (
            request("POST", &[("Content-Length", "0")], b""),
            "framing header",
        ),
        (
            request("POST", &[("Transfer-Encoding", "chunked")], b""),
            "framing header",
        ),
        (request("POST", &[("a b", "1")], b""), "invalid header name"),
        (request("POST", &[("a", "\n")], b""), "invalid header value"),
        (
            request("POST", &[("Authorization", "\u{e9}")], b""),
            "must be UTF-8",
        ),
        (
            request("POST", &[("Host", "a"), ("host", "b")], b""),
            "duplicate Host",
        ),
    ];
    for (request, expected) in cases {
        match transport.open_stream(request) {
            Err(TransportError::Client(message)) => {
                assert!(message.contains(expected), "{message}")
            }
            Err(other) => panic!("{expected}: {other:?}"),
            Ok(_) => panic!("{expected}: accepted"),
        }
    }
    assert_eq!(
        listener.accept().expect_err("no connection").kind(),
        ErrorKind::WouldBlock
    );
}
