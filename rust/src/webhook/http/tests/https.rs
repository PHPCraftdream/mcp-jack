//! Tests of the real transport that need no TLS peer: the nested runtime of
//! the receiver entry point and the response phase over an in-memory pipe.

use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::webhook::delivery::LastError;
use crate::webhook::http::https::{read_response, HttpsTransport};
use crate::webhook::http::transport::{TransportRequest, TransportResponse, WebhookTransport};
use crate::webhook::ssrf::delivery::ConnectTarget;

/// The receiver entry point refreshes its card on a Tokio thread, where a
/// nested `block_on` and the drop of a runtime panic; the transport must answer
/// there as anywhere, also when the deadline has already passed.
#[tokio::test]
async fn the_transport_can_be_called_from_a_tokio_thread() {
    // A port that was just released refuses connections.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("local port")
        .port();
    let mut request = TransportRequest {
        url: format!("https://127.0.0.1:{port}/card"),
        method: "GET",
        headers: Vec::new(),
        body: Vec::new(),
        connect: ConnectTarget {
            address: "127.0.0.1".to_owned(),
            host_header: format!("127.0.0.1:{port}"),
            sni: None,
        },
        connect_timeout: Duration::from_secs(5),
        response_timeout: Duration::from_secs(5),
        deadline: Instant::now() + Duration::from_secs(5),
        max_body_bytes: 1024,
    };
    let transport = HttpsTransport::new().expect("transport");
    assert!(transport.send(&request).is_err(), "nothing listens there");
    request.deadline = Instant::now();
    let spent = transport.send(&request).expect_err("no time is left");
    assert_eq!(spent.error, LastError::Timeout);
}

/// The answer of a peer that writes `wire` and then closes or stalls.
async fn answer(wire: &'static [u8], stall: bool) -> TransportResponse {
    let (client, mut server) = tokio::io::duplex(4096);
    let peer = tokio::spawn(async move {
        let mut request = [0u8; 1024];
        let _ = server.read(&mut request).await;
        server.write_all(wire).await.expect("the pipe is open");
        if stall {
            std::future::pending::<()>().await;
        }
    });
    let (mut sender, connection) = http1::handshake::<_, Full<Bytes>>(TokioIo::new(client))
        .await
        .expect("handshake");
    let driver = tokio::spawn(connection);
    let request = ::http::Request::builder()
        .uri("/hook")
        .header("Host", "example.test")
        .body(Full::new(Bytes::new()))
        .expect("request");
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    let response = read_response(&mut sender, request, 1024, deadline)
        .await
        .expect("the status arrived");
    driver.abort();
    peer.abort();
    response
}

/// R1.7: the status decides the attempt; a body that breaks off or stalls must
/// not turn an accepted delivery into a retry, nor look like a complete body.
#[tokio::test]
async fn r1_7_a_received_status_survives_a_broken_or_stalled_body() {
    const PARTIAL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{\"a\"";
    for stall in [false, true] {
        let response = answer(PARTIAL, stall).await;
        assert_eq!(response.status, 200, "stall {stall}");
        assert!(response.body.is_empty(), "stall {stall}");
    }
    let whole = answer(b"HTTP/1.1 410 Gone\r\nContent-Length: 2\r\n\r\nno", false).await;
    assert_eq!((whole.status, whole.body.as_slice()), (410, &b"no"[..]));
}
