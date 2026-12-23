//! Signed streams inside a session (spec section 4.4).

use mcp_jack::client::transport::OpenStreamResult;
use mcp_jack::encryption::Encryption;
use mcp_jack::stream::StreamCode;

use super::harness::*;

#[test]
fn a_stream_is_encrypted_end_to_end() {
    for mode in [Encryption::Off, Encryption::Required] {
        let server = Server::start(Options::mode(mode));
        let capture = Capture::to(server.address());
        let transport = server.transport(Probe::new(), mode);
        let request = call(&capture.url(), "svc.events", true);
        let OpenStreamResult::Stream(stream) = transport.open_stream(request).expect("open") else {
            panic!("{mode:?}: not a stream");
        };
        let messages: Vec<String> = stream.map(|m| m.expect("verified")).collect();
        assert_eq!(
            messages,
            [
                r#"{"note":"STREAM-MARKER one"}"#,
                r#"{"note":"STREAM-MARKER two"}"#
            ],
            "{mode:?}"
        );
        assert_eq!(capture.contains("STREAM-MARKER"), mode == Encryption::Off);
        assert_eq!(server.handled()[0].encrypted, mode != Encryption::Off);
    }
}

#[test]
fn the_transport_signal_is_recognised_after_decryption() {
    let mut options = Options::mode(Encryption::Required);
    // The smallest cap a server accepts; the handler's message is longer.
    options.frame_max_bytes = 1024;
    let server = Server::start(options);
    let transport = server.transport(Probe::new(), Encryption::Required);
    let request = call(&server.url(), "svc.big", true);
    let OpenStreamResult::Stream(mut stream) = transport.open_stream(request).expect("open") else {
        panic!("not a stream");
    };
    let failure = stream.next().expect("terminal").expect_err("signal");
    assert_eq!(failure.code, StreamCode::FrameTooLarge);
}

#[test]
fn a_buffered_answer_to_a_stream_request_is_decrypted() {
    let server = Server::start(Options::mode(Encryption::Required));
    let transport = server.transport(Probe::new(), Encryption::Required);
    // The legacy era has no stream: the signed 501 comes back inside the session.
    let request = call(&server.url(), "svc.events", false);
    let OpenStreamResult::Response(response) = transport.open_stream(request).expect("answer")
    else {
        panic!("unexpected stream");
    };
    assert_eq!(response.status, 501);
    assert!(String::from_utf8_lossy(&response.body).contains("streaming_unsupported"));
}
