//! The 1 MiB answer cap is that of the decrypted body: an envelope may exceed
//! it by its overhead, a plain answer not at all.

use mcp_jack::client::transport::{
    HttpResponse, OpenStreamResult, Transport, TransportError, MAX_BODY_BYTES,
};
use mcp_jack::encryption::Encryption;

use super::harness::*;

fn assert_cap(size: usize, outcome: Result<HttpResponse, TransportError>, case: &str) {
    match outcome {
        Ok(response) => {
            assert!(size <= MAX_BODY_BYTES, "{case}: accepted");
            assert_eq!(response.body.len(), size, "{case}");
        }
        Err(error) => {
            assert!(size > MAX_BODY_BYTES, "{case}: {error}");
            assert_eq!(
                error,
                TransportError::Client("jack client: response body exceeds 1048576 bytes".into()),
                "{case}"
            );
        }
    }
}

#[test]
fn the_cap_is_that_of_the_body_the_caller_gets() {
    for mode in [Encryption::Off, Encryption::Required] {
        let server = Server::start(Options::mode(mode));
        let transport = server.transport(Probe::new(), mode);
        for size in [MAX_BODY_BYTES, MAX_BODY_BYTES + 1] {
            let tool = format!("svc.size.{size}");
            let request = call(&server.url(), &tool, false);
            let case = format!("{mode:?} {size}");
            assert_cap(size, transport.round_trip(request.clone()), &case);
            // The buffered answer of a stream call.
            let outcome = transport.open_stream(request).map(|result| match result {
                OpenStreamResult::Response(response) => response,
                OpenStreamResult::Stream(_) => panic!("{case}: a stream"),
            });
            assert_cap(size, outcome, &format!("stream {case}"));
        }
    }
}
