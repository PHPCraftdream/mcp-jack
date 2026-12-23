//! No client error quotes the answer, which may be decrypted content.

use super::*;

const MARKER: &str = "ANSWER-MARKER";

/// A client whose every request gets `body(id)`.
fn answering(era: ClientEra, body: impl Fn(i64) -> String + Send + Sync + 'static) -> Client {
    let stub = StubTransport::new(Box::new(move |req, _auth| {
        (200, body(req.id().unwrap_or(0)), vec![])
    }));
    mk_client(stub, era)
}

fn structured(value: &'static str) -> Client {
    answering(ClientEra::Legacy, move |id| {
        format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"structuredContent":{value}}}}}"#)
    })
}

fn assert_fixed(error: ClientError, text: &str) {
    assert_eq!(error.to_string(), text);
    assert!(!format!("{error:?}").contains(MARKER), "{error:?}");
}

#[test]
fn undecodable_answers_are_reported_with_fixed_texts() {
    let decoding = "jack client: decoding json-rpc response";
    let content = "jack client: decoding structuredContent";

    let tool = answering(ClientEra::Legacy, |_| format!(r#"{{"result":"{MARKER}"}}"#));
    assert_fixed(tool.call_tool_raw("svc.x", None).unwrap_err(), decoding);

    let call = answering(ClientEra::Legacy, |_| format!(r#"{{"error":"{MARKER}"}}"#));
    assert_fixed(call.call("svc/x", None).unwrap_err(), decoding);

    let listing = answering(ClientEra::Modern, |_| MARKER.to_owned());
    assert_fixed(listing.refresh_tool_catalog().unwrap_err(), decoding);

    let typed = structured(r#""ANSWER-MARKER""#);
    assert_fixed(typed.call_tool::<i64>("svc.x", None).unwrap_err(), content);

    let whoami = structured(r#"{"kid":"k","name":"n","admin":"ANSWER-MARKER"}"#);
    assert_fixed(whoami.whoami().map(|_| ()).unwrap_err(), content);
}

#[test]
fn a_refused_handshake_quotes_nothing() {
    for (reply, text) in [
        (None, "the reply is not JSON"),
        (
            Some(MARKER),
            "result.protocolVersion is not an implemented version",
        ),
    ] {
        let client = {
            let stub = StubTransport::new(Box::new(move |req, _auth| {
                let id = req.id().unwrap_or(0);
                let body = match (req.method().as_str(), reply) {
                    ("server/discover", _) => return (405, String::new(), vec![]),
                    (_, None) => MARKER.to_owned(),
                    (_, Some(version)) => initialize_result(id, version),
                };
                (200, body, vec![])
            }));
            mk_client(stub, ClientEra::Auto)
        };
        let error = client.call_tool_raw("svc.x", None).unwrap_err();
        assert_fixed(
            error,
            &format!("jack client: initialize handshake failed: {text}"),
        );
    }
}
