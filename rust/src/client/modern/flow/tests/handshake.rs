//! The legacy handshake is complete only once both of its requests succeeded.

use super::*;

#[test]
fn a_refused_initialized_notification_caches_nothing() {
    let notified = Mutex::new(0usize);
    let stub = StubTransport::new(Box::new(move |req, _auth| {
        let id = req.id().unwrap_or(0);
        match req.method().as_str() {
            "server/discover" => (405, String::new(), vec![]),
            "initialize" => (200, initialize_result(id, LEGACY_VERSION), session_header()),
            "notifications/initialized" => {
                let mut seen = notified.lock().expect("counter");
                *seen += 1;
                let status = if *seen == 1 { 500 } else { 202 };
                (status, String::new(), vec![])
            }
            "tools/call" => (200, call_result(id), vec![]),
            other => panic!("unexpected method {other}"),
        }
    }));
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    let err = client
        .call_tool_raw("jack.whoami", None)
        .expect_err("the notification was refused");
    assert!(
        err.to_string()
            .contains("notifications/initialized reply has HTTP status 500"),
        "{err}"
    );
    assert_eq!(cached_era(&client), None);
    assert_eq!(cached_session(&client), None);

    client
        .call_tool_raw("jack.whoami", None)
        .expect("the next call starts over");
    assert_eq!(
        stub.methods(),
        [
            "server/discover",
            "initialize",
            "notifications/initialized",
            "server/discover",
            "initialize",
            "notifications/initialized",
            "tools/call"
        ]
    );
}
