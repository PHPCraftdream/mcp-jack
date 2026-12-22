//! The `-32022` fallback to the legacy era (spec 04 `C9`).

use super::*;

/// A server whose `server/discover` (or first modern `tools/call`) refuses the
/// version with `-32022` and then serves the legacy era. The first
/// `failures` `initialize` requests fail.
fn legacy_only(
    refused_method: &'static str,
    supported: &'static str,
    failures: usize,
) -> Arc<StubTransport> {
    let initialized = Mutex::new(0usize);
    StubTransport::new(Box::new(move |req, _auth| {
        let id = req.id().unwrap_or(0);
        let method = req.method();
        let modern = req.params().get("_meta").is_some();
        if modern && method == refused_method {
            return (400, version_mismatch(id, supported), vec![]);
        }
        match method.as_str() {
            "server/discover" => (200, discover_result(id), vec![]),
            "initialize" => {
                let mut seen = initialized.lock().expect("counter");
                *seen += 1;
                if *seen <= failures {
                    (500, String::new(), vec![])
                } else {
                    (200, initialize_result(id, LEGACY_VERSION), session_header())
                }
            }
            "notifications/initialized" => (202, String::new(), vec![]),
            "tools/call" => (200, call_result(id), vec![]),
            other => panic!("unexpected method {other}"),
        }
    }))
}

/// A legacy request after the handshake: version and session, nothing modern.
fn assert_legacy_call(recorded: &Recorded) {
    assert_eq!(recorded.method(), "tools/call");
    assert_eq!(
        recorded.header("MCP-Protocol-Version"),
        Some(LEGACY_VERSION)
    );
    assert_eq!(recorded.header("Mcp-Session-Id"), Some(SESSION));
    assert_eq!(recorded.header("Mcp-Method"), None);
    assert!(recorded.params().get("_meta").is_none());
}

#[test]
fn a_probe_offered_a_legacy_version_runs_the_handshake() {
    for supported in [
        r#"["2027-01-01","2025-11-25"]"#,
        r#"["2026-07-28","2025-11-25"]"#,
    ] {
        let stub = legacy_only("server/discover", supported, 0);
        let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

        client.call_tool_raw("jack.whoami", None).expect("fallback");
        client.call_tool_raw("jack.whoami", None).expect("cached");

        assert_eq!(
            stub.methods(),
            [
                "server/discover",
                "initialize",
                "notifications/initialized",
                "tools/call",
                "tools/call"
            ]
        );
        let seen = stub.seen();
        assert_eq!(seen[1].header("MCP-Protocol-Version"), None);
        assert_eq!(seen[1].params()["protocolVersion"], LEGACY_VERSION);
        assert_legacy_call(&seen[3]);
        assert_legacy_call(&seen[4]);
    }
}

#[test]
fn a_failed_handshake_after_the_probe_records_no_version() {
    let stub = legacy_only("server/discover", r#"["2025-11-25"]"#, 1);
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    let err = client
        .call_tool_raw("jack.whoami", None)
        .expect_err("initialize fails");
    assert!(err.to_string().contains("handshake failed"), "{err}");
    assert_eq!(cached_era(&client), None);
    client
        .call_tool_raw("jack.whoami", None)
        .expect("the next call negotiates afresh");

    assert_eq!(
        stub.methods(),
        [
            "server/discover",
            "initialize",
            "server/discover",
            "initialize",
            "notifications/initialized",
            "tools/call"
        ]
    );
    let seen = stub.seen();
    assert_eq!(seen[2].header("MCP-Protocol-Version"), Some(MODERN_MIN));
    assert_legacy_call(&seen[5]);
}

#[test]
fn an_operation_offered_a_legacy_version_runs_the_handshake() {
    let stub = legacy_only("tools/call", r#"["2025-11-25"]"#, 0);
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    client.call_tool_raw("jack.whoami", None).expect("fallback");
    client.call_tool_raw("jack.whoami", None).expect("cached");

    assert_eq!(
        stub.methods(),
        [
            "server/discover",
            "tools/call",
            "initialize",
            "notifications/initialized",
            "tools/call",
            "tools/call"
        ]
    );
    let seen = stub.seen();
    assert_eq!(seen[1].header("MCP-Protocol-Version"), Some(MODERN_MIN));
    assert_legacy_call(&seen[4]);
    assert_legacy_call(&seen[5]);
}

#[test]
fn a_failed_handshake_after_the_operation_forgets_the_modern_era() {
    let stub = legacy_only("tools/call", r#"["2025-11-25"]"#, 1);
    let client = mk_client(Arc::clone(&stub), ClientEra::Auto);

    let err = client
        .call_tool_raw("jack.whoami", None)
        .expect_err("initialize fails");
    assert!(err.to_string().contains("handshake failed"), "{err}");
    assert_eq!(cached_era(&client), None);
    let _ = client.call_tool_raw("jack.whoami", None);

    assert_eq!(
        stub.methods(),
        [
            "server/discover",
            "tools/call",
            "initialize",
            "server/discover",
            "tools/call",
            "initialize",
            "notifications/initialized",
            "tools/call"
        ]
    );
    let seen = stub.seen();
    assert_eq!(seen[3].header("MCP-Protocol-Version"), Some(MODERN_MIN));
    assert_legacy_call(&seen[7]);
}

#[test]
fn a_fixed_modern_client_never_sends_a_legacy_version_as_modern() {
    let stub = legacy_only("tools/call", r#"["2025-11-25"]"#, 0);
    let client = mk_client(Arc::clone(&stub), ClientEra::Modern);

    for _ in 0..2 {
        match client.call_tool_raw("jack.whoami", None) {
            Err(ClientError::Rpc(rpc)) => assert_eq!(rpc.code, -32022),
            other => panic!("expected the version refusal, got {other:?}"),
        }
    }
    let seen = stub.seen();
    assert_eq!(seen.len(), 2, "one request per call");
    for recorded in &seen {
        assert_eq!(recorded.header("MCP-Protocol-Version"), Some(MODERN_MIN));
    }
}
