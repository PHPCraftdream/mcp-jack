use super::*;

#[test]
fn scheme_checked_before_parameters() {
    let (key, entry) = test_key("alice");
    let v = verifier(config(NOW, seeded_state(&[&entry]), None));

    let mut req = get(&key, &entry.kid, NOW, &nonce(1));
    req.auth_values = vec!["v2 kid=xx".to_owned()];
    let res = v.verify(&req);
    // Path ends at step 3: the scheme is examined before any parameter
    // grammar, so the malformed kid/nonce are never checked.
    assert_eq!(res.http_status, 401);
    assert_eq!(res.code, codes::UNSUPPORTED_VERSION);
    assert!(!res.nonce_recorded);

    // Step 3: unsupported_version.
    req.auth_values = vec!["v2".to_owned()];
    assert_eq!(v.verify(&req).code, codes::UNSUPPORTED_VERSION);

    // "V1" is not a v+digits scheme: malformed_auth, not
    // unsupported_version. Path ends at step 2.
    req.auth_values = vec![format!(
        "V1 kid={},ts={NOW},nonce={},sig={}",
        entry.kid,
        nonce(1),
        "A".repeat(86)
    )];
    assert_eq!(v.verify(&req).code, codes::MALFORMED_AUTH);
}

#[test]
fn unknown_key_vs_enrollment_exception() {
    let (alice_key, alice) = test_key("alice");
    let (mallory_key, mallory) = test_key("mallory");
    let state = seeded_state(&[&alice]);
    add_invite(&state, NOW + 60);
    let v = verifier(config(NOW, Arc::clone(&state), None));

    // (a) Unregistered kid, plain call: ends at step 4 unknown_key.
    let req = post_call("svc.status", None, &mallory_key, &mallory.kid, &nonce(1));
    let res = v.verify(&req);
    assert_eq!(res.http_status, 401);
    assert_eq!(res.code, codes::UNKNOWN_KEY);
    assert!(!res.nonce_recorded);

    // (b) Enrollment whose submitted key does not hash to kid: ends at
    // step 4 unknown_key (enrollment shape matches, the submitted key is
    // valid, but key_id(submitted) != kid).
    let body = call_body(
        TOOL_ENROLL,
        Some(&enroll_args_at(&alice.public_key, &mallory.kid, NOW)),
    );
    let req = signed(
        "POST",
        "/mcp",
        body.as_bytes(),
        &mallory_key,
        &mallory.kid,
        NOW,
        &nonce(2),
    );
    assert_eq!(v.verify(&req).code, codes::UNKNOWN_KEY);

    // (c) Small-order key: 400 key_rejected even though its hash != kid.
    // Ends at spec 03 section 3.2 step 3: validity precedes the hash
    // comparison.
    let bad_pub = encode_b64url(&[1u8; 32]);
    let body = call_body(
        TOOL_ENROLL,
        Some(&enroll_args_at(&bad_pub, &mallory.kid, NOW)),
    );
    let req = signed(
        "POST",
        "/mcp",
        body.as_bytes(),
        &mallory_key,
        &mallory.kid,
        NOW,
        &nonce(3),
    );
    let res = v.verify(&req);
    assert_eq!(res.http_status, 400);
    assert_eq!(res.code, codes::KEY_REJECTED);

    // (d) Valid enrollment, no handler: steps 4 (exception ok), 5
    // skipped, 6, 7, 8 pass; ends at step 9 native dispatch: 403
    // operation_denied, nonce consumed, no audit event.
    let (carol_key, carol) = test_key("carol");
    let state = seeded_state(&[&alice]);
    add_invite(&state, NOW + 60);
    let v = verifier(config(NOW, state, None));
    let body = call_body(TOOL_ENROLL, Some(&enroll_args(&carol)));
    let req = signed(
        "POST",
        "/mcp",
        body.as_bytes(),
        &carol_key,
        &carol.kid,
        NOW,
        &nonce(4),
    );
    let res = v.verify(&req);
    assert_eq!(res.http_status, 403);
    assert_eq!(res.code, codes::OPERATION_DENIED);
    assert!(res.native);
    assert!(res.nonce_recorded);
    assert!(res.audit.is_none());

    // (e) Same with a handler: accepted, audit success.
    let state = seeded_state(&[&alice]);
    add_invite(&state, NOW + 60);
    let v = verifier(config(NOW, state, Some(stub())));
    let body = call_body(TOOL_ENROLL, Some(&enroll_args(&carol)));
    let req = signed(
        "POST",
        "/mcp",
        body.as_bytes(),
        &carol_key,
        &carol.kid,
        NOW,
        &nonce(5),
    );
    let res = v.verify(&req);
    assert!(res.accepted);
    assert_eq!(res.structured, Some(serde_json::Value::Null));
    assert!(res.nonce_recorded);
    let event = res.audit.expect("enroll is audited");
    assert_eq!(event.tool, TOOL_ENROLL);
    assert_eq!(event.outcome, AUDIT_SUCCESS);
    assert_eq!(event.actor_kid, carol.kid);
    assert_eq!(event.actor_name, "");
    assert_eq!(event.target, carol.kid);

    // (f) Registered kid enrolling again: step 4 takes the normal
    // (registered) path through steps 6-8; ends at step 9 with the
    // handler rejection 409, audit failure.
    let v = verifier(config(NOW, seeded_state(&[&alice]), Some(stub())));
    let req = post_call(
        TOOL_ENROLL,
        Some(&format!(r#"{{"public_key":"{}"}}"#, alice.public_key)),
        &alice_key,
        &alice.kid,
        &nonce(6),
    );
    let res = v.verify(&req);
    assert_eq!(res.http_status, 409);
    assert_eq!(res.code, codes::KEY_EXISTS);
    let event = res.audit.expect("enroll is audited");
    assert_eq!(event.outcome, AUDIT_FAILURE);
    assert_eq!(event.code, codes::KEY_EXISTS);

    // (g) Unknown kid, an out-of-range number in a member the exception
    // never reads: the raw-member decode must not fail on it, so the
    // request passes step 4 (Go/TS continue to the invite check) and
    // ends at step 9 like (d); without the raw decode this is 401
    // unknown_key.
    let body = call_body(
        TOOL_ENROLL,
        Some(&enroll_args(&carol).replacen('{', r#"{"x":1e999,"#, 1)),
    );
    let req = signed(
        "POST",
        "/mcp",
        body.as_bytes(),
        &carol_key,
        &carol.kid,
        NOW,
        &nonce(7),
    );
    let state = seeded_state(&[&alice]);
    add_invite(&state, NOW + 60);
    let v = verifier(config(NOW, state, None));
    let res = v.verify(&req);
    assert_eq!(res.http_status, 403);
    assert_eq!(res.code, codes::OPERATION_DENIED);
    assert!(res.nonce_recorded);
    assert!(res.audit.is_none());
}

#[test]
fn enrollment_exception_requires_live_invite() {
    let (_, carol) = test_key("carol");
    let (_, mallory) = test_key("mallory");
    let good = enroll_args(&carol);
    let change = |from: &str, to: &str| {
        assert!(good.contains(from), "{from}");
        good.replacen(from, to, 1)
    };
    let bearer = |member: &str| {
        format!(
            r#"{{"{member}":"{}","invite_proof":"{}","name":"fresh","public_key":"{}"}}"#,
            invite_code(),
            encode_b64url(&[0u8; 64]),
            carol.public_key
        )
    };
    let live = Some(NOW + 60);
    let cases: [(&str, Option<i64>, String); 11] = [
        ("no invite in state", None, good.clone()),
        ("expired at now", Some(NOW), good.clone()),
        ("the code as a bearer value", live, bearer("code")),
        ("the code as the invite key", live, bearer("invite_key")),
        (
            "padded key",
            live,
            change(r#"","invite_proof""#, r#"=","invite_proof""#),
        ),
        ("padded proof", live, change(r#"","name""#, r#"=","name""#)),
        ("another name", live, change("fresh", "other")),
        ("no name", live, change(r#""name":"fresh","#, "")),
        ("name is not a string", live, change(r#""fresh""#, "7")),
        (
            "a proof captured from another key",
            live,
            enroll_args_at(&carol.public_key, &mallory.kid, NOW),
        ),
        (
            "a proof for another time",
            live,
            enroll_args_at(&carol.public_key, &carol.kid, NOW - 1),
        ),
    ];
    for (label, expires_at, args) in cases {
        let state = seeded_state(&[]);
        if let Some(expires_at) = expires_at {
            add_invite(&state, expires_at);
        }
        let nonces_store = Arc::new(NonceStore::new());
        let cfg = config_with_nonces(NOW, state, Some(stub()), nonces_store.clone());
        let (req, _) = enroll_request(&args, 1);
        let res = verifier(cfg).verify(&req);
        assert_eq!(res.http_status, 401, "{label}");
        assert_eq!(res.code, codes::UNKNOWN_KEY, "{label}");
        assert!(!res.nonce_recorded, "{label}");
        assert!(res.audit.is_none(), "{label}");
        // The nonce is still unused: the rejection never touched the store.
        let (kid, n) = (test_key("carol").1.kid, nonce(1));
        assert!(
            !nonces_store.check_and_record(&kid, &n, NOW, NOW + 60),
            "{label}"
        );
    }
}

#[test]
fn enrollment_exception_accepts_live_invite() {
    let state = seeded_state(&[]);
    add_invite(&state, NOW + 1);
    let v = verifier(config(NOW, state, Some(stub())));
    let (_, carol) = test_key("carol");
    let (req, _) = enroll_request(&enroll_args(&carol), 1);
    let res = v.verify(&req);
    assert!(res.accepted, "code: {}", res.code);
    assert!(res.nonce_recorded);
}

#[test]
fn enrollment_with_duplicate_members_is_unknown_key() {
    let state = seeded_state(&[]);
    add_invite(&state, NOW + 60);
    let v = verifier(config(NOW, state, Some(stub())));
    let (_, carol) = test_key("carol");
    let args = enroll_args(&carol).replacen('{', r#"{"name":"fresh","#, 1);
    let (req, _) = enroll_request(&args, 1);
    let res = v.verify(&req);
    assert_eq!(res.http_status, 401);
    assert_eq!(res.code, codes::UNKNOWN_KEY);
    assert!(!res.nonce_recorded);
}

/// Answers the cheap check with "none" and counts the lookups that only
/// happen after the body was parsed.
struct NoLiveInvites(Arc<dyn StateStore>, std::sync::atomic::AtomicUsize);

impl StateStore for NoLiveInvites {
    fn view(&self) -> crate::server::state::StateView {
        self.0.view()
    }
    fn lookup(&self, kid: &str) -> Option<RegistryEntry> {
        self.0.lookup(kid)
    }
    fn lookup_invite(&self, invite_id: &str) -> Option<InviteRecord> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.lookup_invite(invite_id)
    }
    fn has_live_invite(&self, _: i64) -> bool {
        false
    }
    fn update(
        &self,
        f: &mut dyn FnMut(&mut crate::server::state::StateEdit) -> Result<(), JackError>,
    ) -> Result<(), JackError> {
        self.0.update(f)
    }
}

/// Reaching the invite lookup would mean that the body of an unauthenticated
/// caller was parsed although no invite is live.
#[test]
fn unknown_key_body_is_not_parsed_without_a_live_invite() {
    let (key, entry) = test_key("carol");
    let memory: Arc<dyn StateStore> = Arc::new(MemoryState::new());
    assert!(!memory.has_live_invite(NOW));
    add_invite(&memory, NOW + 60);
    assert!(memory.has_live_invite(NOW + 59));
    assert!(!memory.has_live_invite(NOW + 60));

    let body = call_body(TOOL_ENROLL, Some(&enroll_args(&entry)));
    let request = signed(
        "POST",
        "/mcp",
        body.as_bytes(),
        &key,
        &entry.kid,
        NOW,
        &nonce(1),
    );
    let control = verifier(config(NOW, Arc::clone(&memory), Some(stub()))).verify(&request);
    assert_ne!(control.code, codes::UNKNOWN_KEY, "the control must enroll");

    let store = Arc::new(NoLiveInvites(memory, Default::default()));
    let state: Arc<dyn StateStore> = Arc::clone(&store) as _;
    let refused = verifier(config(NOW, state, Some(stub()))).verify(&request);
    assert_eq!(refused.code, codes::UNKNOWN_KEY);
    assert!(!refused.nonce_recorded);
    assert_eq!(store.1.load(Ordering::SeqCst), 0, "the body was parsed");
}

/// A used invite is never live again, and an invite stored by an earlier build
/// (whose id is the hash of the code) cannot be used with the code as its key.
#[test]
fn used_and_legacy_invites_enroll_nobody() {
    let (_, carol) = test_key("carol");
    let raw = decode_b64url_fixed(&invite_code(), 32).unwrap();
    let id = invite_id(&invite_code()).unwrap();
    for (label, record, args) in [
        (
            "used",
            InviteRecord {
                invite_id: id,
                used_by: Some("k1".to_owned()),
                used_at: Some(NOW - 1),
                ..InviteRecord::default()
            },
            enroll_args(&carol),
        ),
        (
            "legacy",
            InviteRecord {
                invite_id: key_id(&raw),
                ..InviteRecord::default()
            },
            format!(
                r#"{{"invite_key":"{}","invite_proof":"{}","name":"fresh","public_key":"{}"}}"#,
                invite_code(),
                encode_b64url(&[0u8; 64]),
                carol.public_key
            ),
        ),
    ] {
        let state = seeded_state(&[]);
        state
            .update(&mut |edit| {
                edit.put_invite(InviteRecord {
                    created_by: "root".to_owned(),
                    created_at: NOW - 10,
                    expires_at: NOW + 60,
                    ..record.clone()
                });
                Ok(())
            })
            .unwrap();
        let (req, _) = enroll_request(&args, 1);
        let res = verifier(config(NOW, state, Some(stub()))).verify(&req);
        assert_eq!(res.code, codes::UNKNOWN_KEY, "{label}");
        assert!(!res.nonce_recorded, "{label}");
    }
}
