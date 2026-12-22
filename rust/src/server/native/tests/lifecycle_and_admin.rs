use super::*;

#[test]
fn bootstrap_then_enroll() {
    // One store shared by bootstrap and both enroll calls: the invite must
    // be visible to the tool calls.
    let state = Arc::new(MemoryState::new());
    let opts = || NativeOptions::default().with_random_bytes(|n| Ok(vec![0xA5; n]));
    // TTL bounds (Go TestBootstrapAdminThenEnroll).
    assert_eq!(
        bootstrap_admin(state.as_ref(), NOW, 0, opts())
            .unwrap_err()
            .code,
        "internal_error"
    );
    let err = bootstrap_admin(state.as_ref(), NOW, MAX_INVITE_TTL + 1, opts())
        .expect_err("TTL above maximum must be rejected");
    assert_eq!(err.http_status, 0);
    assert_eq!(err.code, "internal_error");

    let code = bootstrap_admin(state.as_ref(), NOW, 600, opts()).unwrap();
    let view = state.view();
    assert_eq!(view.invites.len(), 1);
    assert!(view.invites[0].admin);
    assert_eq!(view.invites[0].created_by, "bootstrap");
    assert_eq!(view.invites[0].expires_at, NOW + 600);

    // First enrollment succeeds; the entry carries the invite's grants.
    let first = test_key("enroll-1", "first");
    let native = deterministic_native();
    let mut call = make_call(
        TOOL_ENROLL,
        enroll_args(&code, "first", &first),
        None,
        &first.kid,
        Arc::clone(&state) as Arc<dyn StateStore>,
    );
    let res = native.call(&mut call).unwrap();
    assert_eq!(res.structured["kid"], first.kid.as_str());
    assert_eq!(res.structured["name"], "first");
    assert_eq!(res.structured["admin"], true);
    // Stored entry: admin from the invite, kid from the submitted key.
    let view = state.view();
    assert_eq!(view.keys.len(), 1);
    assert_eq!(view.keys[0].kid, first.kid);
    assert_eq!(view.keys[0].name, "first");
    assert!(view.keys[0].admin);
    assert_eq!(view.keys[0].not_after, None);
    // Single-use: the record names the key, a second use is invalid.
    let invites = state.view().invites;
    assert_eq!(invites.len(), 1);
    assert_eq!(invites[0].used_by.as_deref(), Some(first.kid.as_str()));
    assert_eq!(invites[0].used_at, Some(NOW));
    let second = test_key("enroll-2", "second");
    let mut call = make_call(
        TOOL_ENROLL,
        enroll_args(&code, "second", &second),
        None,
        &second.kid,
        Arc::clone(&state) as Arc<dyn StateStore>,
    );
    let err = native.call(&mut call).unwrap_err();
    assert_eq!(err.http_status, 403);
    assert_eq!(err.code, codes::INVALID_INVITE);
}

#[test]
fn enroll_default_invite_is_not_admin() {
    // An invite without the admin member enrolls admin=false (spec 03
    // sections 3.3 and 3.2: absent admin defaults to false).
    let state = Arc::new(MemoryState::new());
    let caller = admin_key("admin", "root");
    seed(std::slice::from_ref(&caller), &[], state.as_ref());
    let native = deterministic_native();
    let mut call = make_call(
        TOOL_ADMIN_INVITE_CREATE,
        raw_args("{}"),
        Some(&caller),
        &caller.kid,
        Arc::clone(&state) as Arc<dyn StateStore>,
    );
    native.call(&mut call).unwrap();
    let invite = &state.view().invites[0];
    assert!(!invite.admin);
    let fresh = test_key("fresh", "newcomer");
    let mut call = make_call(
        TOOL_ENROLL,
        enroll_args(&encode_b64url(&[0xA5; 32]), "newcomer", &fresh),
        None,
        &fresh.kid,
        Arc::clone(&state) as Arc<dyn StateStore>,
    );
    let res = native.call(&mut call).unwrap();
    assert_eq!(res.structured["admin"], false);
    assert!(!state.lookup(&fresh.kid).unwrap().admin);
}

#[test]
fn rotate_preserves_admin() {
    // Rotation keeps the entry's admin and validity interval (spec 03
    // section 3.1: rotate only replaces kid and public_key).
    let state = Arc::new(MemoryState::new());
    let mut caller = admin_key("root", "root");
    caller.not_before = Some(NOW - 60);
    caller.not_after = Some(NOW + 3600);
    seed(std::slice::from_ref(&caller), &[], state.as_ref());
    let before = state.view();
    let native = deterministic_native();
    let old_signing = test_signing("root");
    let new_signing = test_signing("newroot");
    let new_pub_key = test_key("newroot", "root");
    let proof_string = rotate_proof_string(AUD, &caller.kid, &new_pub_key.kid, NOW);
    let old_key_proof = encode_b64url(&old_signing.sign(proof_string.as_bytes()));

    let mut invalid_call = make_call(
        TOOL_ROTATE_KEY,
        raw_args(&format!(
            r#"{{"public_key":"{}","proof":"{old_key_proof}"}}"#,
            new_pub_key.public_key
        )),
        Some(&caller),
        &caller.kid,
        Arc::clone(&state) as Arc<dyn StateStore>,
    );
    let err = native.call(&mut invalid_call).unwrap_err();
    assert_eq!(err.code, codes::INVALID_PROOF);
    assert_eq!(
        state.view(),
        before,
        "invalid proof must leave state unchanged"
    );

    // The new key signs the exact same rotate proof bytes; that proof is
    // valid for possession of the submitted replacement key.
    let new_key_proof = encode_b64url(&new_signing.sign(proof_string.as_bytes()));
    let mut valid_call = make_call(
        TOOL_ROTATE_KEY,
        raw_args(&format!(
            r#"{{"public_key":"{}","proof":"{new_key_proof}"}}"#,
            new_pub_key.public_key
        )),
        Some(&caller),
        &caller.kid,
        Arc::clone(&state) as Arc<dyn StateStore>,
    );
    native.call(&mut valid_call).unwrap();

    let rotated = state.lookup(&new_pub_key.kid).expect("rotated entry");
    assert!(rotated.admin);
    assert_eq!(rotated.name, "root");
    assert_eq!(rotated.not_before, caller.not_before);
    assert_eq!(rotated.not_after, caller.not_after);
    assert!(
        state.lookup(&caller.kid).is_none(),
        "old kid must be removed"
    );
}

#[test]
fn invite_code_is_never_stored() {
    let state = Arc::new(MemoryState::new());
    let caller = admin_key("admin", "root");
    seed(std::slice::from_ref(&caller), &[], state.as_ref());
    let native = deterministic_native();
    let mut call = make_call(
        TOOL_ADMIN_INVITE_CREATE,
        raw_args("{}"),
        Some(&caller),
        &caller.kid,
        Arc::clone(&state) as Arc<dyn StateStore>,
    );
    let res = native.call(&mut call).unwrap();
    let code = res.structured["code"].as_str().unwrap();
    assert_eq!(code.len(), 43);
    let dumped = format!("{:?}", (state.view().keys, state.view().invites));
    assert!(!dumped.contains(code), "invite code leaked into the store");
    // The stored invite id (its hash) may appear.
    assert!(dumped.contains(res.structured["invite_id"].as_str().unwrap()));
}

#[test]
fn admin_requires_admin_before_arguments() {
    let state = Arc::new(MemoryState::new());
    let caller = test_key("plain", "plain");
    seed(std::slice::from_ref(&caller), &[], state.as_ref());
    let native = Native::new(NativeOptions::default());
    let mut call = make_call(
        TOOL_ADMIN_USER_LIST,
        raw_args("7"),
        Some(&caller),
        &caller.kid,
        Arc::clone(&state) as Arc<dyn StateStore>,
    );
    let err = native.call(&mut call).unwrap_err();
    assert_eq!(err.http_status, 403);
    assert_eq!(err.code, codes::ADMIN_REQUIRED);
}

#[test]
fn last_admin_survives_concurrent_revokes() {
    let native = Native::new(NativeOptions::default());
    for _ in 0..50 {
        let state: Arc<dyn StateStore> = Arc::new(MemoryState::new());
        let a = admin_key("admin-a", "admin-a");
        let b = admin_key("admin-b", "admin-b");
        seed(&[a.clone(), b.clone()], &[], state.as_ref());
        let successes = AtomicUsize::new(0);
        std::thread::scope(|s| {
            let native = &native;
            let state = &state;
            let successes = &successes;
            let a = &a;
            let b = &b;
            s.spawn(move || {
                let store: Arc<dyn StateStore> = Arc::clone(state);
                let mut call = make_call(
                    TOOL_ADMIN_USER_REVOKE,
                    raw_args(&format!(r#"{{"kid":"{}"}}"#, b.kid)),
                    Some(a),
                    &a.kid,
                    store,
                );
                if native.call(&mut call).is_ok() {
                    successes.fetch_add(1, Ordering::SeqCst);
                }
            });
            s.spawn(move || {
                let store: Arc<dyn StateStore> = Arc::clone(state);
                let mut call = make_call(
                    TOOL_ADMIN_USER_REVOKE,
                    raw_args(&format!(r#"{{"kid":"{}"}}"#, a.kid)),
                    Some(b),
                    &b.kid,
                    store,
                );
                if native.call(&mut call).is_ok() {
                    successes.fetch_add(1, Ordering::SeqCst);
                }
            });
        });
        // Exactly one transaction can win: the first removes one admin,
        // so the second caller is then gone (401) or its target is gone
        // (404).
        assert_eq!(successes.load(Ordering::SeqCst), 1);
        assert!(active_admins(&state.view().keys, NOW) >= 1);
    }
}

#[test]
fn last_admin_survives_many_concurrent_demotes_and_revokes() {
    let native = Native::new(NativeOptions::default());
    let state: Arc<dyn StateStore> = Arc::new(MemoryState::new());
    let a = admin_key("admin-a", "admin-a");
    let b = admin_key("admin-b", "admin-b");
    seed(&[a.clone(), b.clone()], &[], state.as_ref());
    let successes = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        let native = &native;
        let successes = &successes;
        let a = &a;
        let b = &b;
        for i in 0..24 {
            let store: Arc<dyn StateStore> = Arc::clone(&state);
            s.spawn(move || {
                let (caller, target) = if i % 2 == 0 { (a, a) } else { (b, b) };
                let revoke = i % 4 < 2;
                let arguments = if revoke {
                    raw_args(&format!(r#"{{"kid":"{}"}}"#, target.kid))
                } else {
                    // Demote arm: set_admin admin=false.
                    raw_args(&format!(r#"{{"kid":"{}","admin":false}}"#, target.kid))
                };
                let tool = if revoke {
                    TOOL_ADMIN_USER_REVOKE
                } else {
                    TOOL_ADMIN_USER_SET_ADMIN
                };
                let mut call = make_call(tool, arguments, Some(caller), &caller.kid, store);
                if let Ok(res) = native.call(&mut call) {
                    successes
                        .lock()
                        .unwrap()
                        .push(res.structured["kid"].as_str().unwrap().to_owned());
                }
            });
        }
    });
    let wins = successes.into_inner().unwrap();
    // The first serialized operation always succeeds: both admins are
    // active, so removing or demoting either leaves the other.
    assert!(!wins.is_empty());
    assert!(active_admins(&state.view().keys, NOW) >= 1);
    // Two successes on DISTINCT targets are impossible: each success
    // leaves only one active admin, and a change to the OTHER one then
    // evaluates the last-admin rule against a post-change registry of
    // zero admins (or the demoted caller fails current_admin).
    assert!(
        wins.iter().all(|k| k == &wins[0]),
        "distinct targets succeeded: {wins:?}"
    );
}

/// Every way an administrator loses its rights also cancels its invites; the
/// invites of others survive (spec 03 section 4).
#[test]
fn removed_administrator_cannot_return_through_its_invite() {
    for (tool, extra) in [
        (TOOL_ADMIN_USER_REVOKE, ""),
        (TOOL_ADMIN_USER_SET_ADMIN, r#","admin":false"#),
    ] {
        for rotated in [false, true] {
            let state = Arc::new(MemoryState::new());
            let mut leaving = admin_key("leaving", "leaving");
            let staying = admin_key("staying", "staying");
            let kept = InviteRecord {
                invite_id: "kept".to_owned(),
                admin: false,
                created_by: staying.kid.clone(),
                created_at: NOW,
                expires_at: NOW + 60,
                key_ttl_seconds: None,
                ..InviteRecord::default()
            };
            seed(&[leaving.clone(), staying.clone()], &[kept], &*state);
            let native = deterministic_native();
            let call = |tool, args: &str, caller: Option<&RegistryEntry>, kid: &str| {
                native.call(&mut make_call(
                    tool,
                    raw_args(args),
                    caller,
                    kid,
                    Arc::clone(&state) as Arc<dyn StateStore>,
                ))
            };
            let invite = call(
                TOOL_ADMIN_INVITE_CREATE,
                r#"{"admin":true}"#,
                Some(&leaving),
                &leaving.kid,
            )
            .expect("invite.create");
            let code = invite.structured["code"].as_str().unwrap().to_owned();

            if rotated {
                let next = admin_key("leaving-next", "leaving");
                let proof = rotate_proof_string(AUD, &leaving.kid, &next.kid, NOW);
                let proof = encode_b64url(&test_signing("leaving-next").sign(proof.as_bytes()));
                let args = format!(
                    r#"{{"public_key":"{}","proof":"{proof}"}}"#,
                    next.public_key
                );
                call(TOOL_ROTATE_KEY, &args, Some(&leaving), &leaving.kid).expect("rotate");
                leaving = next;
            }
            let args = format!(r#"{{"kid":"{}"{extra}}}"#, leaving.kid);
            call(tool, &args, Some(&staying), &staying.kid).expect("removal");

            let left: Vec<String> = state
                .view()
                .invites
                .into_iter()
                .map(|invite| invite.invite_id)
                .collect();
            assert_eq!(left, ["kept"], "{tool}, rotated {rotated}");
            let back = test_key("back", "back");
            let args = enroll_args(&code, "back", &back).unwrap();
            let refused = call(TOOL_ENROLL, args.get(), None, &back.kid).unwrap_err();
            assert_eq!(refused.code, codes::INVALID_INVITE);
        }
    }
}

/// A store whose updates fail the way the file store fails.
struct FailingStore(MemoryState, u16);

impl StateStore for FailingStore {
    fn view(&self) -> crate::server::state::StateView {
        self.0.view()
    }
    fn lookup(&self, kid: &str) -> Option<RegistryEntry> {
        self.0.lookup(kid)
    }
    fn lookup_invite(&self, invite_id: &str) -> Option<InviteRecord> {
        self.0.lookup_invite(invite_id)
    }
    fn update(
        &self,
        _: &mut dyn FnMut(&mut StateEdit) -> Result<(), JackError>,
    ) -> Result<(), JackError> {
        Err(JackError::new(
            self.1,
            "internal",
            "create temp state file for /srv/private/state.json: os error 28",
        ))
    }
}

/// A state-file failure must not tell the client where the file is.
#[test]
fn store_failure_answers_the_generic_internal_error() {
    let caller = admin_key("root", "root");
    for status in [0, 500] {
        let memory = MemoryState::new();
        seed(&[caller.clone(), test_key("bob", "bob")], &[], &memory);
        let state: Arc<dyn StateStore> = Arc::new(FailingStore(memory, status));
        let args = format!(r#"{{"kid":"{}"}}"#, test_key("bob", "bob").kid);
        for (tool, args) in [
            (TOOL_ADMIN_USER_REVOKE, args.as_str()),
            (TOOL_ADMIN_INVITE_CREATE, "{}"),
        ] {
            let error = deterministic_native()
                .call(&mut make_call(
                    tool,
                    raw_args(args),
                    Some(&caller),
                    &caller.kid,
                    Arc::clone(&state),
                ))
                .unwrap_err();
            let generic = internal_error();
            assert_eq!(
                (error.http_status, error.code, error.message),
                (generic.http_status, generic.code, generic.message),
                "{tool}"
            );
        }
    }
}

/// The tool must not trust that the verifier already checked the proof.
#[test]
fn enroll_tool_checks_the_proof_itself() {
    let state: Arc<dyn StateStore> = Arc::new(MemoryState::new());
    let code = bootstrap_admin(state.as_ref(), NOW, 600, NativeOptions::default()).unwrap();
    let native = deterministic_native();
    let (holder, thief) = (test_key("holder", "first"), test_key("thief", "first"));
    let captured = enroll_args(&code, "first", &holder);
    let bearer = raw_args(&format!(
        r#"{{"code":"{code}","name":"first","public_key":"{}"}}"#,
        holder.public_key
    ));
    for (row, args, kid, ts, aud, want) in [
        (
            "key",
            &captured,
            &thief.kid,
            NOW,
            AUD,
            codes::INVALID_INVITE,
        ),
        (
            "aud",
            &captured,
            &holder.kid,
            NOW,
            "other",
            codes::INVALID_INVITE,
        ),
        (
            "ts",
            &captured,
            &holder.kid,
            NOW + 1,
            AUD,
            codes::INVALID_INVITE,
        ),
        (
            "bearer",
            &bearer,
            &holder.kid,
            NOW,
            AUD,
            codes::INVALID_PARAMS,
        ),
    ] {
        let state = Arc::clone(&state);
        let mut call = NativeCall::new(TOOL_ENROLL, args.clone(), None, kid, ts, NOW, aud, state);
        assert_eq!(native.call(&mut call).unwrap_err().code, want, "{row}");
    }
    assert!(state.view().keys.is_empty());
    assert!(state.has_live_invite(NOW));
}
