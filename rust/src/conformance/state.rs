//! StateStore SS-family clause checks (design docs/design/conformance-kit.md
//! section 2.1). Coverage: SS-1, SS-2, SS-4, SS-5, SS-6, SS-8, SS-9, SS-12
//! and the optional SS-10. SS-3 and SS-7 are excluded: Rust `lookup`/`view`
//! return by-value owned data, so no public reference back into the store
//! exists and the copy clauses are not observably fault-injectable (design
//! section 11.2). SS-11 is retired. Every check builds a fresh store through
//! the caller's factory and returns at most one failure whose text starts
//! with its clause ID.

use std::cell::Cell;
use std::sync::{Arc, Barrier};

use crate::error::JackError;
use crate::server::state::{InviteRecord, RegistryEntry, StateEdit, StateStore};

use super::ReopenableStateStore;

/// One SS clause check: builds a fresh store from the caller's factory.
pub(crate) type StateCheck = fn(&mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String>;

/// Clause checks executed by the SS lane in run order (SS-10 is
/// capability-gated and appended by the runner when the reopen hook is
/// present).
pub(crate) const SS_CHECKS: [(&str, StateCheck); 8] = [
    ("SS-1", ss1),
    ("SS-2", ss2),
    ("SS-4", ss4),
    ("SS-5", ss5),
    ("SS-6", ss6),
    ("SS-8", ss8),
    ("SS-9", ss9),
    ("SS-12", ss12),
];

/// Plain fixture entry (validity is only required for the SS-10 file
/// fixture, which uses [`valid_entry`]).
fn entry(kid: &str) -> RegistryEntry {
    RegistryEntry {
        kid: kid.to_owned(),
        public_key: format!("pk-{kid}"),
        name: format!("name-{kid}"),
        admin: false,
        not_before: None,
        not_after: None,
    }
}

fn invite(id: &str) -> InviteRecord {
    InviteRecord {
        invite_id: id.to_owned(),
        admin: false,
        created_by: "conformance".to_owned(),
        created_at: 1000,
        expires_at: 2000,
        key_ttl_seconds: Some(3600),
    }
}

/// A registry entry that passes `FileState`'s strict reopen validation:
/// real Ed25519 public key, matching kid, valid name.
pub(crate) fn valid_entry(name: &str) -> RegistryEntry {
    use crate::encoding::{encode_b64url, key_id};
    use crate::user_key::ServerSigningKey;
    use sha2::{Digest, Sha256};
    let seed = Sha256::digest(format!("conformance:{name}").as_bytes());
    let signing = ServerSigningKey::from_bytes(&seed.into());
    let public = signing.verifying_key().to_bytes();
    RegistryEntry {
        kid: key_id(&public),
        public_key: encode_b64url(&public),
        name: name.to_owned(),
        admin: false,
        not_before: None,
        not_after: None,
    }
}

/// SS-1: a fresh factory yields an empty store.
pub(crate) fn ss1(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    let view = factory().view();
    if !view.keys.is_empty() || !view.invites.is_empty() {
        return Err(format!(
            "SS-1: a fresh factory must yield an empty store, view returned {} keys and {} invites",
            view.keys.len(),
            view.invites.len()
        ));
    }
    Ok(())
}

/// SS-2: lookup of an unknown kid returns None, never a panic.
pub(crate) fn ss2(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    if factory().lookup("kid-ss2-absent").is_some() {
        return Err("SS-2: lookup of an unknown kid must return None".to_owned());
    }
    Ok(())
}

/// SS-4: lookup_invite of an unknown id returns absent and never consumes
/// the invite.
pub(crate) fn ss4(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    let store = factory();
    store
        .update(&mut |e| {
            e.put_invite(invite("invite-ss4"));
            Ok(())
        })
        .map_err(|e| format!("SS-4: seeding update failed: {e}"))?;
    if store.lookup_invite("invite-ss4-absent").is_some() {
        return Err("SS-4: lookup_invite of an unknown id must return None".to_owned());
    }
    for _ in 0..2 {
        if store.lookup_invite("invite-ss4").is_none() {
            return Err(
                "SS-4: lookup_invite is read-only: the invite was consumed and disappeared"
                    .to_owned(),
            );
        }
    }
    if store.view().invites.len() != 1 {
        return Err("SS-4: lookup_invite must not modify state: the view changed".to_owned());
    }
    Ok(())
}

/// SS-5: a successful update is visible afterwards, sorted by kid. One key is
/// added and the view must be exactly that singleton.
pub(crate) fn ss5(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    let store = factory();
    store
        .update(&mut |e| {
            e.put_key(entry("kid-ss5"));
            Ok(())
        })
        .map_err(|e| format!("SS-5: update failed: {e}"))?;
    if store.lookup("kid-ss5").is_none() {
        return Err(
            "SS-5: a successful update must be visible: lookup of the appended key returned None"
                .to_owned(),
        );
    }
    let kids: Vec<String> = store.view().keys.iter().map(|k| k.kid.clone()).collect();
    if kids != ["kid-ss5".to_owned()] {
        return Err(format!(
            "SS-5: view must be exactly the committed key, got {kids:?}"
        ));
    }
    Ok(())
}

/// SS-6: a failing update rolls back atomically and propagates its error.
pub(crate) fn ss6(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    let store = factory();
    store
        .update(&mut |e| {
            e.put_key(entry("kid-ss6"));
            Ok(())
        })
        .map_err(|e| format!("SS-6: seeding update failed: {e}"))?;
    let pre = store.view();
    // The failing callback MUTATES the edit before returning its sentinel
    // error, so a store that commits the callback's edit despite the error is
    // observably wrong twice over: the committed view differs from `pre` AND
    // the propagated error must be exactly the callback's sentinel (`JackError`
    // derives `Eq`), not some substituted error.
    let sentinel = || JackError::new(0, "ss6_rollback", "rollback requested");
    let mut fail = |edit: &mut StateEdit| {
        edit.remove_key("kid-ss6");
        Err(sentinel())
    };
    match store.update(&mut fail) {
        Ok(()) => {
            return Err(
                "SS-6: a failing update must propagate its error: update returned Ok".to_owned(),
            )
        }
        Err(e) if e != sentinel() => {
            return Err(format!(
                "SS-6: a failing update must propagate its own error, got a different error: {e}"
            ))
        }
        Err(_) => {}
    }
    if store.view() != pre {
        return Err("SS-6: a failing update must roll back: the store changed".to_owned());
    }
    Ok(())
}

/// SS-8: concurrent updates serialize; no update is lost.
pub(crate) fn ss8(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    const N: usize = 8;
    let store = factory();
    let barrier = Arc::new(Barrier::new(N));
    std::thread::scope(|s| {
        for i in 0..N {
            let store = &store;
            let barrier = &barrier;
            s.spawn(move || {
                barrier.wait();
                let kid = format!("kid-ss8-{i}");
                store.update(&mut move |e| {
                    e.put_key(entry(&kid));
                    Ok(())
                })
            });
        }
    });
    let found = store.view().keys.len();
    if found != N {
        return Err(format!(
            "SS-8: concurrent updates must serialize: expected {N} keys, found {found}"
        ));
    }
    Ok(())
}

/// SS-9: an update callback observes a consistent snapshot (pre- or
/// post-state, never mixed).
pub(crate) fn ss9(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    let store = factory();
    store
        .update(&mut |e| {
            e.put_key(entry("kid-ss9-0"));
            Ok(())
        })
        .map_err(|e| format!("SS-9: seeding update failed: {e}"))?;
    let observed = Cell::new(Vec::new());
    store
        .update(&mut |e| {
            observed.set(e.keys().iter().map(|k| k.kid.clone()).collect());
            e.put_key(entry("kid-ss9-1"));
            e.put_key(entry("kid-ss9-2"));
            Ok(())
        })
        .map_err(|e| format!("SS-9: update failed: {e}"))?;
    let seen = observed.into_inner();
    let pre = ["kid-ss9-0".to_owned()];
    let post = [
        "kid-ss9-0".to_owned(),
        "kid-ss9-1".to_owned(),
        "kid-ss9-2".to_owned(),
    ];
    if seen != pre && seen != post {
        return Err(format!(
            "SS-9: an update callback must observe a consistent snapshot, saw mixed state {seen:?}"
        ));
    }
    Ok(())
}

/// SS-12: the callback runs exactly once per successful update. Only this
/// observable half of the source clause is black-box checkable here: whether
/// the update internally calls back into the store is part of the documented
/// callback contract (design section 2.1) but is not observably fault-injectable
/// through the public `StateStore` trait, so no reentry check exists (design
/// section 11.2).
pub(crate) fn ss12(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    let store = factory();
    let calls = Cell::new(0usize);
    store
        .update(&mut |_| {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .map_err(|e| format!("SS-12: update failed: {e}"))?;
    if calls.get() != 1 {
        return Err(format!(
            "SS-12: the update callback must run exactly once per successful update, ran {} times",
            calls.get()
        ));
    }
    Ok(())
}

/// SS-10 (optional): after a confirmed pre-close commit and a reopen onto
/// the same backing identity, all committed keys/invites are present.
///
/// Verdict: a normal [`SS10Verdict::Fail`], or [`SS10Verdict::Skip`] when the
/// supplied reopen hook returns no reopenable object — a runtime capability
/// gap that must be reported skipped with the clause ID, never a pass and
/// never a panic. Panics from the reopen factory are classified by the runner
/// (factory vs checked implementation); a panic of the `reopen` method itself
/// is a checked-implementation panic and surfaces as a Fail.
pub(crate) enum SS10Verdict {
    Fail(String),
    Skip(String),
}

pub(crate) fn ss10(
    factory: &mut dyn FnMut() -> Arc<dyn StateStore>,
    reopen: &mut dyn FnMut() -> Option<Box<dyn ReopenableStateStore>>,
) -> Result<(), SS10Verdict> {
    let store = factory();
    let key = valid_entry("conf-key-ss10");
    let inv = invite("invite-ss10");
    let (seed_key, seed_invite) = (key.clone(), inv.clone());
    store
        .update(&mut move |e| {
            e.put_key(seed_key.clone());
            e.put_invite(seed_invite.clone());
            Ok(())
        })
        .map_err(|e| SS10Verdict::Fail(format!("SS-10: seeding update failed: {e}")))?;
    // Lifecycle (design section 4.2): the runner drops the store Arc it
    // received from the factory BEFORE the reopen hook runs, so the hook never
    // races a live handle; the factory must not retain clones that keep the
    // backend open. The hook opens the same backing identity; when it cannot
    // provide a reopenable object at all, the clause is skipped, not failed.
    drop(store);
    let reopenable = match reopen() {
        Some(r) => r,
        None => {
            return Err(SS10Verdict::Skip(
                "SS-10: reopen hook supplied no reopenable store: reopen capability is not actually available"
                    .to_owned(),
            ))
        }
    };
    let reopened = reopenable
        .reopen()
        .map_err(|e| SS10Verdict::Fail(format!("SS-10: reopen failed: {e}")))?;
    if reopened.lookup(&key.kid).is_none() {
        return Err(SS10Verdict::Fail(
            "SS-10: committed keys must survive close and reopen: key missing after reopen"
                .to_owned(),
        ));
    }
    if reopened.lookup_invite(&inv.invite_id).is_none() {
        return Err(SS10Verdict::Fail(
            "SS-10: committed invites must survive close and reopen: invite missing after reopen"
                .to_owned(),
        ));
    }
    Ok(())
}
