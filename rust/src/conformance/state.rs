//! StateStore SS-family clause checks (design docs/design/conformance-kit.md
//! section 2.1). Coverage: SS-1, SS-2, SS-4, SS-5, SS-6, SS-8, SS-9, SS-12
//! and the optional SS-10. SS-3 and SS-7 are excluded: Rust `lookup`/`view`
//! return by-value owned data, so no public reference back into the store
//! exists and the copy clauses are not observably fault-injectable (design
//! section 11.2). SS-11 is retired. Every check builds a fresh store through
//! the caller's factory and returns at most one failure whose text starts
//! with its clause ID.

use std::cell::{Cell, RefCell};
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
        ..InviteRecord::default()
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

/// SS-5: a successful update is visible afterwards and the view is exactly
/// the full sorted committed key ID set: every inserted key is found by
/// `lookup` with ALL of its metadata intact (full `RegistryEntry` equality),
/// and `View.keys` equals the complete sorted ID slice — no duplicate, gap,
/// extra entry or misordering. Three deliberately non-sorted IDs are written
/// in one update so ordering faults are observable.
pub(crate) fn ss5(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    let store = factory();
    // Written deliberately out of sorted order.
    const INSERTED: [&str; 3] = ["kid-ss5-c", "kid-ss5-a", "kid-ss5-b"];
    store
        .update(&mut |e| {
            for kid in INSERTED {
                e.put_key(entry(kid));
            }
            Ok(())
        })
        .map_err(|e| format!("SS-5: update failed: {e}"))?;
    for kid in INSERTED {
        let expected = entry(kid);
        match store.lookup(kid) {
            None => {
                return Err(format!(
                    "SS-5: a successful update must be visible: lookup of the appended key {kid} returned None"
                ))
            }
            Some(got) if got != expected => {
                return Err(format!(
                    "SS-5: a successful update must be visible with its full metadata: lookup of {kid} returned {got:?}, expected {expected:?}"
                ))
            }
            Some(_) => {}
        }
    }
    let mut expected: Vec<String> = INSERTED.iter().map(|k| (*k).to_owned()).collect();
    expected.sort();
    let kids: Vec<String> = store.view().keys.iter().map(|k| k.kid.clone()).collect();
    if kids != expected {
        return Err(format!(
            "SS-5: View.keys must be exactly the full sorted committed key ID slice (no duplicate, gap, extra entry or misordering), expected {expected:?}, got {kids:?}"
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
    let results: Vec<Result<(), String>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..N)
            .map(|i| {
                let store = &store;
                let barrier = &barrier;
                s.spawn(move || {
                    barrier.wait();
                    let kid = format!("kid-ss8-{i}");
                    store
                        .update(&mut move |e| {
                            e.put_key(entry(&kid));
                            Ok(())
                        })
                        .map_err(|e| format!("{e:?}"))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("update thread panicked".to_owned()))
            })
            .collect()
    });
    for (i, result) in results.iter().enumerate() {
        if let Err(e) = result {
            return Err(format!("SS-8: concurrent update {i} failed: {e}"));
        }
    }
    let mut expected: Vec<String> = (0..N).map(|i| format!("kid-ss8-{i}")).collect();
    expected.sort();
    let kids: Vec<String> = store.view().keys.iter().map(|k| k.kid.clone()).collect();
    if kids != expected {
        if kids.len() != N {
            return Err(format!(
                "SS-8: concurrent updates must serialize: expected {N} keys, found {}",
                kids.len()
            ));
        }
        return Err(format!(
            "SS-8: concurrent updates must serialize into the exact key set: after eight updates the view must be the exact ordered list of the eight expected IDs (a missing key or a duplicate is a lost/corrupted update), expected {expected:?}, got {kids:?}"
        ));
    }
    Ok(())
}

/// SS-9: an update callback observes a consistent snapshot — the FULL
/// `StateView` (complete `RegistryEntry`/`InviteRecord` records, all metadata
/// and Option values via `Eq`) must equal the exact committed pre-state inside
/// the callback, then pre-state plus exactly the callback's own edits, and the
/// committed post-state outside must match too. Metadata-bearing valid keys
/// AND an invite are seeded before the callback so a store that shows the
/// right IDs but stripped metadata is caught.
pub(crate) fn ss9(factory: &mut dyn FnMut() -> Arc<dyn StateStore>) -> Result<(), String> {
    let store = factory();
    // Metadata-bearing, FileState-valid fixtures with distinct names. Every
    // metadata field is set to a non-default value so a store that shows the
    // right IDs but stripped metadata fails the full-equality oracle.
    let (k0, k1, k2) = (
        RegistryEntry {
            admin: true,
            not_before: Some(1000),
            not_after: Some(2000),
            ..valid_entry("conf-ss9-0")
        },
        RegistryEntry {
            admin: true,
            not_before: Some(3000),
            not_after: Some(4000),
            ..valid_entry("conf-ss9-1")
        },
        RegistryEntry {
            admin: true,
            not_before: Some(5000),
            not_after: Some(6000),
            ..valid_entry("conf-ss9-2")
        },
    );
    let (i0, i1, i2) = (
        InviteRecord {
            admin: true,
            created_at: 1000,
            expires_at: 2000,
            key_ttl_seconds: Some(1000),
            ..invite("invite-ss9-0")
        },
        InviteRecord {
            admin: false,
            created_at: 3000,
            expires_at: 9000,
            key_ttl_seconds: Some(2000),
            used_by: Some("user-ss9".to_owned()),
            used_at: Some(4000),
            ..invite("invite-ss9-1")
        },
        InviteRecord {
            admin: true,
            created_at: 10000,
            expires_at: 20000,
            key_ttl_seconds: Some(60000),
            ..invite("invite-ss9-2")
        },
    );
    store
        .update(&mut |e| {
            e.put_key(k0.clone());
            e.put_invite(i0.clone());
            Ok(())
        })
        .map_err(|e| format!("SS-9: seeding update failed: {e}"))?;
    let mut expected_after = crate::server::state::StateView {
        keys: vec![k0.clone(), k1.clone(), k2.clone()],
        invites: vec![i0.clone(), i1.clone(), i2.clone()],
    };
    expected_after.keys.sort_by(|a, b| a.kid.cmp(&b.kid));
    expected_after
        .invites
        .sort_by(|a, b| a.invite_id.cmp(&b.invite_id));
    let pre = crate::server::state::StateView {
        keys: vec![k0.clone()],
        invites: vec![i0.clone()],
    };
    let defect = RefCell::new(None::<String>);
    store
        .update(&mut |e| {
            let seen = crate::server::state::StateView {
                keys: e.keys(),
                invites: e.invites(),
            };
            if seen != pre && defect.borrow().is_none() {
                defect.replace(Some(format!(
                    "SS-9: an update callback must observe a consistent snapshot: it must see the exact committed pre-state with full record metadata (Eq over every field and Option value), saw {seen:?}, expected {pre:?}"
                )));
            }
            e.put_key(k1.clone());
            e.put_key(k2.clone());
            e.put_invite(i1.clone());
            e.put_invite(i2.clone());
            let after = crate::server::state::StateView {
                keys: e.keys(),
                invites: e.invites(),
            };
            if after != expected_after && defect.borrow().is_none() {
                defect.replace(Some(format!(
                    "SS-9: an update callback must observe a consistent snapshot: after its own edits it must see exactly the exact committed pre-state plus its own key/invite edits, saw {after:?}, expected {expected_after:?}"
                )));
            }
            Ok(())
        })
        .map_err(|e| format!("SS-9: update failed: {e}"))?;
    if let Some(d) = defect.into_inner() {
        return Err(d);
    }
    if store.view() != expected_after {
        return Err(
            "SS-9: the committed post-state must be exactly the consistent pre-state plus the callback's edits".to_owned(),
        );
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
    // Part 1: a no-op callback runs exactly once.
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
    // Part 2: concurrent MUTATING updates, each with an isolated per-call
    // counter — after the joins every counter must be exactly 1, so a retry
    // or re-invocation of any mutating callback is caught too (the old probe
    // only counted a single no-op callback). Every spawned update's returned
    // Result is observed: if ANY mutating update errored, the counters are
    // not evidence of exactly-once invocation and the clause fails, so
    // callback counts cannot pass when all updates errored.
    const M: usize = 4;
    let counters: Vec<_> = (0..M)
        .map(|_| std::sync::atomic::AtomicUsize::new(0))
        .collect();
    let update_errors = std::sync::atomic::AtomicUsize::new(0);
    let barrier = Arc::new(Barrier::new(M));
    std::thread::scope(|s| {
        for (i, counter) in counters.iter().enumerate() {
            let store = &store;
            let barrier = &barrier;
            let update_errors = &update_errors;
            s.spawn(move || {
                barrier.wait();
                let kid = format!("kid-ss12-m{i}");
                let result = store.update(&mut move |e| {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    e.put_key(entry(&kid));
                    Ok(())
                });
                if result.is_err() {
                    update_errors.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    let errored = update_errors.load(std::sync::atomic::Ordering::SeqCst);
    if errored != 0 {
        return Err(format!(
            "SS-12: the update callback must run exactly once per successful update: {errored} of {M} concurrent mutating updates returned an error, so the callback counters are not evidence of exactly-once invocation"
        ));
    }
    for (i, counter) in counters.iter().enumerate() {
        let ran = counter.load(std::sync::atomic::Ordering::SeqCst);
        if ran == 0 {
            return Err(format!(
                "SS-12: the update callback must run exactly once per successful update: the mutating update {i} callback was never invoked"
            ));
        }
        if ran != 1 {
            return Err(format!(
                "SS-12: the update callback must run exactly once per successful update: the mutating update {i} callback was re-invoked (retry) {ran} times"
            ));
        }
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
    // Non-default but FileState-valid metadata on every field: admin flag,
    // validity window on the key; admin flag, distinct created_by/timestamps
    // and a Some TTL on the invite. Reopen must restore ALL of it.
    let mut key = valid_entry("conf-key-ss10");
    key.admin = true;
    key.not_before = Some(100);
    key.not_after = Some(200);
    let mut inv = invite("invite-ss10");
    inv.admin = true;
    inv.created_by = "conf-ss10".to_owned();
    inv.created_at = 100;
    inv.expires_at = 200;
    inv.key_ttl_seconds = Some(7200);
    inv.used_by = Some("user-ss10".to_owned());
    inv.used_at = Some(1500);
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
    // Full-record equality, not mere presence: every metadata field
    // (including the optional ones) must survive close and reopen.
    match reopened.lookup(&key.kid) {
        None => {
            return Err(SS10Verdict::Fail(
                "SS-10: committed keys must survive close and reopen: key missing after reopen"
                    .to_owned(),
            ))
        }
        Some(got) if got != key => {
            return Err(SS10Verdict::Fail(format!(
                "SS-10: committed key metadata must survive close and reopen: metadata loss on reopen (expected {key:?}, got {got:?})"
            )))
        }
        Some(_) => {}
    }
    match reopened.lookup_invite(&inv.invite_id) {
        None => {
            return Err(SS10Verdict::Fail(
                "SS-10: committed invites must survive close and reopen: invite missing after reopen"
                    .to_owned(),
            ))
        }
        Some(got) if got != inv => {
            return Err(SS10Verdict::Fail(format!(
                "SS-10: committed invite metadata must survive close and reopen: metadata loss on reopen (expected {inv:?}, got {got:?})"
            )))
        }
        Some(_) => {}
    }
    // And the exact view set: precisely the committed key and invite.
    let view = reopened.view();
    if view.keys != [key.clone()] || view.invites != [inv.clone()] {
        return Err(SS10Verdict::Fail(format!(
            "SS-10: the reopened view must be exactly the committed key and invite records (expected [{:?}] / [{:?}], got {:?} / {:?})",
            key, inv, view.keys, view.invites
        )));
    }
    Ok(())
}
