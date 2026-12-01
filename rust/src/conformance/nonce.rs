//! Volatile `NonceAdmission` NA-family clause checks (design
//! docs/design/conformance-kit.md section 2.2). Coverage: NA-1..NA-7, NA-10
//! (trait half only — the `NonceAdmission` trait has no purge-count method)
//! and NA-11. NA-8/NA-9 are persistence clauses with no reopen input on a
//! volatile lane and NA-12 is durable-tier only, so neither runs here. Every
//! check builds a fresh admission instance through the caller's factory and
//! returns at most one failure whose text starts with its clause ID.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use crate::server::nonce::{NonceAdmission, NonceDecision};

/// One NA clause check: `base` is the lane's single clock sample (design
/// sections 4.2/4.4); every clause time is derived as `base + offset` with
/// saturating addition so arbitrary (but bounded) injected clocks are safe.
pub(crate) type NonceCheck =
    fn(i64, &mut dyn FnMut() -> Box<dyn NonceAdmission>) -> Result<(), String>;

/// Derived clock value: `base + offset`, saturating (bounded-clock contract,
/// see the module docs and the lane runner).
fn t(base: i64, offset: i64) -> i64 {
    base.saturating_add(offset)
}

/// Clause checks executed by the volatile NA lane, in run order.
pub(crate) const NA_CHECKS: [(&str, NonceCheck); 9] = [
    ("NA-1", na1),
    ("NA-2", na2),
    ("NA-3", na3),
    ("NA-4", na4),
    ("NA-5", na5),
    ("NA-6", na6),
    ("NA-7", na7),
    ("NA-10", na10),
    ("NA-11", na11),
];

fn admit(
    store: &dyn NonceAdmission,
    kid: &str,
    nonce: &str,
    now: i64,
    retain_until: i64,
) -> Result<NonceDecision, String> {
    store
        .admit_nonce(kid, nonce, now, retain_until)
        .map_err(|e| format!("admission error: {e}"))
}

/// NA-1: first use of a live pair records fresh (`Recorded`).
pub(crate) fn na1(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    if admit(&*store, "kid-na1", "nonce-na1", base, t(base, 60))? != NonceDecision::Recorded {
        return Err("NA-1: first use of a pair must record fresh, got a replay".to_owned());
    }
    Ok(())
}

/// NA-2: the same live pair at a later `now <= retain_until` is a replay.
pub(crate) fn na2(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    if admit(&*store, "kid-na2", "nonce-na2", base, t(base, 60))? != NonceDecision::Recorded {
        return Err("NA-2: setup: first use must record fresh".to_owned());
    }
    if admit(&*store, "kid-na2", "nonce-na2", t(base, 10), t(base, 60))? != NonceDecision::Replay {
        return Err("NA-2: a repeated live pair must be reported as a replay".to_owned());
    }
    Ok(())
}

/// NA-3: the boundary is inclusive: replay at `now == retain_until`, fresh
/// at `now > retain_until`.
pub(crate) fn na3(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    if admit(&*store, "kid-na3", "nonce-na3", base, t(base, 60))? != NonceDecision::Recorded {
        return Err("NA-3: setup: first use must record fresh".to_owned());
    }
    if admit(&*store, "kid-na3", "nonce-na3", t(base, 60), t(base, 300))? != NonceDecision::Replay {
        return Err(
            "NA-3: the retention boundary is inclusive: the pair is a replay at now == retain_until"
                .to_owned(),
        );
    }
    if admit(&*store, "kid-na3", "nonce-na3", t(base, 61), t(base, 300))? != NonceDecision::Recorded
    {
        return Err(
            "NA-3: past retention the pair must be fresh again at now > retain_until".to_owned(),
        );
    }
    Ok(())
}

/// NA-4: a replay does not extend retention.
pub(crate) fn na4(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    if admit(&*store, "kid-na4", "nonce-na4", base, t(base, 60))? != NonceDecision::Recorded {
        return Err("NA-4: setup: first use must record fresh".to_owned());
    }
    if admit(
        &*store,
        "kid-na4",
        "nonce-na4",
        t(base, 10),
        t(base, 99_900),
    )? != NonceDecision::Replay
    {
        return Err("NA-4: setup: the repeated live pair must be a replay".to_owned());
    }
    if admit(&*store, "kid-na4", "nonce-na4", t(base, 61), t(base, 120))? != NonceDecision::Recorded
    {
        return Err(
            "NA-4: a replay must not extend retention: the pair was replayed with a far-future retain_until yet still blocks at the original expiry".to_owned(),
        );
    }
    Ok(())
}

/// NA-5: kid scoping — the same nonce under two kids records independently.
pub(crate) fn na5(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    if admit(&*store, "kid-na5-a", "shared-na5", base, t(base, 60))? != NonceDecision::Recorded {
        return Err("NA-5: setup: first kid must record fresh".to_owned());
    }
    if admit(&*store, "kid-na5-b", "shared-na5", base, t(base, 60))? != NonceDecision::Recorded {
        return Err(
            "NA-5: the admission key is (kid, nonce): the same nonce under a second kid must record fresh".to_owned(),
        );
    }
    for kid in ["kid-na5-a", "kid-na5-b"] {
        if admit(&*store, kid, "shared-na5", t(base, 10), t(base, 60))? != NonceDecision::Replay {
            return Err(format!(
                "NA-5: {kid} must see its own recorded pair as a replay"
            ));
        }
    }
    Ok(())
}

/// NA-6: two concurrent admissions of the same pair — exactly one fresh,
/// one replay (deterministic synchronization, no wall-clock sleeps).
pub(crate) fn na6(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    let barrier = Arc::new(Barrier::new(2));
    let recorded = AtomicUsize::new(0);
    let replay = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..2 {
            let store = &store;
            let (barrier, recorded, replay) = (&barrier, &recorded, &replay);
            s.spawn(move || {
                barrier.wait();
                match store.admit_nonce("kid-na6", "nonce-na6", base, t(base, 60)) {
                    Ok(NonceDecision::Recorded) => {
                        recorded.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(NonceDecision::Replay) => {
                        replay.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(_) => {}
                }
            });
        }
    });
    let (recorded, replay) = (
        recorded.load(Ordering::SeqCst),
        replay.load(Ordering::SeqCst),
    );
    if recorded != 1 || replay != 1 {
        return Err(format!(
            "NA-6: concurrent admissions of the same pair must yield exactly one Recorded and one Replay, got {recorded} Recorded and {replay} Replay"
        ));
    }
    Ok(())
}

/// NA-7: two different request identities colliding on the same (kid, nonce)
/// cannot both reserve — at most one wins.
pub(crate) fn na7(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    if admit(&*store, "kid-na7", "nonce-na7", base, t(base, 60))? != NonceDecision::Recorded {
        return Err("NA-7: setup: the first reservation must record fresh".to_owned());
    }
    if admit(&*store, "kid-na7", "nonce-na7", base, t(base, 150))? != NonceDecision::Replay {
        return Err(
            "NA-7: different request identities colliding on the same (kid, nonce) cannot both reserve".to_owned(),
        );
    }
    Ok(())
}

/// NA-10 (trait half): no live entry may be evicted. Pressure admissions at
/// a later `now` must not evict a pair whose retention is still live.
pub(crate) fn na10(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    if admit(&*store, "kid-na10", "nonce-na10", base, t(base, 900))? != NonceDecision::Recorded {
        return Err("NA-10: setup: the live pair must record fresh".to_owned());
    }
    for i in 0..5 {
        let kid = format!("kid-na10-other-{i}");
        if admit(&*store, &kid, "nonce-na10", t(base, 50), t(base, 100))? != NonceDecision::Recorded
        {
            return Err("NA-10: setup: pressure admission must record fresh".to_owned());
        }
    }
    if admit(
        &*store,
        "kid-na10",
        "nonce-na10",
        t(base, 50),
        t(base, 1900),
    )? != NonceDecision::Replay
    {
        return Err(
            "NA-10: no live entry may be evicted: the pair was evicted while retain_until had not passed".to_owned(),
        );
    }
    Ok(())
}

/// NA-11: the store never reads a clock — backwards caller-supplied times
/// decide outcomes on their own.
pub(crate) fn na11(
    base: i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
) -> Result<(), String> {
    let store = factory();
    if admit(&*store, "kid-na11", "nonce-na11", base, t(base, 60))? != NonceDecision::Recorded {
        return Err("NA-11: setup: first use must record fresh".to_owned());
    }
    if admit(&*store, "kid-na11", "nonce-na11", t(base, 1), t(base, 100))? != NonceDecision::Replay
    {
        return Err(
            "NA-11: decisions must use the caller-supplied now: the live pair was judged expired"
                .to_owned(),
        );
    }
    if admit(
        &*store,
        "kid-na11-b",
        "nonce-na11-b",
        t(base, 1900),
        t(base, 1960),
    )? != NonceDecision::Recorded
    {
        return Err("NA-11: setup: second pair must record fresh".to_owned());
    }
    if admit(
        &*store,
        "kid-na11-b",
        "nonce-na11-b",
        t(base, 1400),
        t(base, 1460),
    )? != NonceDecision::Replay
    {
        return Err(
            "NA-11: a backwards caller-supplied now must not turn a live pair fresh".to_owned(),
        );
    }
    Ok(())
}
