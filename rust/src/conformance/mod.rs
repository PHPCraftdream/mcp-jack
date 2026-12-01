//! Black-box conformance kit for the SDK implementor slots, phase 1
//! (design: docs/design/conformance-kit.md sections 2, 4.2, 7): the
//! `StateStore` SS-family checks and the public volatile `NonceAdmission`
//! NA-family checks. Runner-agnostic by contract:
//!
//! - FACTORY: every entry point takes a factory closure and builds a fresh
//!   instance per clause; no state is carried across clauses.
//! - RESULT: each clause reports one [`CheckResult`] through the caller's
//!   `report` callback, and the returned [`RunSummary`] carries the kit
//!   contract version, the lane name, and the executed/skipped clause IDs
//!   (the evidence format of design section 7).
//! - SKIP: capability-gated clauses are reported [`CheckOutcome::Skipped`]
//!   with their ID and reason through the same callback — a skip is never a
//!   pass. The Rust volatile `NonceAdmission` lane has no optional
//!   capabilities, so it never skips.
//! - CLAUSE: every implemented failure names its stable clause ID as the
//!   detail prefix (e.g. `"SS-6: ..."`); there are no unnamed diagnostics.
//!
//! No test-framework dependency, no new dependencies, no `async`: plain
//! synchronous functions callable from any `#[test]` or custom harness.
//! Phase 2 lanes (ResponseKeys, AuditSink, Signer) and the Rust durable
//! reference lane (the durable backend is concrete and non-pluggable, G-2)
//! are intentionally absent; SS-3/SS-7 are not checkable in Rust (design
//! section 11.2) and SS-11 is retired.

mod nonce;
mod state;

// Test-only mutants and self-checks (design section 6): never compiled into
// the shipped library.
#[cfg(all(test, feature = "conformance"))]
mod mutants;

/// Kit contract version reported by every [`RunSummary`] (design section 7):
/// tier/clause additions are minor, meaning changes are major.
pub const KIT_CONTRACT_VERSION: &str = "1.0";

/// Outcome of one clause check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckOutcome {
    /// The clause held.
    Passed,
    /// The clause failed; `CheckResult::detail` names the clause ID and the
    /// specific violated expectation.
    Failed,
    /// The clause could not run because an optional capability was absent;
    /// reported with its ID and reason, never counted as a pass.
    Skipped,
}

/// One clause verdict. `clause_id` is the stable design ID; `detail` is empty
/// for passes and otherwise starts with the clause ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckResult {
    pub clause_id: &'static str,
    pub outcome: CheckOutcome,
    pub detail: String,
}

/// One capability-gated clause that did not run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SkippedClause {
    pub clause_id: &'static str,
    pub reason: String,
}

/// Aggregate of one lane run (design section 7 evidence format): contract
/// version, lane name, and executed/skipped clause IDs. Failures are visible
/// through the caller's `report` callback as [`CheckOutcome::Failed`]
/// results; `executed` includes both passed and failed clauses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunSummary {
    pub kit_contract: &'static str,
    pub lane: &'static str,
    pub executed: Vec<&'static str>,
    pub skipped: Vec<SkippedClause>,
}

/// Optional state-store reopen capability, gates SS-10 only (SS-11 is
/// retired). After a confirmed pre-close commit the kit drops the committed
/// store handle — the previous instance is closed by ownership — before the
/// reopen hook runs; the hook is then responsible for opening and returning
/// the store onto the SAME backing identity. The kit drops the reopened store
/// at the end of the clause. A factory that cannot reopen simply does not
/// supply the hook: SS-10 is then reported skipped, never passed.
pub trait ReopenableStateStore: Send + Sync {
    fn reopen(self: Box<Self>) -> Result<Box<dyn StateStore>, crate::error::JackError>;
}

/// Runs the StateStore SS-family lane: SS-1, SS-2, SS-4, SS-5, SS-6, SS-8,
/// SS-9, SS-12, plus SS-10 only when a `reopen` hook is supplied (otherwise
/// SS-10 is reported skipped with its ID). SS-3/SS-7 are not checkable in
/// Rust (owned results, design section 11.2); SS-11 is retired.
///
/// `factory` must yield a fresh, empty store per call (one call per clause);
/// `now` is the kit's injected clock, present in every entry point for
/// cross-lane parity (the SS clauses themselves are clock-free); `report`
/// receives one [`CheckResult`] per clause; the returned [`RunSummary`]
/// carries executed/skipped IDs.
pub fn run_state_store(
    now: &mut dyn FnMut() -> i64,
    factory: &mut dyn FnMut() -> std::sync::Arc<dyn StateStore>,
    reopen: Option<&mut dyn FnMut() -> Box<dyn ReopenableStateStore>>,
    report: &mut dyn FnMut(CheckResult),
) -> RunSummary {
    // The SS clauses are clock-free; the clock stays in the signature for
    // cross-lane parity (design section 4.2: visible in every entry point).
    let _ = now;
    let mut executed = Vec::new();
    let mut skipped = Vec::new();
    let f = &mut *factory;
    for (id, check) in state::SS_CHECKS.iter() {
        run_clause(report, &mut executed, id, || check(f));
    }
    match reopen {
        Some(hook) => run_clause(report, &mut executed, "SS-10", || state::ss10(f, hook)),
        None => skip(
            report,
            &mut skipped,
            "SS-10",
            "no state-store reopen hook supplied: persistence is not claimed",
        ),
    }
    RunSummary {
        kit_contract: KIT_CONTRACT_VERSION,
        lane: "state-store",
        executed,
        skipped,
    }
}

/// Runs the volatile `NonceAdmission` NA-family lane: NA-1..NA-7, NA-10
/// (trait half only: no live entry may be evicted; the trait has no
/// purge-count method) and NA-11. The lane has no reopen input, so NA-8/NA-9
/// are never claimable here, and NA-12 is durable-tier only: no clause in
/// this lane is capability-gated, so nothing is ever skipped.
///
/// `factory` must yield a fresh admission instance per call (one call per
/// clause, e.g. `Box::new(NonceStore::new())` as `Box<dyn NonceAdmission>`);
/// `now` is the kit's injected clock, present for cross-lane parity (the NA
/// checks drive the trait's caller-supplied times directly); `report`
/// receives one [`CheckResult`] per clause; the returned [`RunSummary`]
/// carries executed IDs (always the full NA set of this lane).
///
/// Clock contract (design sections 4.2/4.4): the injected `now` drives the
/// lane. It is sampled exactly once per run and every clause time is derived
/// as `base + offset` with saturating `i64` addition; ordering of the offsets
/// is preserved as long as the clock stays within a bounded distance of the
/// offset range (roughly ±i64::MAX/2), which any sane real-world clock
/// satisfies. NA checks never read a wall clock of their own.
pub fn run_nonce_admission(
    now: &mut dyn FnMut() -> i64,
    factory: &mut dyn FnMut() -> Box<dyn NonceAdmission>,
    report: &mut dyn FnMut(CheckResult),
) -> RunSummary {
    // Design sections 4.2/4.4: sample the injected clock once and derive
    // every clause time from it (see the clock contract above).
    let base = now();
    let mut executed = Vec::new();
    let f = &mut *factory;
    for (id, check) in nonce::NA_CHECKS.iter() {
        run_clause(report, &mut executed, id, || check(base, f));
    }
    RunSummary {
        kit_contract: KIT_CONTRACT_VERSION,
        lane: "nonce-admission-volatile",
        executed,
        skipped: Vec::new(),
    }
}

use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::server::nonce::NonceAdmission;
use crate::server::state::StateStore;

/// Stable diagnostic for a clause implementation that panicked: the clause ID
/// is always attached, so no faulty implementation can escape without one.
fn panic_detail(clause_id: &str, payload: &mut Box<dyn Any + Send>) -> String {
    let message = if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    };
    format!("{clause_id}: clause implementation panicked: {message}")
}

/// Runs one clause with panic containment: a panic from the clause (including
/// the factory it invokes) becomes one [`CheckOutcome::Failed`] result naming
/// the clause ID. The caller's `report` callback is never inside the catch, so
/// its own panics still propagate.
fn run_clause(
    report: &mut dyn FnMut(CheckResult),
    executed: &mut Vec<&'static str>,
    clause_id: &'static str,
    check: impl FnOnce() -> Result<(), String>,
) {
    let result = match catch_unwind(AssertUnwindSafe(check)) {
        Ok(result) => result,
        Err(mut payload) => Err(panic_detail(clause_id, &mut payload)),
    };
    emit(report, executed, clause_id, result);
}

/// Central normalization for failure details: EVERY check failure carries its
/// clause ID as the `detail` prefix, including implementation errors (e.g. a
/// `NonceAdmissionError` surfaced by a clause) and panic diagnostics. Details
/// that already start with the clause ID (the normal case: each clause returns
/// its own targeted message) are passed through unchanged, so no detail is
/// ever double-prefixed.
fn clause_prefixed(clause_id: &str, detail: String) -> String {
    if detail.starts_with(clause_id) {
        detail
    } else {
        format!("{clause_id}: {detail}")
    }
}

/// Emits one clause verdict and records it as executed (pass or fail).
fn emit(
    report: &mut dyn FnMut(CheckResult),
    executed: &mut Vec<&'static str>,
    clause_id: &'static str,
    result: Result<(), String>,
) {
    let (outcome, detail) = match result {
        Ok(()) => (CheckOutcome::Passed, String::new()),
        Err(detail) => (CheckOutcome::Failed, clause_prefixed(clause_id, detail)),
    };
    report(CheckResult {
        clause_id,
        outcome,
        detail,
    });
    executed.push(clause_id);
}

/// Emits one skip verdict with its reason and records it as skipped.
fn skip(
    report: &mut dyn FnMut(CheckResult),
    skipped: &mut Vec<SkippedClause>,
    clause_id: &'static str,
    reason: &str,
) {
    report(CheckResult {
        clause_id,
        outcome: CheckOutcome::Skipped,
        detail: reason.to_owned(),
    });
    skipped.push(SkippedClause {
        clause_id,
        reason: reason.to_owned(),
    });
}
