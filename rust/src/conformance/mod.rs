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
/// version, lane name, and executed/skipped clause IDs. Only clauses that
/// actually PASSED are recorded in `executed`; a clause that failed is visible
/// through the caller's `report` callback as a [`CheckOutcome::Failed`]
/// [`CheckResult`] and is absent from `executed`, so a failure can never be
/// mistaken for a completed run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunSummary {
    pub kit_contract: &'static str,
    pub lane: &'static str,
    pub executed: Vec<&'static str>,
    pub skipped: Vec<SkippedClause>,
}

/// Optional state-store reopen capability, gates SS-10 only (SS-11 is
/// retired). Lifecycle: after a confirmed pre-close commit the runner drops
/// its returned `Arc` before the reopen hook runs; the factory must not
/// retain clones that keep the backend open, and the reopen capability opens
/// the SAME backing identity. The kit drops the reopened store at the end of
/// the clause.
///
/// Two distinct runtime gaps are both reported as an SS-10 SKIP (never a
/// pass, never a panic): the runner receives no hook at all, or the supplied
/// hook returns `None` because the implementation cannot actually provide a
/// reopenable object at that moment.
pub trait ReopenableStateStore: Send + Sync {
    fn reopen(self: Box<Self>) -> Result<Box<dyn StateStore>, crate::error::JackError>;
}

/// Runs the StateStore SS-family lane: SS-1, SS-2, SS-4, SS-5, SS-6, SS-8,
/// SS-9, SS-12, plus SS-10 only when a `reopen` hook is supplied (otherwise
/// SS-10 is reported skipped with its ID); a hook that returns `None` also
/// skips SS-10 with its ID. SS-3/SS-7 are not checkable in Rust (owned
/// results, design section 11.2); SS-11 is retired.
///
/// `factory` must yield a fresh, empty store per call (one call per clause);
/// `now` is the kit's injected clock, present in every entry point for
/// cross-lane parity (the SS clauses themselves are clock-free); `report`
/// receives one [`CheckResult`] per clause; the returned [`RunSummary`]
/// carries executed/skipped IDs.
pub fn run_state_store(
    now: &mut dyn FnMut() -> i64,
    factory: &mut dyn FnMut() -> std::sync::Arc<dyn StateStore>,
    reopen: Option<&mut dyn FnMut() -> Option<Box<dyn ReopenableStateStore>>>,
    report: &mut dyn FnMut(CheckResult),
) -> RunSummary {
    // The SS clauses are clock-free; the clock stays in the signature for
    // cross-lane parity (design section 4.2: visible in every entry point).
    let _ = now;
    let mut executed = Vec::new();
    let mut skipped = Vec::new();
    let stage = PanicStage::default();
    let f = &mut *factory;
    let mut f = stage.guard(f);
    for (id, check) in state::SS_CHECKS.iter() {
        run_clause(report, &mut executed, &stage, id, || check(&mut f));
    }
    match reopen {
        Some(hook) => {
            let mut hook = stage.guard(hook);
            run_ss10_clause(report, &mut executed, &mut skipped, &stage, "SS-10", || {
                state::ss10(&mut f, &mut hook)
            });
        }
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
    let stage = PanicStage::default();
    let f = &mut *factory;
    let mut f = stage.guard(f);
    for (id, check) in nonce::NA_CHECKS.iter() {
        run_clause(report, &mut executed, &stage, id, || check(base, &mut f));
    }
    RunSummary {
        kit_contract: KIT_CONTRACT_VERSION,
        lane: "nonce-admission-volatile",
        executed,
        skipped: Vec::new(),
    }
}

use std::any::Any;
use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::server::nonce::NonceAdmission;
use crate::server::state::StateStore;

/// Panic-source classification: a stage marker recorded while fixture code
/// (factory / reopen factory) runs. If a panic escapes while the marker is
/// set, the fault is the harness's fixture, not the checked implementation.
const STAGE_FACTORY: &str = "factory panicked";

/// Stable diagnostic for a panic raised by the checked trait method (as
/// opposed to [`STAGE_FACTORY`]).
const STAGE_IMPL: &str = "checked implementation panicked";

#[derive(Default)]
struct PanicStage(Cell<&'static str>);

impl PanicStage {
    /// Wraps a fixture closure so that the factory stage is recorded while it
    /// runs and cleared as soon as it returns normally. If the closure
    /// panics, the stage stays set, so the catch handler can attribute the
    /// panic to the factory rather than to the checked method.
    fn guard<'a, T>(&'a self, f: &'a mut dyn FnMut() -> T) -> impl FnMut() -> T + 'a {
        move || {
            self.0.set(STAGE_FACTORY);
            let out = f();
            self.0.set("");
            out
        }
    }

    /// Reads and clears the current stage marker: [`STAGE_FACTORY`] when a
    /// factory panicked mid-call, empty when the checked implementation did.
    fn take(&self) -> &'static str {
        let stage = self.0.get();
        self.0.set("");
        if stage.is_empty() {
            STAGE_IMPL
        } else {
            stage
        }
    }
}

/// Stable diagnostic for a clause implementation that panicked: the clause ID
/// and the panic source (factory vs checked implementation) are always
/// attached, so no faulty implementation or faulty fixture can escape unnamed
/// or be confused with the other.
fn panic_detail(clause_id: &str, stage: &PanicStage, payload: &mut Box<dyn Any + Send>) -> String {
    let message = if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    };
    format!("{clause_id}: {}: {message}", stage.take())
}

/// Runs one clause with panic containment: a panic from the checked trait
/// method becomes one [`CheckOutcome::Failed`] result naming the clause ID and
/// `checked implementation panicked`; a panic from the fixture factory it
/// invokes is instead tagged `factory panicked`, so a fixture error can never
/// be counted as a mutant catch. The caller's `report` callback is never
/// inside the catch, so its own panics still propagate.
fn run_clause(
    report: &mut dyn FnMut(CheckResult),
    executed: &mut Vec<&'static str>,
    stage: &PanicStage,
    clause_id: &'static str,
    check: impl FnOnce() -> Result<(), String>,
) {
    let result = match catch_unwind(AssertUnwindSafe(check)) {
        Ok(result) => result,
        Err(mut payload) => Err(panic_detail(clause_id, stage, &mut payload)),
    };
    emit(report, executed, clause_id, result);
}

/// SS-10 verdict: a normal failure, or a runtime reopen-capability gap that
/// must be reported skipped (never a pass, never a panic).
/// Runs the SS-10 clause with panic containment and verdict routing:
fn run_ss10_clause(
    report: &mut dyn FnMut(CheckResult),
    executed: &mut Vec<&'static str>,
    skipped: &mut Vec<SkippedClause>,
    stage: &PanicStage,
    clause_id: &'static str,
    check: impl FnOnce() -> Result<(), state::SS10Verdict>,
) {
    let result = match catch_unwind(AssertUnwindSafe(check)) {
        Ok(result) => result,
        Err(mut payload) => Err(state::SS10Verdict::Fail(panic_detail(
            clause_id,
            stage,
            &mut payload,
        ))),
    };
    match result {
        Ok(()) => emit(report, executed, clause_id, Ok(())),
        Err(state::SS10Verdict::Fail(detail)) => emit(report, executed, clause_id, Err(detail)),
        Err(state::SS10Verdict::Skip(reason)) => skip(report, skipped, clause_id, &reason),
    }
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

/// Emits one clause verdict; only a PASS is recorded as executed.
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
    // Only a real pass counts as executed: a failed clause must be absent
    // from `RunSummary::executed` so it can never read as completed.
    if outcome == CheckOutcome::Passed {
        executed.push(clause_id);
    }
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
