//! Test-only mutants and self-checks for the conformance kit (design
//! docs/design/conformance-kit.md section 6). Mutants are deliberate, one
//! faulty behavior per clause, compiled ONLY here under
//! `cfg(all(test, feature = "conformance"))` — never part of the shipped
//! public API. Every mutant self-check runs the FULL public lane
//! (`run_state_store` / `run_nonce_admission`) against the mutant and
//! requires: every other clause passes, exactly one failed `CheckResult`,
//! the targeted clause ID and a specific targeted reason, and that the
//! target neither passed, was skipped, panicked unnamed, nor remained listed
//! in `summary.executed` (which only ever holds passed clauses). Each mutant is
//! activated only for the targeted clause's fresh-factory call (counter
//! based), so adjacent checks run against a faithful store and cannot be
//! broken.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crate::error::JackError;
use crate::server::nonce::{NonceAdmission, NonceAdmissionError, NonceDecision, NonceStore};
use crate::server::state::{InviteRecord, RegistryEntry, StateEdit, StateStore};
use crate::server::state_file::FileState;

use super::state::valid_entry;
use super::{
    run_nonce_admission, run_state_store, CheckOutcome, CheckResult, ReopenableStateStore,
    RunSummary,
};

// ---------------------------------------------------------------- fixtures

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

/// OS-portable unique temp directory for the SS-10 file fixtures.
fn temp_state_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mcp-jack-conf-{}-{}-{tag}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("create conformance temp dir");
    dir
}

/// `FileState` reopen hook onto the same backing file.
struct FileReopen {
    path: PathBuf,
}

impl ReopenableStateStore for FileReopen {
    fn reopen(self: Box<Self>) -> Result<Box<dyn StateStore>, JackError> {
        Ok(Box::new(FileState::open(&self.path)?))
    }
}

// ------------------------------------------------- state-store mutant host

/// Backing data of [`FakeStore`], guarded by one mutex so a committed update
/// is serialized against views/lookups/other updates.
#[derive(Default)]
struct FakeState {
    keys: Vec<RegistryEntry>,
    invites: Vec<InviteRecord>,
}

/// Mutant host store: default behavior mirrors a faithful locked store, and
/// one boolean flag per clause injects exactly one faulty behavior. Lives
/// only in this file.
struct FakeStore {
    state: Mutex<FakeState>,
    /// SS-1: the fresh store is seeded with one key.
    seeded: bool,
    /// SS-2: unknown lookup returns a default entry.
    lookup_default_miss: bool,
    /// SS-2 panic mutant: lookup of an unknown kid panics.
    panic_unknown_lookup: bool,
    /// SS-4: lookup_invite consumes (deletes) the invite.
    consume_invite: bool,
    /// SS-5: update drops the last appended key.
    drop_last_key: bool,
    /// SS-6: a failed update still commits the edit.
    fail_but_commit: bool,
    /// SS-9: the callback is shown a mixed (half-applied) snapshot.
    half_apply: bool,
    /// SS-12: the callback is invoked twice.
    double_invoke: bool,
    /// SS-8: updates run without locking (deterministic lost update;
    /// requires exactly eight concurrent callers, as in the SS-8 check).
    lost_update: bool,
    start: Mutex<StartSync>,
    start_cv: Condvar,
}

#[derive(Default)]
struct StartSync {
    arrived: usize,
    snapshotted: usize,
    go: bool,
}

impl FakeStore {
    fn new() -> Self {
        Self {
            state: Mutex::new(FakeState::default()),
            seeded: false,
            lookup_default_miss: false,
            panic_unknown_lookup: false,
            consume_invite: false,
            drop_last_key: false,
            fail_but_commit: false,
            half_apply: false,
            double_invoke: false,
            lost_update: false,
            start: Mutex::new(StartSync::default()),
            start_cv: Condvar::new(),
        }
    }

    /// Consistent snapshot of the current state (one lock acquisition).
    fn snapshot(&self) -> StateEdit {
        let state = self.state.lock().unwrap();
        let mut edit = StateEdit::default();
        for key in &state.keys {
            edit.put_key(key.clone());
        }
        for invite in &state.invites {
            edit.put_invite(invite.clone());
        }
        edit
    }

    fn commit_edit(&self, edit: &StateEdit) {
        let mut state = self.state.lock().unwrap();
        state.keys = edit.keys();
        state.invites = edit.invites();
    }

    /// SS-8 mutant: deterministic lost update with no sleeps and every
    /// access under a lock. ALL eight callers first arrive at a rendezvous,
    /// then each takes an independent snapshot of the still-empty store
    /// (serialized under the sync lock so no caller can commit before every
    /// other caller has snapshotted), and only then are all commits released.
    /// Each snapshot contains only its own distinct key, so the final state
    /// necessarily holds fewer than eight keys, irrespective of commit
    /// ordering — exactly the lost update SS-8 rejects.
    fn update_lost_update(
        &self,
        f: &mut dyn FnMut(&mut StateEdit) -> Result<(), JackError>,
    ) -> Result<(), JackError> {
        const CALLERS: usize = 8;
        let mut sync = self.start.lock().unwrap();
        sync.arrived += 1;
        self.start_cv.notify_all();
        while sync.arrived < CALLERS {
            sync = self.start_cv.wait(sync).unwrap();
        }
        // Phase 1: every caller snapshots (and runs its callback) while no
        // caller may commit yet. Snapshotting under `sync` serializes the
        // captures; the store is still empty for all of them.
        let mut edit = self.snapshot();
        f(&mut edit)?;
        sync.snapshotted += 1;
        self.start_cv.notify_all();
        while sync.snapshotted < CALLERS {
            sync = self.start_cv.wait(sync).unwrap();
        }
        // Phase 2: release all commits — each overwrites the store with its
        // own-key-only snapshot, so at least one key is lost.
        sync.go = true;
        drop(sync);
        self.commit_edit(&edit);
        Ok(())
    }
}

impl StateStore for FakeStore {
    fn view(&self) -> crate::server::state::StateView {
        let mut state = self.state.lock().unwrap();
        state.keys.sort_by(|a, b| a.kid.cmp(&b.kid));
        state.invites.sort_by(|a, b| a.invite_id.cmp(&b.invite_id));
        crate::server::state::StateView {
            keys: state.keys.clone(),
            invites: state.invites.clone(),
        }
    }

    fn lookup(&self, kid: &str) -> Option<RegistryEntry> {
        let state = self.state.lock().unwrap();
        match state.keys.iter().find(|e| e.kid == kid) {
            Some(entry) => Some(entry.clone()),
            None if self.lookup_default_miss => Some(RegistryEntry {
                kid: kid.to_owned(),
                ..RegistryEntry::default()
            }),
            None if self.panic_unknown_lookup => {
                panic!("mutant: lookup of an unknown kid panicked")
            }
            None => None,
        }
    }

    fn lookup_invite(&self, invite_id: &str) -> Option<InviteRecord> {
        let mut state = self.state.lock().unwrap();
        let pos = state
            .invites
            .iter()
            .position(|i| i.invite_id == invite_id)?;
        let record = state.invites[pos].clone();
        if self.consume_invite {
            state.invites.remove(pos);
        }
        Some(record)
    }

    fn update(
        &self,
        f: &mut dyn FnMut(&mut StateEdit) -> Result<(), JackError>,
    ) -> Result<(), JackError> {
        if self.lost_update {
            return self.update_lost_update(f);
        }
        // One lock held across snapshot, callback and commit: the committed
        // update is serialized, and the callback observes a consistent
        // snapshot. The conformance callbacks never call back into the store
        // (design section 2.1), so no re-entrancy deadlock is possible.
        let mut state = self.state.lock().unwrap();
        let mut edit = StateEdit::default();
        for key in &state.keys {
            edit.put_key(key.clone());
        }
        for invite in &state.invites {
            edit.put_invite(invite.clone());
        }
        if self.half_apply {
            // Half of the edit is already applied when the callback runs.
            edit.put_key(RegistryEntry {
                kid: "kid-ss9-1".to_owned(),
                ..RegistryEntry::default()
            });
        }
        let mut run = |edit: &mut StateEdit| -> Result<(), JackError> {
            f(edit)?;
            if self.drop_last_key {
                if let Some(last) = edit.keys().last() {
                    let kid = last.kid.clone();
                    edit.remove_key(&kid);
                }
            }
            Ok(())
        };
        if self.double_invoke {
            let _ = run(&mut edit);
        }
        let result = run(&mut edit);
        if result.is_ok() || self.fail_but_commit {
            state.keys = edit.keys();
            state.invites = edit.invites();
        }
        result
    }
}

fn fake_store(build: impl FnOnce(&mut FakeStore)) -> Arc<dyn StateStore> {
    let mut store = FakeStore::new();
    build(&mut store);
    if store.seeded {
        store
            .state
            .lock()
            .unwrap()
            .keys
            .push(valid_entry("conf-key-ss1"));
    }
    Arc::new(store)
}

/// SS-10 mutant: "close" discards the pending state — the reopen lands on a
/// fresh, empty backing file.
struct DiscardingReopen {
    decoy: PathBuf,
}

impl ReopenableStateStore for DiscardingReopen {
    fn reopen(self: Box<Self>) -> Result<Box<dyn StateStore>, JackError> {
        Ok(Box::new(FileState::open(&self.decoy)?))
    }
}

// ------------------------------------------------- nonce mutant host

/// NA-6 mutant synchronization: a deterministic rendezvous under one mutex so
/// BOTH concurrent admissions observe absence before either inserts (a true,
/// reproducible lost update; no sleeps, no data race — every access is under
/// a lock).
#[derive(Default)]
struct BothWinSync {
    arrived: usize,
    peeked: usize,
}

/// Mutant admission host: default behavior mirrors a faithful `(kid, nonce)
/// -> retain_until` replay cache; one flag per clause injects exactly one
/// faulty behavior. Lives only in this file.
struct FakeNonce {
    seen: Mutex<HashMap<(String, String, i64), i64>>,
    /// NA-1: first use reported as replay.
    fresh_as_replay: bool,
    /// NA-2: replay reported as fresh.
    replay_as_fresh: bool,
    /// NA-3: boundary compare exclusive (`now < retain_until`).
    exclusive_boundary: bool,
    /// NA-4: replay refreshes retention.
    replay_extends: bool,
    /// NA-5: key is nonce only (no kid scoping).
    nonce_only: bool,
    /// NA-7: identity (retain_until) is part of the key, so colliding
    /// identities both reserve.
    identity_keyed: bool,
    /// NA-10: evicts entries whose retention exceeds `now + 300` (still live
    /// for the check's windows) even while retention has not passed.
    bounded_window: bool,
    /// NA-11: the replay lookup reads the mutant's own deterministic clock
    /// instead of the supplied `now`.
    wall_on_lookup: bool,
    /// The mutant's deterministic clock value (never `SystemTime::now()`:
    /// conformance checks must not depend on real wall-clock values).
    mutant_wall: i64,
    /// NA-6: admissions run without atomicity (both callers "win").
    both_win: bool,
    /// NA-6 rendezvous state.
    sync: Mutex<BothWinSync>,
    sync_cv: Condvar,
}

impl FakeNonce {
    fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            fresh_as_replay: false,
            replay_as_fresh: false,
            exclusive_boundary: false,
            replay_extends: false,
            nonce_only: false,
            identity_keyed: false,
            bounded_window: false,
            wall_on_lookup: false,
            mutant_wall: 0,
            both_win: false,
            sync: Mutex::new(BothWinSync::default()),
            sync_cv: Condvar::new(),
        }
    }

    fn key(&self, kid: &str, nonce: &str, retain_until: i64) -> (String, String, i64) {
        if self.nonce_only {
            (String::new(), nonce.to_owned(), 0)
        } else if self.identity_keyed {
            (kid.to_owned(), nonce.to_owned(), retain_until)
        } else {
            (kid.to_owned(), nonce.to_owned(), 0)
        }
    }

    /// NA-6 mutant path: deterministic lost update with no sleeps and every
    /// map access under a lock. Each caller FIRST captures `absent` from the
    /// map (under the sync lock, so the captures are serialized), THEN the
    /// rendezvous releases both only after both captures have happened, and
    /// only then may either caller insert. Both therefore insert on an absence
    /// observed before any insert — exactly the lost update NA-6 rejects.
    fn admit_both_win(
        &self,
        key: &(String, String, i64),
        retain_until: i64,
    ) -> Result<NonceDecision, NonceAdmissionError> {
        let mut sync = self.sync.lock().unwrap();
        sync.arrived += 1;
        self.sync_cv.notify_all();
        while sync.arrived < 2 {
            sync = self.sync_cv.wait(sync).unwrap();
        }
        // Capture absence BEFORE the release rendezvous: each caller reads the
        // map while still holding `sync`, so neither can insert before the
        // other has captured.
        let absent = !self.seen.lock().unwrap().contains_key(key);
        sync.peeked += 1;
        self.sync_cv.notify_all();
        while sync.peeked < 2 {
            sync = self.sync_cv.wait(sync).unwrap();
        }
        drop(sync);
        if absent {
            self.seen.lock().unwrap().insert(key.clone(), retain_until);
            return Ok(if self.fresh_as_replay {
                NonceDecision::Replay
            } else {
                NonceDecision::Recorded
            });
        }
        Ok(NonceDecision::Replay)
    }
}

impl NonceAdmission for FakeNonce {
    fn admit_nonce(
        &self,
        kid: &str,
        nonce: &str,
        now: i64,
        retain_until: i64,
    ) -> Result<NonceDecision, NonceAdmissionError> {
        let key = self.key(kid, nonce, retain_until);
        if self.both_win {
            return self.admit_both_win(&key, retain_until);
        }
        let now_eff = if self.wall_on_lookup {
            // Deterministic mutant clock: a fixed offset the check's window
            // cannot satisfy, independent of the real wall clock.
            self.mutant_wall
        } else {
            now
        };
        let mut seen = self.seen.lock().unwrap();
        if self.bounded_window {
            seen.retain(|_, until| *until <= now.saturating_add(300));
        }
        if let Some(&until) = seen.get(&key) {
            let live = if self.exclusive_boundary {
                now_eff < until
            } else {
                now_eff <= until
            };
            if live {
                if self.replay_extends {
                    seen.insert(key, retain_until);
                }
                return Ok(if self.replay_as_fresh {
                    NonceDecision::Recorded
                } else {
                    NonceDecision::Replay
                });
            }
        }
        seen.insert(key, retain_until);
        Ok(if self.fresh_as_replay {
            NonceDecision::Replay
        } else {
            NonceDecision::Recorded
        })
    }
}

fn fake_nonce(build: impl FnOnce(&mut FakeNonce)) -> Box<dyn NonceAdmission> {
    let mut store = FakeNonce::new();
    build(&mut store);
    Box::new(store)
}

// ------------------------------------------------------- self-check helpers

/// Runs the full public SS lane against a mutant store whose faulty flag is
/// active only for the `target_index`-th factory call (0-based; clause order
/// is `SS_CHECKS` then, when `with_reopen`, SS-10). Every other clause runs
/// against a faithful `FakeStore`.
fn run_ss_mutant(
    target_index: usize,
    inject: impl Fn(&mut FakeStore),
    with_reopen: bool,
) -> (Vec<CheckResult>, RunSummary) {
    let dir = temp_state_dir("ss-lane-mutant");
    let path = dir.join("state.json");
    let calls = AtomicUsize::new(0);
    let (results, summary) = collect(|report| {
        let path = &path;
        let mut reopen_hook = || -> Option<Box<dyn ReopenableStateStore>> {
            Some(Box::new(FileReopen { path: path.clone() }))
        };
        let reopen: Option<&mut dyn FnMut() -> Option<Box<dyn ReopenableStateStore>>> =
            if with_reopen {
                Some(&mut reopen_hook)
            } else {
                None
            };
        run_state_store(
            &mut || 0,
            &mut || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                fake_store(|s| {
                    if n == target_index {
                        inject(s);
                    }
                })
            },
            reopen,
            report,
        )
    });
    let _ = std::fs::remove_dir_all(&dir);
    (results, summary)
}

/// Runs the full public NA lane against a mutant admission whose faulty flag
/// is active only for the `target_index`-th factory call (0-based, clause
/// order `NA_CHECKS`).
fn run_na_mutant(
    target_index: usize,
    inject: impl Fn(&mut FakeNonce),
) -> (Vec<CheckResult>, RunSummary) {
    let calls = AtomicUsize::new(0);
    collect(|report| {
        run_nonce_admission(
            &mut || 0,
            &mut || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                fake_nonce(|s| {
                    if n == target_index {
                        inject(s);
                    }
                })
            },
            report,
        )
    })
}

/// Asserts a mutant lane run is rejected EXACTLY at the targeted clause:
/// every other clause result is a pass (a capability skip for a clause other
/// than the target is tolerated), there is exactly one `Failed` result, it
/// names the target clause ID and carries the targeted reason, and the target
/// is ABSENT from `summary.executed` — only passed clauses are executed, so a
/// failure must never read as a completed clause. An unnamed panic, a second
/// failure, a pass/skip verdict for the target, a target still listed as
/// executed, or another clause ID fails the self-check.
fn single_failure(results: &[CheckResult], summary: &RunSummary, clause_id: &str, marker: &str) {
    assert!(
        !summary.executed.contains(&clause_id),
        "{clause_id}: target failed, so it must NOT be listed in summary.executed (only passed clauses are executed); executed: {:?}, skipped: {:?}",
        summary.executed,
        summary.skipped
    );
    let target_results: Vec<&CheckResult> = results
        .iter()
        .filter(|r| r.clause_id == clause_id)
        .collect();
    assert_eq!(
        target_results.len(),
        1,
        "{clause_id}: exactly one result must exist for the target clause (the one failure), got: {target_results:?}"
    );
    let failures: Vec<&CheckResult> = results
        .iter()
        .filter(|r| r.outcome == CheckOutcome::Failed)
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "{clause_id}: exactly one clause must fail, got: {failures:?}"
    );
    let failed = failures[0];
    assert_eq!(
        failed.clause_id, clause_id,
        "{clause_id}: the failure must name the targeted clause ID, got: {}",
        failed.detail
    );
    assert!(
        failed.detail.starts_with(clause_id),
        "{clause_id}: failure detail must carry the clause ID prefix, got: {}",
        failed.detail
    );
    assert!(
        !failed.detail.contains(super::STAGE_FACTORY),
        "{clause_id}: a factory panic is a fixture error, not a rejection of the mutant, got: {}",
        failed.detail
    );
    assert!(
        failed.detail.contains(marker),
        "{clause_id}: failure must carry the targeted reason {marker:?}, got: {}",
        failed.detail
    );
    for result in results {
        if result.clause_id == clause_id {
            continue;
        }
        assert!(
            result.outcome != CheckOutcome::Failed,
            "{clause_id}: adjacent clause {} must not fail: {}",
            result.clause_id,
            result.detail
        );
    }
}

fn collect(
    mut run: impl FnMut(&mut dyn FnMut(CheckResult)) -> RunSummary,
) -> (Vec<CheckResult>, RunSummary) {
    let mut results = Vec::new();
    let summary = run(&mut |r| results.push(r));
    (results, summary)
}

fn assert_no_failures(results: &[CheckResult], context: &str) {
    for result in results {
        assert_ne!(
            result.outcome,
            CheckOutcome::Failed,
            "{context}: unexpected failure {}: {}",
            result.clause_id,
            result.detail
        );
    }
}

fn ss_check_ids() -> Vec<&'static str> {
    super::state::SS_CHECKS.iter().map(|(id, _)| *id).collect()
}

fn na_check_ids() -> Vec<&'static str> {
    super::nonce::NA_CHECKS.iter().map(|(id, _)| *id).collect()
}

// ------------------------------------------------------------ positive runs

#[test]
fn memory_state_passes_the_ss_lane_without_reopen() {
    let (results, summary) = collect(|report| {
        run_state_store(
            &mut || 0,
            &mut || -> Arc<dyn StateStore> { Arc::new(crate::server::state::MemoryState::new()) },
            None,
            report,
        )
    });
    assert_no_failures(&results, "memory state");
    assert_eq!(summary.executed, ss_check_ids());
    assert_eq!(summary.skipped.len(), 1);
    assert_eq!(summary.skipped[0].clause_id, "SS-10");
    assert!(
        results
            .iter()
            .any(|r| r.outcome == CheckOutcome::Skipped && r.clause_id == "SS-10"),
        "SS-10 must be reported skipped through the public report callback"
    );
    assert_eq!(summary.kit_contract, super::KIT_CONTRACT_VERSION);
    assert_eq!(summary.lane, "state-store");
}

#[test]
fn reopen_hook_returning_none_skips_ss10() {
    // The other half of the incomplete-hook contract: the capability IS
    // supplied, but the hook returns `None` (the implementation cannot
    // actually provide a reopenable object at that moment). SS-10 must be
    // reported skipped exactly once — through the summary and through the
    // public report callback — never as a pass, failure, or missing result.
    let (results, summary) = collect(|report| {
        run_state_store(
            &mut || 0,
            &mut || -> Arc<dyn StateStore> { Arc::new(crate::server::state::MemoryState::new()) },
            Some(&mut || -> Option<Box<dyn ReopenableStateStore>> { None }),
            report,
        )
    });
    assert_no_failures(&results, "reopen hook returning None");
    assert_eq!(summary.executed, ss_check_ids());
    assert_eq!(summary.skipped.len(), 1);
    assert_eq!(summary.skipped[0].clause_id, "SS-10");
    assert!(
        !summary.skipped[0].reason.is_empty(),
        "SS-10: a capability skip must carry a reason"
    );
    let skips: Vec<&CheckResult> = results
        .iter()
        .filter(|r| r.outcome == CheckOutcome::Skipped)
        .collect();
    assert_eq!(
        skips.len(),
        1,
        "SS-10: exactly one skipped CheckResult expected, got: {skips:?}"
    );
    assert_eq!(skips[0].clause_id, "SS-10");
    assert!(
        !skips[0].detail.is_empty(),
        "SS-10: the skipped CheckResult must carry a reason"
    );
}

#[test]
fn file_state_passes_the_ss_lane_with_reopen() {
    let dir = temp_state_dir("ss10-positive");
    let calls = AtomicUsize::new(0);
    let current = Mutex::new(PathBuf::new());
    let (results, summary) = collect(|report| {
        let (calls, current) = (&calls, &current);
        run_state_store(
            &mut || 0,
            &mut || -> Arc<dyn StateStore> {
                // Unique backing file per fresh factory call: clause state
                // must never accumulate across checks (SS-8 asserts exactly
                // eight keys on its own file).
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let path = dir.join(format!("state-{n}.json"));
                *current.lock().unwrap() = path.clone();
                Arc::new(FileState::open(&path).expect("open file state"))
            },
            Some(&mut || -> Option<Box<dyn ReopenableStateStore>> {
                // The SS-10 factory was the most recent one and its handle is
                // dropped before the hook runs, so `current` is exactly the
                // SS-10 backing file.
                Some(Box::new(FileReopen {
                    path: current.lock().unwrap().clone(),
                }))
            }),
            report,
        )
    });
    assert_no_failures(&results, "file state");
    let mut expected = ss_check_ids();
    expected.push("SS-10");
    assert_eq!(summary.executed, expected);
    assert!(summary.skipped.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nonce_store_passes_the_na_lane() {
    let (results, summary) = collect(|report| {
        run_nonce_admission(
            &mut || 0,
            &mut || -> Box<dyn NonceAdmission> { Box::new(NonceStore::new()) },
            report,
        )
    });
    assert_no_failures(&results, "nonce store");
    assert_eq!(summary.executed, na_check_ids());
    assert!(summary.skipped.is_empty());
    assert_eq!(summary.lane, "nonce-admission-volatile");
}

#[test]
fn injected_clock_drives_the_na_lane() {
    // The lane must derive its clause times from the injected clock: an
    // arbitrary base (here far away from the absolute fixtures 100..) with a
    // faithful store must still pass every clause, and a store that only
    // accepts the OLD absolute times must now fail NA-1.
    let (results, summary) = collect(|report| {
        run_nonce_admission(
            &mut || 7_000_000_000,
            &mut || -> Box<dyn NonceAdmission> { Box::new(NonceStore::new()) },
            report,
        )
    });
    assert_no_failures(&results, "offset clock");
    assert_eq!(summary.executed, na_check_ids());
}

// ------------------------------------------------------------ SS mutants

/// SS_CHECKS indices for the lane runner.
mod ss_index {
    pub(super) const SS1: usize = 0;
    pub(super) const SS2: usize = 1;
    pub(super) const SS4: usize = 2;
    pub(super) const SS5: usize = 3;
    pub(super) const SS6: usize = 4;
    pub(super) const SS8: usize = 5;
    pub(super) const SS9: usize = 6;
    pub(super) const SS12: usize = 7;
}

#[test]
fn mutant_ss1_seeded_factory() {
    let (results, summary) = run_ss_mutant(ss_index::SS1, |s| s.seeded = true, false);
    single_failure(&results, &summary, "SS-1", "empty store");
}

#[test]
fn mutant_ss2_lookup_default_miss() {
    let (results, summary) = run_ss_mutant(ss_index::SS2, |s| s.lookup_default_miss = true, false);
    single_failure(&results, &summary, "SS-2", "unknown kid");
}

#[test]
fn mutant_ss2_panicking_lookup() {
    let (results, summary) = run_ss_mutant(ss_index::SS2, |s| s.panic_unknown_lookup = true, false);
    // SS-2 explicitly expects "never a panic": the public lane must contain
    // the panic exactly at SS-2, with a clause ID attached.
    single_failure(&results, &summary, "SS-2", "panicked");
    let failed = results
        .iter()
        .find(|r| r.outcome == CheckOutcome::Failed)
        .unwrap();
    assert!(
        failed.detail.contains("checked implementation panicked"),
        "SS-2: panic diagnostic must be the stable checked-implementation wording, got: {}",
        failed.detail
    );
    assert!(
        !failed.detail.contains("factory panicked"),
        "SS-2: a trait-method panic must not be misattributed to the fixture factory, got: {}",
        failed.detail
    );
}

#[test]
fn mutant_ss4_consuming_lookup_invite() {
    let (results, summary) = run_ss_mutant(ss_index::SS4, |s| s.consume_invite = true, false);
    single_failure(&results, &summary, "SS-4", "consumed");
}

#[test]
fn mutant_ss5_drops_last_key() {
    let (results, summary) = run_ss_mutant(ss_index::SS5, |s| s.drop_last_key = true, false);
    single_failure(&results, &summary, "SS-5", "must be visible");
}

#[test]
fn mutant_ss6_failed_update_commits() {
    let (results, summary) = run_ss_mutant(ss_index::SS6, |s| s.fail_but_commit = true, false);
    single_failure(&results, &summary, "SS-6", "roll back");
}

#[test]
fn mutant_ss8_no_locking_lost_update() {
    let (results, summary) = run_ss_mutant(ss_index::SS8, |s| s.lost_update = true, false);
    single_failure(&results, &summary, "SS-8", "must serialize");
}

#[test]
fn mutant_ss9_half_applied_snapshot() {
    let (results, summary) = run_ss_mutant(ss_index::SS9, |s| s.half_apply = true, false);
    single_failure(&results, &summary, "SS-9", "consistent snapshot");
}

#[test]
fn mutant_ss12_double_invoke() {
    let (results, summary) = run_ss_mutant(ss_index::SS12, |s| s.double_invoke = true, false);
    single_failure(&results, &summary, "SS-12", "exactly once");
}

#[test]
fn mutant_ss10_discarding_close() {
    // SS-10's mutant is the reopen hook: "close" discards the pending state,
    // so the reopen lands on a fresh, empty decoy file. The run supplies the
    // reopen capability so SS-10 executes instead of skipping. Like the
    // faithful file-state fixture, every factory call gets its own unique
    // `state-{n}.json` and the hook reopens the SHARED current path (the
    // SS-10 factory was the most recent call): earlier clauses must not be
    // able to poison the SS-10 backing file, and the decoy stays a separate,
    // never-committed path so its fresh FileState passes open validation.
    let dir = temp_state_dir("ss10-mutant");
    let calls = AtomicUsize::new(0);
    let current = Mutex::new(PathBuf::new());
    let decoy = dir.join("decoy.json");
    let (results, summary) = collect(|report| {
        let (calls, current, decoy) = (&calls, &current, &decoy);
        let mut reopen = || -> Option<Box<dyn ReopenableStateStore>> {
            Some(Box::new(DiscardingReopen {
                decoy: decoy.clone(),
            }))
        };
        run_state_store(
            &mut || 0,
            &mut || -> Arc<dyn StateStore> {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let path = dir.join(format!("state-{n}.json"));
                *current.lock().unwrap() = path.clone();
                Arc::new(FileState::open(&path).expect("open file state"))
            },
            Some(&mut reopen),
            report,
        )
    });
    single_failure(&results, &summary, "SS-10", "key missing after reopen");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Negative control for panic classification: a FIXTURE factory panic must be
/// tagged `factory panicked` — never the checked-implementation marker — so a
/// harness error can never be counted as a caught mutant.
#[test]
fn factory_panic_is_classified_as_fixture_error() {
    let calls = AtomicUsize::new(0);
    let (results, summary) = collect(|report| {
        run_state_store(
            &mut || 0,
            &mut || -> Arc<dyn StateStore> {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("fixture: factory exploded before building a store");
                }
                Arc::new(crate::server::state::MemoryState::new())
            },
            None,
            report,
        )
    });
    // Not single_failure: that helper rejects factory panics by design.
    let failures: Vec<&CheckResult> = results
        .iter()
        .filter(|r| r.outcome == CheckOutcome::Failed)
        .collect();
    assert_eq!(
        failures.len(),
        1,
        "exactly one clause must fail: {failures:?}"
    );
    let failed = failures[0];
    assert_eq!(failed.clause_id, "SS-1");
    assert!(
        failed.detail.contains(super::STAGE_FACTORY),
        "SS-1: a factory panic must carry the factory marker, got: {}",
        failed.detail
    );
    assert!(
        !summary.executed.contains(&"SS-1"),
        "SS-1: a failed clause must not be listed as executed"
    );
    assert!(
        !failed.detail.contains("checked implementation panicked"),
        "SS-1: a factory panic must not carry the method-panic marker, got: {}",
        failed.detail
    );
}

// ------------------------------------------------------------ NA mutants

/// NA_CHECKS indices for the lane runner.
mod na_index {
    pub(super) const NA1: usize = 0;
    pub(super) const NA2: usize = 1;
    pub(super) const NA3: usize = 2;
    pub(super) const NA4: usize = 3;
    pub(super) const NA5: usize = 4;
    pub(super) const NA6: usize = 5;
    pub(super) const NA7: usize = 6;
    pub(super) const NA10: usize = 7;
    pub(super) const NA11: usize = 8;
}

#[test]
fn mutant_na1_fresh_as_replay() {
    let (results, summary) = run_na_mutant(na_index::NA1, |s| s.fresh_as_replay = true);
    single_failure(&results, &summary, "NA-1", "record fresh");
}

#[test]
fn mutant_na2_replay_as_fresh() {
    let (results, summary) = run_na_mutant(na_index::NA2, |s| s.replay_as_fresh = true);
    single_failure(&results, &summary, "NA-2", "replay");
}

#[test]
fn mutant_na3_exclusive_boundary() {
    let (results, summary) = run_na_mutant(na_index::NA3, |s| s.exclusive_boundary = true);
    single_failure(&results, &summary, "NA-3", "inclusive");
}

#[test]
fn mutant_na4_replay_extends_retention() {
    let (results, summary) = run_na_mutant(na_index::NA4, |s| s.replay_extends = true);
    single_failure(&results, &summary, "NA-4", "extend retention");
}

#[test]
fn mutant_na5_nonce_only_key() {
    let (results, summary) = run_na_mutant(na_index::NA5, |s| s.nonce_only = true);
    single_failure(&results, &summary, "NA-5", "(kid, nonce)");
}

#[test]
fn mutant_na6_no_atomicity_both_win() {
    let (results, summary) = run_na_mutant(na_index::NA6, |s| s.both_win = true);
    single_failure(&results, &summary, "NA-6", "exactly one Recorded");
}

#[test]
fn mutant_na7_identity_keyed() {
    let (results, summary) = run_na_mutant(na_index::NA7, |s| s.identity_keyed = true);
    single_failure(&results, &summary, "NA-7", "cannot both reserve");
}

#[test]
fn mutant_na10_evicts_live_entries() {
    let (results, summary) = run_na_mutant(na_index::NA10, |s| s.bounded_window = true);
    single_failure(&results, &summary, "NA-10", "evicted");
}

#[test]
fn mutant_na11_reads_mutant_clock() {
    let (results, summary) = run_na_mutant(na_index::NA11, |s| {
        s.wall_on_lookup = true;
        // Deterministic mutant clock, far outside every check window derived
        // from the injected base (0): the live pair is misjudged as expired.
        s.mutant_wall = 1_000_000_000;
    });
    single_failure(&results, &summary, "NA-11", "caller-supplied now");
}
