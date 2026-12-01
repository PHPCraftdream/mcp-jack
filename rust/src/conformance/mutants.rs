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
    /// SS-5 ordering mutant (old missed defect, the analog of Go's reversed
    /// multi-key view): the view order is REVERSED only when it holds the
    /// three SS-5 fixture IDs (len > 1, all SS-5 lane kids) — the old
    /// single-key probe could not observe sorting at all.
    ss5_reverse_view: bool,
    /// SS-6: a failed update still commits the edit.
    fail_but_commit: bool,
    /// SS-9: the callback is shown a mixed (half-applied) snapshot.
    half_apply: bool,
    /// SS-12: the callback is invoked twice.
    double_invoke: bool,
    /// SS-8: updates run without locking (deterministic lost update;
    /// requires exactly eight concurrent callers, as in the SS-8 check).
    lost_update: bool,
    /// SS-8 view mutant: the view duplicates one key ID and hides another
    /// while keeping `len == 8` — the OLD SS-8 oracle only checked the key
    /// COUNT, so it passed this corruption; the exact-ordered-ID-set oracle
    /// catches it.
    ss8_view_dupe: bool,
    /// SS-9 callback mutant: every key shown to the update callback keeps its
    /// kid but loses all other metadata, and seeded invites are removed —
    /// the OLD SS-9 probe only compared key identities/IDs, so it passed;
    /// the full-StateView Eq oracle catches it.
    ss9_metadata_loss: bool,
    /// SS-12 retry mutant: ONLY callbacks whose edit carries an SS-12
    /// mutating key (`kid-ss12-m*`) are invoked a second time — the old
    /// no-op-only exactly-once count missed retry/re-invocation of mutating
    /// callbacks. (The unconditional `double_invoke` mutant above stays.)
    retry_mutating_update: bool,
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
            ss5_reverse_view: false,
            fail_but_commit: false,
            half_apply: false,
            double_invoke: false,
            lost_update: false,
            ss8_view_dupe: false,
            ss9_metadata_loss: false,
            retry_mutating_update: false,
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
        let mut keys = state.keys.clone();
        // SS-8 view mutant: duplicate the first ID and hide the last one, so
        // the length stays 8 but the exact ordered key set is wrong. The old
        // SS-8 oracle only compared the view length and would pass here.
        if self.ss8_view_dupe && !keys.is_empty() {
            let first = keys[0].clone();
            keys.insert(0, first);
            keys.pop();
        }
        // SS-5 ordering mutant: reverse the committed order ONLY when the
        // view holds exactly the three SS-5 fixture IDs (len > 1, all SS-5
        // lane kids): a single-key probe cannot observe sorting at all, and
        // the exact sorted-set assertion is what rejects it.
        if self.ss5_reverse_view
            && keys.len() == 3
            && keys.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>()
                == vec!["kid-ss5-a", "kid-ss5-b", "kid-ss5-c"]
        {
            keys.reverse();
        }
        crate::server::state::StateView {
            keys,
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
        if self.ss9_metadata_loss {
            // SS-9 callback mutant: same kids, stripped metadata; the seeded
            // invites are removed entirely. The old probe compared only key
            // identities/IDs, so it observed no difference here.
            let stripped: Vec<RegistryEntry> = state
                .keys
                .iter()
                .map(|k| RegistryEntry {
                    kid: k.kid.clone(),
                    ..RegistryEntry::default()
                })
                .collect();
            let vanished: Vec<String> = state.invites.iter().map(|i| i.invite_id.clone()).collect();
            for k in stripped {
                edit.put_key(k);
            }
            for id in vanished {
                edit.remove_invite(&id);
            }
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
        if self.retry_mutating_update && result.is_ok() {
            // SS-12 retry mutant, targeted: only callbacks whose edit already
            // contains an SS-12 mutating key ("kid-ss12-m*") run a second
            // time. The old probe counted only a single no-op callback and
            // missed this retry/re-invocation of mutating callbacks.
            if edit.keys().iter().any(|k| k.kid.starts_with("kid-ss12-m")) {
                let _ = run(&mut edit);
            }
        }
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
    /// NA-3: after retention expires the ORIGINAL pair keeps reporting
    /// Replay (never re-recorded).
    expired_replays: bool,
    /// NA-5: only a LIVE replay of kid B's pair (`kid-na5-b`) on the shared
    /// nonce silently drops every OTHER kid's record of that nonce while
    /// still returning `Replay` for B (other-kid record loss triggered by
    /// B's replay, never by an admission). Gating the drop to B's replay
    /// specifically keeps A's earlier replay harmless, so B's initial fresh
    /// reservation is untouched, A's recheck BEFORE B's replay still passes,
    /// and only the final recheck of A AFTER B's replay catches this.
    drops_prior_kid: bool,
    /// NA-10: evicts the most recently inserted other live reservation,
    /// leaving the oldest intact.
    evicts_latest_interleaved: bool,
    /// NA-10 rendezvous state for the evict-later mutant.
    last_key: Mutex<Option<(String, String, i64)>>,
    inserts: AtomicUsize,
    /// NA-11: clamps every caller-supplied `now` to the maximum seen so far.
    clamp_now: bool,
    max_now: Mutex<i64>,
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
            expired_replays: false,
            drops_prior_kid: false,
            evicts_latest_interleaved: false,
            last_key: Mutex::new(None),
            inserts: AtomicUsize::new(0),
            clamp_now: false,
            max_now: Mutex::new(i64::MIN),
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
        } else if self.clamp_now {
            // NA-11 mutant: clamp the caller-supplied now to the maximum
            // ever observed, so backwards times cannot reach later lookups.
            let mut mx = self.max_now.lock().unwrap();
            *mx = (*mx).max(now);
            *mx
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
                if self.drops_prior_kid && kid == "kid-na5-b" {
                    // NA-5 mutant: only kid B's live replay of the shared
                    // nonce silently removes every other kid's record of
                    // that nonce, while B's replay still returns `Replay`.
                    // Stored map keys are normal `(kid, nonce, 0)`
                    // FakeNonce keys (`nonce_only` stays false). Compare the
                    // stored kid against the replaying `kid` to remove the
                    // other kid's pair. Gating to B's kid keeps A's earlier replay
                    // harmless: B's fresh reservation leaves A's record
                    // intact and A's pre-B-replay recheck passes.
                    seen.retain(|k, _| !(k.1 == nonce && k.0 != kid));
                }
                return Ok(if self.replay_as_fresh {
                    NonceDecision::Recorded
                } else {
                    NonceDecision::Replay
                });
            }
            if self.expired_replays {
                // NA-3 mutant: past retention the ORIGINAL pair still
                // replays instead of re-recording.
                return Ok(if self.replay_as_fresh {
                    NonceDecision::Recorded
                } else {
                    NonceDecision::Replay
                });
            }
        }
        if self.evicts_latest_interleaved {
            // NA-10 mutant: evict the most recently inserted OTHER live
            // reservation, always leaving the oldest intact.
            let n = self.inserts.fetch_add(1, Ordering::SeqCst);
            let mut last = self.last_key.lock().unwrap();
            if n >= 2 {
                if let Some(prev) = last.take() {
                    seen.remove(&prev);
                }
            }
            *last = Some(key.clone());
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

/// SS-specific mutant hosts and SS-targeted mutant self-checks live in the
/// nested test-only module (split out of this file for the 1000-line layout
/// limit); the private `FakeStore`/harness stays here and the child reaches
/// it through `use super::*;`.
mod ss_mutants;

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

#[test]
fn mutant_na3_expired_original_pair_still_replays() {
    // NA-3 re-admission mutant: the ORIGINAL (kid, nonce) pair keeps
    // reporting Replay after its retention expired. The pre-existing probe
    // (`exclusive_boundary`) already checked that the original pair is
    // re-admitted at now > retain_until; this mutant self-check is a
    // test-only regression control pinning that retained (and extended)
    // behavior, targeted at NA-3 alone.
    let (results, summary) = run_na_mutant(na_index::NA3, |s| s.expired_replays = true);
    single_failure(&results, &summary, "NA-3", "past retention");
}

#[test]
fn mutant_na5_replay_drops_other_kid_record() {
    // NA-5 drop mutant (old missed defect): a LIVE replay of kid B's pair
    // silently removes kid A's ORIGINAL record of the shared nonce while B's
    // replay itself still returns `Replay`. Admissions (including B's fresh
    // reservation) never drop anything, and the old probe's ordering ran its
    // last A recheck BEFORE B's replay, so the loss triggered by B's replay
    // went unseen — it was NOT the case that the old probe lacked an A check
    // after B's admission. The new final recheck of A's original pair AFTER
    // B's replay rejects it. Targeted at NA-5 alone.
    let (results, summary) = run_na_mutant(na_index::NA5, |s| s.drops_prior_kid = true);
    single_failure(
        &results,
        &summary,
        "NA-5",
        "kid A's original pair after kid B's replay",
    );
}

#[test]
fn mutant_na10_evicts_later_interleaved_reservation() {
    // NA-10 eviction mutant (old missed defect): the mutant evicts the most
    // recently inserted later interleaved reservation while LEAVING THE
    // OLDEST intact. The old probe (`bounded_window`) was only caught by
    // rechecking the single oldest pair, so any eviction of a later
    // interleaved reservation passed unnoticed. The per-pair recheck of
    // EVERY interleaved reservation at its own live `now` rejects it.
    // Targeted at NA-10 alone.
    let (results, summary) = run_na_mutant(na_index::NA10, |s| s.evicts_latest_interleaved = true);
    single_failure(&results, &summary, "NA-10", "dropped while still live");
}

#[test]
fn mutant_na11_clamps_now_to_prior_maximum() {
    // NA-11 clamp mutant (old missed defect): the store clamps every
    // caller-supplied now to the maximum now seen so far (base+10, from the
    // first pair's creation). The old probe compared only at a retention
    // boundary and never created a second pair whose deadline sits strictly
    // between two samples, so the clamp was invisible. Here the second pair
    // (created at base+5, deadline base+7) is probed at base+5: the clamp
    // lifts now to base+10, judges the pair expired and wrongly returns
    // `Recorded`. Targeted at NA-11 alone.
    let (results, summary) = run_na_mutant(na_index::NA11, |s| s.clamp_now = true);
    single_failure(&results, &summary, "NA-11", "clamps");
}
