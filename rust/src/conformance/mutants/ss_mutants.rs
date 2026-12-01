//! SS-specific mutant self-checks, split out of `mutants.rs` to keep every
//! source file within the 1000-line layout limit. The SS mutant hosts and all
//! SS-targeted mutant tests live here; they use the parent module's private
//! `FakeStore`/harness items through `use super::*;` (Rust privacy permits
//! descendants to access parent-private items).

use super::*;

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

/// SS-10 metadata-loss mutant: the reopened store keeps every record/ID but
/// drops all non-ID metadata (keys: kid only; invites: id only, TTL None).
/// The old presence-only SS-10 probe (`lookup(...).is_some()`) passed this;
/// the full-record-equality oracle rejects it.
struct MetadataStrippingReopen {
    path: PathBuf,
}

/// Test-only wrapper store: delegates everything to the inner store except
/// that `view`, `lookup` and `lookup_invite` return the SAME record IDs with
/// ALL non-ID metadata stripped — a full reconstructed `StateView` modeling
/// reopened persisted records that lost their metadata (not merely a lookup
/// adapter). Presence is preserved, so the old presence-only probe passes;
/// the full-record-equality oracle (lookup AND view) rejects it.
struct MetadataStrippingState {
    inner: FileState,
}

impl StateStore for MetadataStrippingState {
    fn view(&self) -> crate::server::state::StateView {
        // Same record set (presence preserved) but every non-ID metadata
        // field on every key and invite is stripped: the reopened persisted
        // records lost their metadata, not just the lookup adapter.
        let v = self.inner.view();
        crate::server::state::StateView {
            keys: v
                .keys
                .into_iter()
                .map(|e| RegistryEntry {
                    kid: e.kid,
                    ..RegistryEntry::default()
                })
                .collect(),
            invites: v
                .invites
                .into_iter()
                .map(|i| InviteRecord {
                    invite_id: i.invite_id,
                    ..InviteRecord::default()
                })
                .collect(),
        }
    }

    fn lookup(&self, kid: &str) -> Option<RegistryEntry> {
        // Same kid, all non-ID metadata dropped (only for a present record).
        self.inner.lookup(kid).map(|e| RegistryEntry {
            kid: e.kid,
            ..RegistryEntry::default()
        })
    }

    fn lookup_invite(&self, invite_id: &str) -> Option<InviteRecord> {
        self.inner.lookup_invite(invite_id).map(|i| InviteRecord {
            invite_id: i.invite_id,
            ..InviteRecord::default()
        })
    }

    fn update(
        &self,
        f: &mut dyn FnMut(&mut StateEdit) -> Result<(), JackError>,
    ) -> Result<(), JackError> {
        self.inner.update(f)
    }
}

impl ReopenableStateStore for MetadataStrippingReopen {
    fn reopen(self: Box<Self>) -> Result<Box<dyn StateStore>, JackError> {
        Ok(Box::new(MetadataStrippingState {
            inner: FileState::open(&self.path)?,
        }))
    }
}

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
    // SS-5 now writes three out-of-order keys; the drop-last mutant removes
    // one of them without any collision, so the per-key lookup half of the
    // oracle ("must be visible") rejects it exactly at SS-5.
    let (results, summary) = run_ss_mutant(ss_index::SS5, |s| s.drop_last_key = true, false);
    single_failure(&results, &summary, "SS-5", "must be visible");
}

#[test]
fn mutant_ss8_view_duplicates_and_hides_ids() {
    // SS-8 view mutant: the view keeps len == 8 but duplicates one ID and
    // hides another — the OLD count-only oracle passed; the exact ordered
    // key-set oracle rejects it. Only SS-8 must fail.
    let (results, summary) = run_ss_mutant(ss_index::SS8, |s| s.ss8_view_dupe = true, false);
    single_failure(&results, &summary, "SS-8", "exact key set");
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
fn mutant_ss9_callback_metadata_loss() {
    // SS-9 callback mutant (old missed defect): inside the SS-9 callback the
    // seeded key keeps its kid but loses ALL key metadata, and the seeded
    // invite is removed. The old probe compared only identities/IDs and
    // passed; the full StateView Eq oracle rejects it. Targeted at SS-9 only;
    // every other clause runs against a faithful store.
    let (results, summary) = run_ss_mutant(ss_index::SS9, |s| s.ss9_metadata_loss = true, false);
    single_failure(&results, &summary, "SS-9", "exact committed pre-state");
}

#[test]
fn mutant_ss12_double_invoke() {
    let (results, summary) = run_ss_mutant(ss_index::SS12, |s| s.double_invoke = true, false);
    single_failure(&results, &summary, "SS-12", "exactly once");
}

#[test]
fn mutant_ss12_retries_mutating_callback() {
    // SS-12 retry mutant: ONLY the concurrent mutating updates' callbacks
    // (edits carrying "kid-ss12-m*") are invoked a second time. The old
    // no-op-only exactly-once count missed retry/re-invocation of mutating
    // callbacks; the per-call counters catch it. The unconditional
    // `double_invoke` mutant above stays valid. Targeted at SS-12 only.
    let (results, summary) =
        run_ss_mutant(ss_index::SS12, |s| s.retry_mutating_update = true, false);
    single_failure(&results, &summary, "SS-12", "re-invoked (retry) 2 times");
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
#[test]
fn mutant_ss10_metadata_loss_on_reopen() {
    // SS-10 metadata-loss mutant (old missed defect): the reopen keeps the
    // same records/IDs present but drops every non-ID metadata field, so the
    // OLD presence-only probe passed. The full `RegistryEntry`/`InviteRecord`
    // equality oracle (including optional fields via Eq) rejects it. Separate
    // fixture (own reopen hook, unique per-call backing paths like the
    // faithful file fixture) so the shared helpers stay untouched; the
    // strict FileState fixture itself is valid before the reopen.
    let dir = temp_state_dir("ss10-mutant-metadata");
    let calls = AtomicUsize::new(0);
    let current = Mutex::new(PathBuf::new());
    let (results, summary) = collect(|report| {
        let (calls, current) = (&calls, &current);
        let mut reopen = || -> Option<Box<dyn ReopenableStateStore>> {
            Some(Box::new(MetadataStrippingReopen {
                path: current.lock().unwrap().clone(),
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
    single_failure(&results, &summary, "SS-10", "metadata loss on reopen");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mutant_ss5_reversed_multikey_view() {
    // SS-5 ordering mutant (old missed defect, the analog of Go's reversed
    // multi-key view): the view order is reversed exactly when it holds the
    // three SS-5 fixture IDs (len > 1, all lane kids). The OLD single-key
    // probe could not observe sorting at all (and the `drop_last_key` mutant
    // alone is not enough for the strengthened ordering oracle); the exact
    // sorted-set assertion (View.keys == the full sorted committed ID slice)
    // rejects it. Targeted at SS-5 only; `drop_last_key` stays as well.
    let (results, summary) = run_ss_mutant(ss_index::SS5, |s| s.ss5_reverse_view = true, false);
    single_failure(&results, &summary, "SS-5", "sorted committed key ID slice");
}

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
    assert_eq!(summary.kit_contract, super::super::KIT_CONTRACT_VERSION);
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
