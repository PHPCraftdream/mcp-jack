use super::server_provider::{MAX_ANNOUNCE_RING_KEYS, MAX_RETIRED};
use super::store_tests::{options, Sandbox};
use super::*;
use crate::client::{ClientError, InMemorySigner, Signer};
use crate::ed25519::verify;
use crate::encoding::encode_b64url;
use crate::server::response_keys::{ResponseKeyRequest, ResponseKeys};
use crate::server::verify::TOOL_SERVER_KEY;
use crate::signing::response_signing_string;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

type Hook = Arc<dyn Fn() + Send + Sync>;

/// Signer with a test hook: the hook is called before the actual signature (Go signingHook).
struct HookSigner {
    inner: InMemorySigner,
    on_sign: Option<Hook>,
}

impl Signer for HookSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ClientError> {
        if let Some(on_sign) = &self.on_sign {
            on_sign();
        }
        self.inner.sign(message)
    }
    fn public_key(&self) -> [u8; 32] {
        self.inner.public_key()
    }
    fn kid(&self) -> &str {
        self.inner.kid()
    }
}

/// The next proof is always invalid: create_record refuses before old authorization (Go faultyProof).
/// Callback panics in Rust are deliberately not turned into Err — only an invalid proof is checked here.
struct InvalidProofSigner {
    inner: InMemorySigner,
}

impl Signer for InvalidProofSigner {
    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, ClientError> {
        Ok(vec![0; 64])
    }
    fn public_key(&self) -> [u8; 32] {
        self.inner.public_key()
    }
    fn kid(&self) -> &str {
        self.inner.kid()
    }
}

struct Fixture<C: FnMut() -> Result<u64, RotationError> + Send + 'static> {
    store: Arc<Mutex<RotationServerStore<C>>>,
    now: Arc<AtomicU64>,
    samples: Arc<AtomicU64>,
    keys: Vec<InMemorySigner>,
}

fn server_options() -> RotationServerStoreOptions {
    let base = options();
    RotationServerStoreOptions {
        binding: base.binding,
        window: base.window,
        checkpoint: base.checkpoint,
        anchor_reference: "anchor".into(),
    }
}

/// Go setup: seeds 31/32/33, init at 1000, store with a shared clock; every sample is counted,
/// so the tests require exactly one sample per publication.
fn setup(
    sandbox: &Sandbox,
) -> Fixture<impl FnMut() -> Result<u64, RotationError> + Send + 'static> {
    let keys: Vec<InMemorySigner> = [31u8, 32, 33]
        .iter()
        .map(|seed| InMemorySigner::from_seed(&[*seed; 32]).unwrap())
        .collect();
    let path = sandbox.file();
    RotationServerStore::initialize_unused(&path, server_options(), || Ok(1000)).unwrap();
    let now = Arc::new(AtomicU64::new(1000));
    let samples = Arc::new(AtomicU64::new(0));
    let clock_now = Arc::clone(&now);
    let clock_samples = Arc::clone(&samples);
    let store = RotationServerStore::open(&path, server_options(), move || {
        clock_samples.fetch_add(1, Ordering::SeqCst);
        Ok(clock_now.load(Ordering::SeqCst))
    })
    .unwrap();
    Fixture {
        store: Arc::new(Mutex::new(store)),
        now,
        samples,
        keys,
    }
}

fn lock<C: FnMut() -> Result<u64, RotationError> + Send + 'static>(
    fixture: &Fixture<C>,
) -> MutexGuard<'_, RotationServerStore<C>> {
    fixture
        .store
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn hook(counter: &Arc<AtomicU64>) -> Hook {
    let counter = Arc::clone(counter);
    Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    })
}

fn entry(
    keys: &[InMemorySigner],
    reference: &str,
    index: usize,
    on_sign: Option<Hook>,
) -> RotationServerKey {
    RotationServerKey {
        reference: reference.to_owned(),
        signer: Arc::new(HookSigner {
            inner: keys[index].clone(),
            on_sign,
        }),
    }
}

fn inventory(keys: &[InMemorySigner], hooks: [Option<Hook>; 3]) -> Vec<RotationServerKey> {
    let [anchor, next, tail] = hooks;
    vec![
        entry(keys, "anchor", 0, anchor),
        entry(keys, "next", 1, next),
        entry(keys, "tail", 2, tail),
    ]
}

fn new_provider<C: FnMut() -> Result<u64, RotationError> + Send + 'static>(
    fixture: &Fixture<C>,
    hooks: [Option<Hook>; 3],
) -> RotationServerProvider<C> {
    RotationServerProvider::new(Arc::clone(&fixture.store), inventory(&fixture.keys, hooks))
        .unwrap()
}

fn sign_counts(signs: &[Arc<AtomicU64>]) -> [u64; 3] {
    [
        signs[0].load(Ordering::SeqCst),
        signs[1].load(Ordering::SeqCst),
        signs[2].load(Ordering::SeqCst),
    ]
}

/// Non-key-authority selector: no page, like Go ResponseKeyRequest{}.
fn selector_request() -> ResponseKeyRequest<'static> {
    ResponseKeyRequest {
        status: 404,
        tool: "not-a-key-authority",
        request_signature: "",
        body: b"untrusted selector",
        plaintext: None,
    }
}

/// Go expectIdentity: authorization picks the expected pinned identity by a fresh sample,
/// signs the exact response string, and passes the final gate.
fn expect_identity<C: FnMut() -> Result<u64, RotationError> + Send + 'static>(
    fixture: &Fixture<C>,
    provider: &RotationServerProvider<C>,
    index: usize,
    timestamp: u64,
) {
    let authorization = provider.authorize_response(&selector_request()).unwrap();
    assert_eq!(authorization.timestamp, timestamp);
    assert_eq!(
        authorization.signer.public_key(),
        fixture.keys[index].public_key()
    );
    let message = response_signing_string(
        200,
        "request-signature",
        fixture.keys[index].kid(),
        i64::try_from(timestamp).unwrap(),
        b"exact body",
    );
    let signature = authorization.signer.sign(message.as_bytes()).unwrap();
    assert!(verify(
        &fixture.keys[index].public_key(),
        message.as_bytes(),
        &signature
    ));
    (authorization.final_gate)().unwrap();
    // A repeated Final is structurally impossible: Box<dyn FnOnce> is consumed by the first call.
    (authorization.release)();
}

#[test]
fn overlapping_pending_tail_and_equal_activation_ordinal() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    let provider = new_provider(&f, [None, None, None]);
    let first = provider.announce("next", f.keys[1].kid()).unwrap();
    let second = provider.announce("tail", f.keys[2].kid()).unwrap();
    assert_eq!(first.revision, 2);
    assert_eq!(second.revision, 3);
    assert_eq!(
        first.record.activates_at, second.record.activates_at,
        "fixture must overlap in time"
    );
    assert_eq!(second.record.old_kid, first.record.new_kid);
    // Caller mutation of the inventory after new does not change the provider's pinned identity.
    let mut caller = inventory(&f.keys, [None, None, None]);
    caller[0].reference = "mutated caller inventory".into();
    expect_identity(&f, &provider, 0, 1000);
    f.now.store(first.record.activates_at - 1, Ordering::SeqCst);
    expect_identity(&f, &provider, 0, first.record.activates_at - 1);
    // Equal activation is eligible; the anchor with a cutoff at the same point is retired strictly.
    f.now.store(first.record.activates_at, Ordering::SeqCst);
    expect_identity(&f, &provider, 2, first.record.activates_at);
}

#[test]
fn missing_pending_or_current_signer_never_falls_back() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    let provider = new_provider(&f, [None, None, None]);
    let first = provider.announce("next", f.keys[1].kid()).unwrap();
    // Before activation a pending handle is required.
    assert!(matches!(
        RotationServerProvider::new(
            Arc::clone(&f.store),
            vec![entry(&f.keys, "anchor", 0, None)]
        ),
        Err(RotationError {
            code: "rotation_state_unavailable"
        })
    ));
    f.now.store(first.record.activates_at, Ordering::SeqCst);
    // After activation, absence of the current signer does not fall back to the retired anchor.
    assert!(matches!(
        RotationServerProvider::new(
            Arc::clone(&f.store),
            vec![entry(&f.keys, "anchor", 0, None)]
        ),
        Err(RotationError {
            code: "rotation_state_unavailable"
        })
    ));
    // The retired anchor handle is optional.
    let provider =
        RotationServerProvider::new(Arc::clone(&f.store), vec![entry(&f.keys, "next", 1, None)])
            .unwrap();
    expect_identity(&f, &provider, 1, first.record.activates_at);
}

#[test]
fn final_gate_cutoff_freshness_rollback_publication_and_release() {
    for scenario in ["cutoff", "freshness", "rollback", "publication", "released"] {
        let sandbox = Sandbox::new();
        let f = setup(&sandbox);
        let provider = new_provider(&f, [None, None, None]);
        let first = provider.announce("next", f.keys[1].kid()).unwrap();
        if scenario == "cutoff" {
            f.now.store(first.record.activates_at - 1, Ordering::SeqCst);
        }
        let authorization = provider.authorize_response(&selector_request()).unwrap();
        match scenario {
            "cutoff" => f.now.store(first.record.activates_at, Ordering::SeqCst),
            "freshness" => f.now.store(1031, Ordering::SeqCst),
            "rollback" => f.now.store(999, Ordering::SeqCst),
            "publication" => {
                provider.announce("tail", f.keys[2].kid()).unwrap();
            }
            _ => (authorization.release)(),
        }
        let error = (authorization.final_gate)().unwrap_err();
        assert_eq!(error.code, "rotation_state_unavailable", "{scenario}");
    }
}

#[test]
fn freshness_equality_and_release_idempotence() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    let provider = new_provider(&f, [None, None, None]);
    let authorization = provider.authorize_response(&selector_request()).unwrap();
    f.now.store(1030, Ordering::SeqCst);
    (authorization.final_gate)().expect("inclusive window equality must pass");
    (authorization.release)();
    // A repeated Release is structurally impossible: Box<dyn FnOnce> is consumed by the first call;
    // the lease also fails on drop without a call, so no leaked lease is created.
    {
        let mut store = lock(&f);
        store
            .close()
            .expect("lease must be released before clean close");
    }
    assert!(matches!(
        provider.authorize_response(&selector_request()),
        Err(RotationError {
            code: "rotation_state_unavailable"
        })
    ));
}

#[test]
fn announce_single_fixed_sample_and_refusals() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    let signs: Vec<Arc<AtomicU64>> = (0..3).map(|_| Arc::new(AtomicU64::new(0))).collect();
    let hooks = [
        Some(hook(&signs[0])),
        Some(hook(&signs[1])),
        Some(hook(&signs[2])),
    ];
    let provider = new_provider(&f, hooks);
    f.samples.store(0, Ordering::SeqCst);
    let first = provider.announce("next", f.keys[1].kid()).unwrap();
    assert_eq!(first.record.published_at, 1000);
    assert_eq!(first.revision, 2);
    assert_eq!(f.samples.load(Ordering::SeqCst), 1, "P is one fixed sample");
    let second = provider.announce("tail", f.keys[2].kid()).unwrap();
    assert_eq!(second.record.published_at, 1000);
    assert_eq!(second.revision, 3);
    assert_eq!(second.record.old_kid, first.record.new_kid);
    assert_eq!(f.samples.load(Ordering::SeqCst), 2);
    assert_eq!(sign_counts(&signs), [1, 2, 1]);
    // A retained kid refuses before the clock sample and before any callback.
    assert!(matches!(
        provider.announce("next", &first.record.new_kid),
        Err(RotationError {
            code: "rotation_state_unavailable"
        })
    ));
    assert_eq!(f.samples.load(Ordering::SeqCst), 2);
    assert_eq!(sign_counts(&signs), [1, 2, 1]);
    // Unknown inventory entry refuses before the store.
    assert!(matches!(
        provider.announce("unknown", &first.record.new_kid),
        Err(RotationError {
            code: "rotation_state_unavailable"
        })
    ));
    assert_eq!(f.samples.load(Ordering::SeqCst), 2);
    assert_eq!(sign_counts(&signs), [1, 2, 1]);
    let mut store = lock(&f);
    let (snapshot, _) = store.snapshot().unwrap();
    assert_eq!(snapshot.public.revision, 3);
    assert_eq!(
        snapshot.public.records,
        [first.record.wire, second.record.wire]
    );
    store.close().unwrap();
}

#[test]
fn announce_delayed_proof_does_not_resample_or_move_p() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    let delayed = Arc::clone(&f.now);
    let hooks = [
        None,
        Some(Arc::new(move || delayed.store(1100, Ordering::SeqCst)) as Hook),
        None,
    ];
    let provider = new_provider(&f, hooks);
    f.samples.store(0, Ordering::SeqCst);
    let publication = provider.announce("next", f.keys[1].kid()).unwrap();
    assert_eq!(publication.record.published_at, 1000);
    assert_eq!(publication.record.activates_at, 1000 + GRACE_SECONDS);
    assert_eq!(
        f.samples.load(Ordering::SeqCst),
        1,
        "delayed proof must not resample"
    );
}

#[test]
fn announce_concurrent_clock_conflict_does_not_retry_or_publish() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    let proofs = Arc::new(AtomicU64::new(0));
    let authorizations = Arc::new(AtomicU64::new(0));
    let hook_store = Arc::clone(&f.store);
    let conflict_now = Arc::clone(&f.now);
    let proof_count = Arc::clone(&proofs);
    let hooks = [
        Some(hook(&authorizations)),
        Some(Arc::new(move || {
            proof_count.fetch_add(1, Ordering::SeqCst);
            conflict_now.store(1001, Ordering::SeqCst);
            // Possible only because announce does not hold the store lock during callbacks.
            let mut store = hook_store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store.advance_and_check().unwrap();
        }) as Hook),
        None,
    ];
    let provider = new_provider(&f, hooks);
    let error = provider
        .announce("next", f.keys[1].kid())
        .err()
        .expect("announce must be refused");
    assert_eq!(error.code, "rotation_state_changed");
    assert_eq!(proofs.load(Ordering::SeqCst), 1);
    assert_eq!(authorizations.load(Ordering::SeqCst), 1, "no retry");
    let mut store = lock(&f);
    let (snapshot, _) = store.snapshot().unwrap();
    assert_eq!(snapshot.public.revision, 1);
    assert_eq!(
        snapshot.public.records.len(),
        0,
        "conflict must not publish"
    );
}

#[test]
fn announce_invalid_proof_never_invokes_old_authorization() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    let old_signs = Arc::new(AtomicU64::new(0));
    let mut mixed = inventory(&f.keys, [Some(hook(&old_signs)), None, None]);
    mixed[1] = RotationServerKey {
        reference: "next".into(),
        signer: Arc::new(InvalidProofSigner {
            inner: f.keys[1].clone(),
        }),
    };
    let provider = RotationServerProvider::new(Arc::clone(&f.store), mixed).unwrap();
    let error = provider
        .announce("next", f.keys[1].kid())
        .err()
        .expect("announce must be refused");
    assert_eq!(error.code, "rotation_state_unavailable");
    assert_eq!(old_signs.load(Ordering::SeqCst), 0, "old signer stays idle");
    let mut store = lock(&f);
    let (snapshot, _) = store.snapshot().unwrap();
    assert_eq!(snapshot.public.revision, 1);
    assert_eq!(snapshot.public.records.len(), 0);
    store.close().expect("failed proof must release the lease");
}

#[test]
fn constructor_inventory_validation() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    assert!(matches!(
        RotationServerProvider::new(Arc::clone(&f.store), Vec::new()),
        Err(RotationError {
            code: "rotation_state_unavailable"
        })
    ));
    // 1154 entries: the length check fires before identity work; clones of one signer are cheap.
    let shared = Arc::new(f.keys[0].clone());
    let oversized: Vec<RotationServerKey> = (0..=MAX_RETAINED_KEYS)
        .map(|index| RotationServerKey {
            reference: format!("key-{index}"),
            signer: shared.clone(),
        })
        .collect();
    assert_eq!(oversized.len(), MAX_RETAINED_KEYS + 1);
    assert!(matches!(
        RotationServerProvider::new(Arc::clone(&f.store), oversized),
        Err(RotationError {
            code: "rotation_state_unavailable"
        })
    ));
    for reference in [String::new(), "x".repeat(MAX_SIGNER_REFERENCE_BYTES + 1)] {
        assert!(matches!(
            RotationServerProvider::new(
                Arc::clone(&f.store),
                vec![RotationServerKey {
                    reference,
                    signer: Arc::new(f.keys[0].clone()),
                }]
            ),
            Err(RotationError {
                code: "rotation_state_unavailable"
            })
        ));
    }
    let duplicate = vec![
        RotationServerKey {
            reference: "anchor".into(),
            signer: Arc::new(f.keys[0].clone()),
        },
        RotationServerKey {
            reference: "anchor".into(),
            signer: Arc::new(f.keys[0].clone()),
        },
    ];
    assert!(matches!(
        RotationServerProvider::new(Arc::clone(&f.store), duplicate),
        Err(RotationError {
            code: "rotation_state_unavailable"
        })
    ));
}

/// A ring that after announcement cannot be served: all keys except the newest
/// eventually retire, and serving refuses above MAX_RETIRED retired — so the ring cannot
/// grow beyond MAX_ANNOUNCE_RING_KEYS. Instead of building a real 1025-key ring
/// (the quadratic chain check is beyond what CI can afford), the test lowers the announce limit via
/// the test-only setter and checks the same refusal on 5 keys.
#[test]
fn announce_refuses_ring_that_would_exceed_servable_keys() {
    // The production ratio asserted for the setter: the test limit does not diverge from prod.
    assert_eq!(MAX_ANNOUNCE_RING_KEYS, MAX_RETIRED + 1);
    let sandbox = Sandbox::new();
    // 5 signer keys: 1 initial (anchor checkpoint key from options(), seed 31) + 4 inventory handles.
    let mut keys: Vec<InMemorySigner> = vec![InMemorySigner::from_seed(&[31; 32]).unwrap()];
    keys.extend((1..5usize).map(|index| {
        let mut seed = [0u8; 32];
        seed[0] = (index + 1) as u8;
        InMemorySigner::from_seed(&seed).unwrap()
    }));
    let path = sandbox.file();
    RotationServerStore::initialize_unused(&path, server_options(), || Ok(1000)).unwrap();
    let now = Arc::new(AtomicU64::new(1000));
    let samples = Arc::new(AtomicU64::new(0));
    let clock_now = Arc::clone(&now);
    let clock_samples = Arc::clone(&samples);
    let store = Arc::new(Mutex::new(
        RotationServerStore::open(&path, server_options(), move || {
            clock_samples.fetch_add(1, Ordering::SeqCst);
            Ok(clock_now.load(Ordering::SeqCst))
        })
        .unwrap(),
    ));
    // One reference for all handles is allowed: identity is (reference, kid), the kids differ.
    let inventory: Vec<RotationServerKey> = keys
        .iter()
        .map(|signer| RotationServerKey {
            reference: "anchor".into(),
            signer: Arc::new(signer.clone()),
        })
        .collect();
    assert_eq!(inventory.len(), 5);
    assert!(inventory.len() <= MAX_RETAINED_KEYS, "inventory must load");
    let mut provider = RotationServerProvider::new(Arc::clone(&store), inventory).unwrap();
    provider.set_announce_ring_keys_for_tests(4);
    // The clock stands at 1000: predecessor cutoffs (117800+) are far ahead, retired = 0,
    // pending grows at most to 3 — the refusal below comes exclusively from the new limit.
    for (step, key) in keys.iter().enumerate().take(4).skip(1) {
        let publication = provider.announce("anchor", key.kid()).unwrap();
        assert_eq!(publication.revision, step as u64 + 1);
    }
    let before = {
        let mut store_guard = store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (snapshot, _) = store_guard.snapshot().unwrap();
        assert_eq!(snapshot.public.keys.len(), 4);
        snapshot
    };
    // With 4 keys in the ring one more announce refuses: the ring would become 5 > the test limit of 4.
    // Without the refusal select_pinned would pass: retired = 0, pending = 3 < MAX_PENDING.
    let error = provider
        .announce("anchor", keys[4].kid())
        .err()
        .expect("announce must be refused");
    assert_eq!(error.code, "rotation_state_unavailable");
    let mut store_guard = store
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (after, _) = store_guard.snapshot().unwrap();
    // The refusal mutates nothing: the same state byte-for-byte.
    assert_eq!(after.format_version, before.format_version);
    assert_eq!(after.public.records, before.public.records);
    assert_eq!(after.public.keys, before.public.keys);
    assert_eq!(after.public.revision, before.public.revision);
    assert_eq!(after.public.head.ordinal, before.public.head.ordinal);
    assert_eq!(after.public.head.hash, before.public.head.hash);
    assert_eq!(
        after.public.checkpoint.ordinal,
        before.public.checkpoint.ordinal
    );
    assert_eq!(after.signer_references, before.signer_references);
    store_guard
        .close()
        .expect("refused announce must release the lease");
}

/// The cutoff an open stream asks for before every frame: a late successor is seen, the store is
/// not read again, and an unusable store is an error and never "no successor".
#[test]
fn successor_activation_follows_the_ring_and_the_store_state() {
    for closing in [true, false] {
        let sandbox = Sandbox::new();
        let f = setup(&sandbox);
        let provider = new_provider(&f, [None, None, None]);
        let kid = f.keys[0].kid().to_owned();
        assert_eq!(provider.successor_activation(&kid).unwrap(), None);
        let first = provider.announce("next", f.keys[1].kid()).unwrap();
        let known = Some(i64::try_from(first.record.activates_at).unwrap());
        assert_eq!(provider.successor_activation(&kid).unwrap(), known);

        // Any store operation would fence a busy store.
        lock(&f).busy = true;
        assert_eq!(provider.successor_activation(&kid).unwrap(), known);
        lock(&f).busy = false;

        let authorization = provider.authorize_response(&selector_request()).unwrap();
        if closing {
            lock(&f).close().expect_err("a lease holds the store open");
        } else {
            lock(&f).fence();
        }
        assert_eq!(
            provider.successor_activation(&kid).unwrap_err().code,
            "rotation_state_unavailable"
        );
        (authorization.release)();
    }
}

#[test]
fn the_page_check_reads_the_plaintext_of_an_encrypted_answer() {
    let sandbox = Sandbox::new();
    let f = setup(&sandbox);
    let provider = new_provider(&f, [None, None, None]);
    let record = provider.announce("next", f.keys[1].kid()).unwrap().record;
    let payload = serde_json::json!({
        "current": {
            "kid": f.keys[0].kid(),
            "public_key": encode_b64url(&f.keys[0].public_key()),
        },
        "records": [record.wire],
        "head": { "ordinal": record.ordinal, "hash": record.hash },
        "complete": true,
    });
    let page = serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": payload.to_string()}],
        "structuredContent": payload,
        "isError": false,
    }})
    .to_string()
    .into_bytes();
    // Stands for the envelope: not a page, and above the page limit.
    let sealed = vec![b'J'; MAX_RESULT_BODY_BYTES + 100];
    let authorized = |body: &[u8], plaintext: Option<&[u8]>| {
        let request = ResponseKeyRequest {
            status: 200,
            tool: TOOL_SERVER_KEY,
            request_signature: "request-signature",
            body,
            plaintext,
        };
        provider
            .authorize_response(&request)
            .map(|authorization| (authorization.release)())
            .is_ok()
    };
    let padded = |size: usize| {
        let mut plain = page.clone();
        plain.resize(size, b' ');
        plain
    };
    assert!(authorized(&sealed, Some(&padded(MAX_RESULT_BODY_BYTES))));
    assert!(!authorized(
        &sealed,
        Some(&padded(MAX_RESULT_BODY_BYTES + 1))
    ));
    assert!(authorized(&page, None));
    assert!(!authorized(&sealed, None));
}
