use super::store_format::{self, Bundle};
use super::*;
use crate::client::{InMemorySigner, Signer};
use std::cell::Cell;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", windows))]
use std::process::Command;
use std::rc::Rc;

thread_local! { static CRASH_ARMED: Cell<bool> = const { Cell::new(false) }; }

pub(in crate::rotation) fn crash_boundary(stage: &str) {
    if CRASH_ARMED.with(Cell::get)
        && std::env::var("JACK_STORE_CRASH_STAGE").as_deref() == Ok(stage)
    {
        std::process::exit(73);
    }
}

pub(in crate::rotation) fn assert_error_code<T>(
    result: Result<T, RotationError>,
    expected: &'static str,
) {
    let Err(error) = result else {
        panic!("expected rotation error code {expected}");
    };
    assert_eq!(error.code, expected);
}

pub(in crate::rotation) struct Sandbox(PathBuf);
impl Sandbox {
    pub(in crate::rotation) fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "jack-rust-store-{}",
            crate::encoding::encode_b64url(&random)
        ));
        #[cfg(unix)]
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        #[cfg(windows)]
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    pub(in crate::rotation) fn file(&self) -> PathBuf {
        self.0.join("trust")
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

pub(in crate::rotation) fn options() -> RotationStoreOptions {
    let signer = InMemorySigner::from_seed(&[31; 32]).unwrap();
    RotationStoreOptions {
        binding: OwnedBinding {
            endpoint: "https://example.test/mcp".into(),
            aud: "store-test".into(),
        },
        window: 30,
        checkpoint: Checkpoint {
            ordinal: 0,
            hash: "-".into(),
            kid: signer.kid().into(),
            public_key: signer.public_key(),
            published_at: 0,
        },
    }
}
pub(in crate::rotation) fn next(previous: &TrustSnapshot, clock: &ClockTuple) -> TrustSnapshot {
    let old = InMemorySigner::from_seed(&[31; 32]).unwrap();
    let new = InMemorySigner::from_seed(&[32; 32]).unwrap();
    let record = create_record(
        Binding {
            endpoint: &previous.binding.endpoint,
            aud: &previous.binding.aud,
        },
        &previous.checkpoint,
        &old,
        &new,
        100,
    )
    .unwrap();
    let mut desired = previous.clone();
    desired.keys[0].known_cutoff = Some(record.activates_at);
    desired.keys.push(TrustKey {
        ordinal: 1,
        kid: record.new_kid.clone(),
        public_key: record.public_key,
        not_before: record.activates_at,
        known_cutoff: None,
    });
    desired.records.push(record.wire);
    desired.head = ResultCursor {
        ordinal: 1,
        hash: record.hash,
    };
    desired.clock = clock.clone();
    desired.revision += 1;
    desired
}
pub(in crate::rotation) fn initialize(path: &Path) {
    RotationTrustStore::initialize_unused(path, options(), || Ok(100)).unwrap();
}
fn decoded_file(path: &Path) -> serde_json::Value {
    let outer: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    serde_json::from_str(outer["payload"].as_str().unwrap()).unwrap()
}

#[test]
fn explicit_creation_noncreating_open_exclusive_owner_and_reopen() {
    let sandbox = Sandbox::new();
    let path = sandbox.file();
    let calls = Cell::new(0);
    // Go parity: durable/trust_store.go:166-215 opens only initialized, matching, clean state.
    assert_error_code(
        RotationTrustStore::open(&path, options(), || {
            calls.set(calls.get() + 1);
            Ok(100)
        }),
        "rotation_state_unavailable",
    );
    assert_eq!(calls.get(), 0);
    assert!(!path.exists());
    assert!(!sandbox.0.join("trust.owner").exists());
    RotationTrustStore::initialize_unused(&path, options(), || {
        let payload = decoded_file(&path);
        assert_eq!(payload["dirty"], true);
        assert!(sandbox.0.join("trust.owner").exists());
        Ok(100)
    })
    .unwrap();
    let original = fs::read(&path).unwrap();
    assert_error_code(
        RotationTrustStore::initialize_unused(&path, options(), || panic!("must not sample")),
        "rotation_state_unavailable",
    );
    assert_eq!(original, fs::read(&path).unwrap());
    let mut wrong = options();
    wrong.window = 29;
    assert_error_code(
        RotationTrustStore::open(&path, wrong, || panic!("wrong profile")),
        "rotation_state_unavailable",
    );
    let mut store = RotationTrustStore::open(&path, options(), || Ok(100)).unwrap();
    assert_error_code(
        RotationTrustStore::open(&path, options(), || panic!("second owner")),
        "rotation_state_unavailable",
    );
    let (snapshot, clock) = store.snapshot().unwrap();
    assert_eq!(clock.high_water, 100);
    assert_eq!(snapshot.revision, 1);
    store.close().unwrap();
    store.close().unwrap();
    assert!(!sandbox.0.join("trust.owner").exists());
    assert_error_code(store.snapshot(), "rotation_state_unavailable");
    let mut reopened = RotationTrustStore::open(&path, options(), || Ok(101)).unwrap();
    assert_eq!(reopened.snapshot().unwrap().1.high_water, 101);
    reopened.close().unwrap();
}

#[test]
fn exact_state_and_independent_guard_cas_positive_and_negative_controls() {
    let sandbox = Sandbox::new();
    let path = sandbox.file();
    initialize(&path);
    let time = Rc::new(Cell::new(100));
    let callback = time.clone();
    let mut store = RotationTrustStore::open(&path, options(), move || Ok(callback.get())).unwrap();
    let (previous, captured) = store.snapshot().unwrap();
    let mut desired = next(&previous, &captured);
    time.set(101);
    let fresh = store.advance_and_check().unwrap();
    assert_eq!(
        store
            .compare_and_swap(&previous, &desired, &captured)
            .unwrap_err()
            .code,
        "rotation_state_changed"
    );
    assert_eq!(store.snapshot().unwrap().0.revision, 1);
    desired.clock = fresh.clone();
    let guard_before = decoded_file(&path)["clock"].clone();
    store.compare_and_swap(&previous, &desired, &fresh).unwrap();
    assert_eq!(decoded_file(&path)["clock"], guard_before);
    assert_eq!(store.snapshot().unwrap().0.revision, 2);
    assert_eq!(
        store
            .compare_and_swap(&previous, &desired, &fresh)
            .unwrap_err()
            .code,
        "rotation_state_changed"
    );
    time.set(102);
    assert_eq!(
        store.check_snapshot_clock(&previous).unwrap_err().code,
        "rotation_state_changed"
    );
    let (committed, guard) = store.snapshot().unwrap();
    assert_eq!(guard.high_water, 102);
    assert_eq!(committed.clock.high_water, 101);
    store.close().unwrap();
}

#[test]
fn rollback_and_invalid_time_latch_without_catchup_or_clean_close() {
    for bad in [99, MAX_TIMESTAMP + 1] {
        let sandbox = Sandbox::new();
        let path = sandbox.file();
        initialize(&path);
        let time = Rc::new(Cell::new(100));
        let callback = time.clone();
        let mut store =
            RotationTrustStore::open(&path, options(), move || Ok(callback.get())).unwrap();
        time.set(bad);
        assert_eq!(
            store.advance_and_check().unwrap_err().code,
            "rotation_clock_unsafe"
        );
        time.set(1000);
        assert_eq!(
            store.advance_and_check().unwrap_err().code,
            "rotation_clock_unsafe"
        );
        let clock: serde_json::Value =
            serde_json::from_str(decoded_file(&path)["clock"].as_str().unwrap()).unwrap();
        assert_eq!(clock["high_water"], 100);
        assert_eq!(clock["unsafe"], true);
        // The close gate refuses unsafe durable state as rotation_state_unavailable (store.rs:264-282).
        // Go parity: durable/trust_operations.go:63-100 latches rollback; durable/trust_store.go:245-293 leaves dirty state.
        assert_error_code(store.close(), "rotation_state_unavailable");
        drop(store);
        // Go parity: durable/trust_store.go:167-215 rejects unsafe/dirty state before handing out an owner.
        assert_error_code(
            RotationTrustStore::open(&path, options(), || panic!("unsafe startup")),
            "rotation_state_unavailable",
        );
    }
}

#[test]
fn callback_errors_panics_and_drop_preserve_startup_gate() {
    let sandbox = Sandbox::new();
    let path = sandbox.file();
    initialize(&path);
    let fail = Rc::new(Cell::new(false));
    let callback = fail.clone();
    let mut store = RotationTrustStore::open(&path, options(), move || {
        if callback.get() {
            panic!("test-only callback panic");
        }
        Ok(100)
    })
    .unwrap();
    fail.set(true);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.raw_clock()))
        .expect_err("raw_clock must propagate the callback panic");
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"test-only callback panic")
    );
    // Rust's begin/close paths return unavailable when still busy/fenced (store.rs:107-117, 264-282).
    // Go parity: durable/trust_store.go:42-51 catches provider panic; close at 245-293 does not clear dirty state.
    assert_error_code(store.close(), "rotation_state_unavailable");
    drop(store);
    assert!(sandbox.0.join("trust.owner").exists());
    assert_error_code(
        RotationTrustStore::open(&path, options(), || panic!("abandoned owner")),
        "rotation_state_unavailable",
    );

    let other = Sandbox::new();
    let path = other.file();
    initialize(&path);
    let fail = Rc::new(Cell::new(false));
    let callback = fail.clone();
    let mut store = RotationTrustStore::open(&path, options(), move || {
        if callback.get() {
            Err(invalid("foreign_detail"))
        } else {
            Ok(100)
        }
    })
    .unwrap();
    fail.set(true);
    assert_eq!(
        store.advance_and_check().unwrap_err().code,
        "rotation_clock_unavailable"
    );
    // Go parity: durable/trust_operations.go:63-85 maps callback/storage failure to unavailable and fences.
    assert_error_code(store.close(), "rotation_state_unavailable");
    assert!(other.0.join("trust.owner").exists());
}

/// Linux-only privacy checks: UID, Unix mode and ancestor ownership, O_NOFOLLOW,
/// hard-link count and FIFO behavior are not Windows guarantees; FIFO setup uses mknodat.
#[cfg(target_os = "linux")]
#[test]
fn filesystem_profile_refuses_symlinks_hardlinks_modes_and_fifo() {
    // private_file.rs:27-98 maps invalid directory/file identity, mode, type, and size to unavailable.
    for kind in ["symlink", "hardlink", "mode", "fifo"] {
        let sandbox = Sandbox::new();
        let path = sandbox.file();
        initialize(&path);
        match kind {
            "symlink" => {
                fs::rename(&path, sandbox.0.join("target")).unwrap();
                symlink("target", &path).unwrap();
            }
            "hardlink" => fs::hard_link(&path, sandbox.0.join("alias")).unwrap(),
            "mode" => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
            "fifo" => {
                fs::remove_file(&path).unwrap();
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    &path,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                    0,
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        assert_error_code(
            RotationTrustStore::open(&path, options(), || panic!("invalid filesystem object")),
            "rotation_state_unavailable",
        );
    }
    let sandbox = Sandbox::new();
    fs::set_permissions(&sandbox.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert_error_code(
        RotationTrustStore::initialize_unused(&sandbox.file(), options(), || {
            panic!("nonprivate parent")
        }),
        "rotation_state_unavailable",
    );
}

#[test]
fn strict_bundle_schema_profile_checksum_and_copied_clock() {
    // Go parity: durable/trust_layout.go:75-119 enforces exact protected rows; spec/candidate/server-key-rotation.md §5 line 106 requires strict fields.
    let options = options();
    let anchor = options.anchor().unwrap();
    let profile = crate::encoding::body_hash(options.encode(&anchor).unwrap().as_bytes());
    let bundle = Bundle::new(
        crate::encoding::encode_b64url(&[1; 16]),
        profile.clone(),
        &anchor,
        &options,
    )
    .unwrap();
    let bytes = bundle.pack().unwrap();
    assert!(store_format::unpack(bytes.clone(), &options, &profile).is_ok());
    for field in [
        "domain",
        "format_version",
        "store_id",
        "profile",
        "owner",
        "dirty",
        "fenced",
        "clock",
        "snapshot",
    ] {
        let seal: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut payload: serde_json::Value =
            serde_json::from_str(seal["payload"].as_str().unwrap()).unwrap();
        payload.as_object_mut().unwrap().remove(field);
        let payload = payload.to_string();
        let changed = serde_json::json!({"checksum":crate::encoding::body_hash(payload.as_bytes()),"payload":payload}).to_string().into_bytes();
        let result = store_format::unpack(changed, &options, &profile);
        let Err(error) = result else {
            panic!("missing required field {field} was accepted");
        };
        assert_eq!(error.code, "rotation_state_unavailable", "{field}");
    }
    let mut corrupted = bytes.clone();
    let index = corrupted.len() / 2;
    corrupted[index] ^= 1;
    assert_error_code(
        store_format::unpack(corrupted, &options, &profile),
        "rotation_state_unavailable",
    );
    assert_error_code(
        store_format::unpack(b"[]".to_vec(), &options, &profile),
        "rotation_state_unavailable",
    );
    assert_error_code(
        store_format::unpack(vec![b' '; MAX_TRUST_SNAPSHOT_BYTES + 1], &options, &profile),
        "rotation_state_unavailable",
    );
    let mut bundle = bundle;
    let mut ahead = anchor;
    ahead.clock.high_water = 1;
    bundle.snapshot = options.encode(&ahead).unwrap();
    assert_error_code(
        store_format::unpack(bundle.pack().unwrap(), &options, &profile),
        "rotation_state_unavailable",
    );
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn crash_child() {
    let Ok(path) = std::env::var("JACK_STORE_CRASH_PATH") else {
        return;
    };
    let kind = std::env::var("JACK_STORE_CRASH_KIND").unwrap();
    let path = Path::new(&path);
    if kind == "initialize" {
        CRASH_ARMED.with(|armed| armed.set(true));
        RotationTrustStore::initialize_unused(path, options(), || Ok(100)).unwrap();
    } else {
        let time = Rc::new(Cell::new(100));
        let callback = time.clone();
        let mut store =
            RotationTrustStore::open(path, options(), move || Ok(callback.get())).unwrap();
        let (previous, clock) = store.snapshot().unwrap();
        CRASH_ARMED.with(|armed| armed.set(true));
        if kind == "clock" {
            time.set(101);
            store.advance_and_check().unwrap();
        } else if kind == "refresh" {
            super::refresh_tests::crash_refresh(&mut store);
        } else {
            store
                .compare_and_swap(&previous, &next(&previous, &clock), &clock)
                .unwrap();
        }
    }
    panic!("crash boundary was not reached");
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn real_child_pre_and_post_rename_unknown_outcomes_preserve_artifacts() {
    for kind in ["initialize", "clock", "trust", "refresh"] {
        for stage in ["before-rename", "after-rename"] {
            let sandbox = Sandbox::new();
            let path = sandbox.file();
            if kind != "initialize" {
                initialize(&path);
            }
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "rotation::trust_store::store_tests::crash_child",
                    "--nocapture",
                ])
                .env("JACK_STORE_CRASH_PATH", &path)
                .env("JACK_STORE_CRASH_KIND", kind)
                .env("JACK_STORE_CRASH_STAGE", stage)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(73),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(sandbox.0.join("trust.owner").exists());
            let payload = decoded_file(&path);
            let snapshot: serde_json::Value =
                serde_json::from_str(payload["snapshot"].as_str().unwrap()).unwrap();
            let clock: serde_json::Value =
                serde_json::from_str(payload["clock"].as_str().unwrap()).unwrap();
            assert_eq!(
                snapshot["trust_revision"],
                if (kind == "trust" || kind == "refresh") && stage == "after-rename" {
                    2
                } else {
                    1
                }
            );
            assert_eq!(
                clock["high_water"],
                if kind == "initialize" && stage == "before-rename" {
                    0
                } else if kind == "clock" && stage == "after-rename" {
                    101
                } else {
                    100
                }
            );
            let temporaries = fs::read_dir(&sandbox.0)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
                .count();
            assert_eq!(temporaries, usize::from(stage == "before-rename"));
            // Go parity: durable/trust_store.go:151-201 rejects invalid filesystem/store identity during open.
            assert_error_code(
                RotationTrustStore::open(&path, options(), || panic!("uncertain startup")),
                "rotation_state_unavailable",
            );
            if payload["dirty"] == true {
                // Only test-owned evidence: we separately prove the dirty gate without the marker.
                fs::rename(
                    sandbox.0.join("trust.owner"),
                    sandbox.0.join("archived-owner-evidence"),
                )
                .unwrap();
                // Go parity: durable/trust_store.go:151-201 rejects invalid filesystem/store identity during open.
                assert_error_code(
                    RotationTrustStore::open(&path, options(), || {
                        panic!("dirty startup before clock")
                    }),
                    "rotation_state_unavailable",
                );
                assert_eq!(decoded_file(&path), payload);
            }
        }
    }
}

#[test]
fn private_file_inclusive_limit_and_exact_byte_conflict() {
    let sandbox = Sandbox::new();
    let path = sandbox.file();
    let bytes = vec![b'x'; MAX_TRUST_SNAPSHOT_BYTES];
    let mut owner = super::private_file::FileOwner::create_unused(&path, &bytes).unwrap();
    assert_eq!(owner.read().unwrap(), bytes);
    assert_eq!(
        owner.replace(b"wrong", b"replacement").unwrap_err().code,
        "rotation_state_changed"
    );
    assert_eq!(owner.read().unwrap(), bytes);
    owner.replace(&bytes, b"replacement").unwrap();
    assert_eq!(owner.read().unwrap(), b"replacement");
    owner.close().unwrap();
    let oversized = sandbox.0.join("oversized");
    assert_error_code(
        super::private_file::FileOwner::create_unused(
            &oversized,
            &vec![0; MAX_TRUST_SNAPSHOT_BYTES + 1],
        ),
        "rotation_state_unavailable",
    );
    assert!(!oversized.exists());
    assert!(!sandbox.0.join("oversized.owner").exists());
}

#[test]
fn protected_bundle_rejects_raw_number_aliases_duplicates_and_wrong_objects() {
    // Go parity: durable/trust_layout.go:47-119 validates guard identity and exact row schema; spec/candidate/server-key-rotation.md §5 line 106 requires strict fields.
    let options = options();
    let anchor = options.anchor().unwrap();
    let profile = crate::encoding::body_hash(options.encode(&anchor).unwrap().as_bytes());
    let bundle = Bundle::new(
        crate::encoding::encode_b64url(&[2; 16]),
        profile.clone(),
        &anchor,
        &options,
    )
    .unwrap();
    let bytes = bundle.pack().unwrap();
    let outer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let payload = outer["payload"].as_str().unwrap();
    let seal = |text: &str| {
        serde_json::json!({
            "payload": text,
            "checksum": crate::encoding::body_hash(text.as_bytes()),
        })
        .to_string()
        .into_bytes()
    };
    assert!(store_format::unpack(seal(payload), &options, &profile).is_ok());
    assert_eq!(payload.matches("\"owner\":1").count(), 1);
    for raw in ["0", "-0", "1.0", "1e0", "9007199254740992", "null", "true"] {
        let changed = payload.replacen("\"owner\":1", &format!("\"owner\":{raw}"), 1);
        assert_error_code(
            store_format::unpack(seal(&changed), &options, &profile),
            "rotation_state_unavailable",
        );
    }
    for extra in [r#""owner":1"#, r#""own\u0065r":1"#, r#""extra":0"#] {
        let mut changed = payload[..payload.len() - 1].to_owned();
        changed.push(',');
        changed.push_str(extra);
        changed.push('}');
        assert_error_code(
            store_format::unpack(seal(&changed), &options, &profile),
            "rotation_state_unavailable",
        );
    }
    assert_error_code(
        store_format::unpack(seal("[]"), &options, &profile),
        "rotation_state_unavailable",
    );
    let mut value: serde_json::Value = serde_json::from_str(payload).unwrap();
    for field in [
        "domain",
        "format_version",
        "store_id",
        "profile",
        "owner",
        "dirty",
        "fenced",
        "clock",
        "snapshot",
    ] {
        let saved = value[field].clone();
        value[field] = serde_json::Value::Null;
        assert_error_code(
            store_format::unpack(seal(&value.to_string()), &options, &profile),
            "rotation_state_unavailable",
        );
        value[field] = saved;
    }
    let clock = &bundle.clock;
    assert!(store_format::read_clock(clock, &options).is_ok());
    for (needle, replacement) in [
        ("\"window\":30", "\"window\":3e1"),
        ("\"high_water\":0", "\"high_water\":-0"),
        ("\"high_water\":0", "\"high_water\":1000000000000"),
        ("\"clock_revision\":0", "\"clock_revision\":0.0"),
        (
            "\"clock_revision\":0",
            "\"clock_revision\":9007199254740992",
        ),
    ] {
        assert_eq!(clock.matches(needle).count(), 1);
        assert_error_code(
            store_format::read_clock(&clock.replacen(needle, replacement, 1), &options),
            "rotation_state_unavailable",
        );
    }
    assert_error_code(
        store_format::read_clock("[]", &options),
        "rotation_state_unavailable",
    );
    let mut clock_value: serde_json::Value = serde_json::from_str(clock).unwrap();
    clock_value["binding"] = serde_json::json!([options.binding.endpoint, options.binding.aud]);
    assert_error_code(
        store_format::read_clock(&clock_value.to_string(), &options),
        "rotation_state_unavailable",
    );
}

// This test depends on Linux dev/inode parent identity enforcement (`rustix` openat/no-follow); Windows cannot prove equivalent directory identity with stable std on this toolchain, and Windows best-effort replacement is tested separately.
#[cfg(target_os = "linux")]
#[test]
fn late_filesystem_identity_loss_cannot_commit_clock_or_clean_owner() {
    for replace_parent in [false, true] {
        let sandbox = Sandbox::new();
        let parent = sandbox.0.join("private");
        fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
        let path = parent.join("trust");
        initialize(&path);
        let armed = Rc::new(Cell::new(false));
        let callback = armed.clone();
        let callback_parent = parent.clone();
        let moved = sandbox.0.join("moved");
        let callback_moved = moved.clone();
        let mut store = RotationTrustStore::open(&path, options(), move || {
            if callback.get() {
                if replace_parent {
                    fs::rename(&callback_parent, &callback_moved).unwrap();
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&callback_parent)
                        .unwrap();
                } else {
                    fs::write(callback_parent.join("trust.owner"), b"foreign owner marker")
                        .unwrap();
                }
                Ok(101)
            } else {
                Ok(100)
            }
        })
        .unwrap();
        let before = fs::read(&path).unwrap();
        armed.set(true);
        assert_eq!(
            store.advance_and_check().unwrap_err().code,
            "rotation_clock_unavailable"
        );
        assert_error_code(store.close(), "rotation_state_unavailable");
        let surviving = if replace_parent {
            moved.join("trust")
        } else {
            path.clone()
        };
        assert_eq!(fs::read(&surviving).unwrap(), before);
        assert!(surviving.with_file_name("trust.owner").exists());
        if replace_parent {
            assert!(!path.exists());
            assert!(!parent.join("trust.owner").exists());
        }
    }
}
