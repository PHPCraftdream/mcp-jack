//! The nonce store and server key rotation store commands.

use serde_json::{json, Value};

use mcp_jack::encoding::encode_b64url;
use mcp_jack::server::durable_admission::{seed_nonce_rows, SeedKind, SeedRow};
use mcp_jack::server::durable_store::{DurableNonceStore, DurableStoreOptions};
use mcp_jack::user_key::ClientSigningKey;

use super::*;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn assert_members(line: &str, members: &[&str]) {
    let mut at = 0;
    for name in members {
        let found = line[at..].find(&format!("\"{name}\":"));
        at += found.unwrap_or_else(|| panic!("{name} out of order in {line}"));
    }
    let value: Value = serde_json::from_str(line).unwrap();
    assert_eq!(value.as_object().unwrap().len(), members.len(), "{line}");
}

#[test]
fn nonce_store_commands() {
    let box_ = Sandbox::new();
    let store = box_.path("nonces");
    let config = box_.write(
        "nonce.json",
        json!({"version":1,"path":store,"deployment_id":"prod","window":30}).to_string(),
    );
    run(&["nonce-inspect", "--config", &config]).fails(CONFIG);
    run(&[
        "nonce-init-unused",
        "--config",
        &config,
        "--confirm-unused-deployment",
        "other",
    ])
    .fails(CONFIG);
    assert!(!box_.exists("nonces"));
    let init = [
        "nonce-init-unused",
        "--config",
        &config,
        "--confirm-unused-deployment",
        "prod",
    ];
    assert_eq!(run(&init).ok(), "");
    run(&init).fails(CONFIG);

    let before = box_.read("nonces");
    let line = run(&["nonce-inspect", "--config", &config]).ok();
    assert_eq!(box_.read("nonces"), before);
    let members = [
        "version",
        "deployment_id",
        "store_id",
        "store_generation",
        "owner_generation",
        "window",
        "high_water",
        "dirty",
        "unsafe",
        "hash",
        "live",
        "intents",
        "tombstones",
    ];
    assert_members(line.trim_end(), &members);
    assert!(line.ends_with("\"live\":[],\"intents\":[],\"tombstones\":[]}\n"));
    assert!(line.contains("\"dirty\":false"));

    // One unresolved intent keeps the store dirty.
    let at = now();
    let options = DurableStoreOptions::new("prod", 30);
    let open = DurableNonceStore::open(store.as_ref(), &options, move || at).unwrap();
    seed_nonce_rows(
        &open,
        &[SeedRow {
            kind: SeedKind::Intent,
            kid: encode_b64url(&[3; 32]),
            nonce: encode_b64url(&[4; 16]),
            signature: encode_b64url(&[5; 64]),
            request_hash: encode_b64url(&[6; 32]),
            operation_id: [7; 16],
            ts: at,
            retain_until: at + 30,
            high_water: at,
        }],
    )
    .unwrap();
    assert!(open.close().is_err());
    drop(open);

    let line = run(&["nonce-inspect", "--config", &config]).ok();
    let report: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(report["dirty"], true);
    let receipt = &report["intents"][0];
    assert_eq!(receipt["operation_id"], encode_b64url(&[7; 16]));
    let start = line.find("\"intents\":[").unwrap() + "\"intents\":[".len();
    let end = line.find("],\"tombstones\"").unwrap();
    assert_members(
        &line[start..end],
        &[
            "version",
            "deployment_id",
            "store_generation",
            "owner_generation",
            "intent_id",
            "operation_id",
            "kid",
            "nonce",
            "signature",
            "request_hash",
            "timestamp",
            "retain_until",
            "high_water",
        ],
    );
    let file = box_.write("receipt.json", &line[start..end]);
    let hash = report["hash"].as_str().unwrap();
    let intent = receipt["intent_id"].as_str().unwrap();
    let reconcile = |hash: &str, intent: &str| {
        run(&[
            "nonce-reconcile-terminal",
            "--config",
            &config,
            "--expected-hash",
            hash,
            "--receipt-file",
            &file,
            "--confirm-no-redelivery",
            intent,
        ])
    };
    reconcile(hash, "another").fails(CONFIG);
    reconcile(&encode_b64url(&[9; 32]), intent).fails(CONFIG);
    assert_eq!(reconcile(hash, intent).ok(), "");
    let after: Value =
        serde_json::from_str(&run(&["nonce-inspect", "--config", &config]).ok()).unwrap();
    assert_eq!(after["tombstones"][0], *receipt);
    assert_eq!(after["intents"], json!([]));
    assert_eq!(after["dirty"], true);
}

#[test]
fn server_key_store_commands() {
    let box_ = Sandbox::new();
    let key = |seed: u8| ClientSigningKey::from_seed(&[seed; 32]).unwrap();
    let (anchor, next) = (key(31), key(32));
    let anchor_seed = box_.write("anchor.seed", [31u8; 32]);
    let next_seed = box_.write("next.seed", [32u8; 32]);
    let store = box_.path("ring");
    let config = |signers: Value| {
        let mut document = json!({
            "version": 1, "store_file": store, "endpoint": "https://mcp.test/mcp",
            "aud": "https://mcp.test/mcp", "window": 30, "anchor_kid": anchor.kid(),
            "anchor_public_key": encode_b64url(&anchor.public_key()),
            "anchor_reference": "anchor",
        });
        if !signers.is_null() {
            document["signers"] = signers;
        }
        document.to_string()
    };
    let signers = json!([
        {"reference": "anchor", "kid": anchor.kid(), "seed_file": anchor_seed},
        {"reference": "next", "kid": next.kid(), "seed_file": next_seed},
    ]);
    let full = box_.write("full.json", config(signers.clone()));
    let bare = box_.write("bare.json", config(Value::Null));
    run(&["server-key-status", "--config", &bare]).fails(CONFIG);
    let init = |endpoint: &str, aud: &str| {
        run(&[
            "server-key-init-unused",
            "--config",
            &bare,
            "--confirm-unused-endpoint",
            endpoint,
            "--confirm-unused-aud",
            aud,
        ])
    };
    init("https://mcp.test/other", "https://mcp.test/mcp").fails(CONFIG);
    init("https://mcp.test/mcp", "other").fails(CONFIG);
    assert!(!box_.exists("ring"));
    assert_eq!(
        init("https://mcp.test/mcp", "https://mcp.test/mcp").ok(),
        ""
    );

    let status_members = [
        "store_id",
        "owner_generation",
        "window",
        "high_water",
        "clock_revision",
        "unsafe",
        "dirty",
        "fenced",
        "state_revision",
        "head_ordinal",
        "head_hash",
        "retained_keys",
        "publication_present",
    ];
    let before = box_.read("ring");
    let line = run(&["server-key-status", "--config", &bare]).ok();
    assert_members(line.trim_end(), &status_members);
    assert!(line.contains("\"publication_present\":false"));
    assert!(line.contains("\"head_hash\":\"-\""));
    assert_eq!(box_.read("ring"), before);

    let announce = |file: &str, reference: &str, kid: &str| {
        run(&[
            "server-key-announce",
            "--config",
            file,
            "--reference",
            reference,
            "--kid",
            kid,
        ])
    };
    announce(&bare, "next", next.kid()).fails(CONFIG);
    announce(&full, "next", anchor.kid()).fails(CONFIG);
    // A seed that does not yield the configured kid.
    let wrong = box_.write(
        "wrong.json",
        config(json!([{"reference": "next", "kid": next.kid(), "seed_file": anchor_seed}])),
    );
    announce(&wrong, "next", next.kid()).fails(CONFIG);
    assert_eq!(box_.read("ring"), before);

    let line = announce(&full, "next", next.kid()).ok();
    assert_members(
        line.trim_end(),
        &[
            "ordinal",
            "hash",
            "published_at",
            "activates_at",
            "state_revision",
            "record",
        ],
    );
    let publication: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(publication["ordinal"], 1);
    assert_eq!(publication["state_revision"], 2);
    assert_eq!(
        publication["activates_at"].as_u64().unwrap(),
        publication["published_at"].as_u64().unwrap() + 172_800
    );
    let report: Value =
        serde_json::from_str(&run(&["server-key-status", "--config", &full]).ok()).unwrap();
    assert_eq!(report["publication_present"], true);
    assert_eq!(report["dirty"], false);
    assert_eq!(report["retained_keys"], 2);
    assert_eq!(report["head_hash"], publication["hash"]);
}
