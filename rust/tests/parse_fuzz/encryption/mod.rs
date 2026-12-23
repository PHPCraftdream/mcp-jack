//! The `enc1` plaintext and envelope parsers over mutations of the shared
//! vectors: no panic, and no forged envelope or frame is ever accepted.

use mcp_jack::encoding::decode_b64url;
use mcp_jack::encryption::fuzz_hooks::{decode_plaintext, open_envelope};
use serde_json::Value;

const VECTORS: &str =
    include_str!("../../../../spec/fixtures/candidate/session-encryption-vectors.json");

fn decoded(value: &Value) -> Vec<u8> {
    decode_b64url(value.as_str().expect("base64url")).expect("canonical")
}

#[test]
fn plaintext_mutations() {
    let vectors: Value = serde_json::from_str(VECTORS).expect("vectors");
    let cases = vectors["plaintext"].as_array().expect("cases");
    let corpus: Vec<Vec<u8>> = cases.iter().map(|c| decoded(&c["plaintext"])).collect();
    // The corpus reaches both verdicts, so the mutations start past the guards.
    assert!(corpus.iter().any(|c| decode_plaintext(c, false).is_some()));
    assert!(corpus.iter().any(|c| decode_plaintext(c, true).is_none()));
    let corpus: Vec<&[u8]> = corpus.iter().map(Vec::as_slice).collect();
    crate::common::assert_mutations(6, &corpus, |bytes| {
        let request = decode_plaintext(bytes, false);
        let response = decode_plaintext(bytes, true);
        for (_, body) in request.iter().chain(&response) {
            assert!(body + 4 <= bytes.len());
        }
        // A request's names are a subset of a response's.
        if request.is_some() {
            assert_eq!(request, response);
        }
    });
}

#[test]
fn envelope_and_frame_mutations() {
    let vectors: Value = serde_json::from_str(VECTORS).expect("vectors");
    let mut corpus = Vec::new();
    for family in ["request", "response"] {
        for case in vectors[family]["open"].as_array().expect("cases") {
            corpus.push(decoded(&case["envelope"]));
        }
    }
    for case in vectors["stream"]["seal"].as_array().expect("frames") {
        corpus.push(case["wire"].as_str().expect("wire").as_bytes().to_vec());
    }
    let corpus: Vec<&[u8]> = corpus.iter().map(Vec::as_slice).collect();
    // The fuzz key is not the vectors' key: whatever opens was forged.
    crate::common::assert_mutations(6, &corpus, |bytes| assert!(!open_envelope(bytes)));
}
