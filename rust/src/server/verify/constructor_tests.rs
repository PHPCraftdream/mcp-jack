use super::{NativeCall, NativeResult};
use crate::server::state::{MemoryState, RegistryEntry, StateStore};
use serde_json::value::RawValue;
use std::sync::Arc;

#[test]
fn native_call_retains_required_fields_and_starts_with_empty_target() {
    let arguments = Some(RawValue::from_string(r#"{"x":1}"#.into()).unwrap());
    let caller = RegistryEntry::default();
    let state: Arc<dyn StateStore> = Arc::new(MemoryState::new());
    let call = NativeCall::new(
        "jack.test",
        arguments,
        Some(&caller),
        "kid-1",
        11,
        12,
        "aud",
        state,
    );
    assert_eq!(call.tool, "jack.test");
    assert_eq!(call.arguments.as_ref().unwrap().get(), r#"{"x":1}"#);
    assert_eq!(call.caller, Some(&caller));
    assert_eq!(call.kid, "kid-1");
    assert_eq!(call.ts, 11);
    assert_eq!(call.now, 12);
    assert_eq!(call.aud, "aud");
    assert!(call.target.is_empty());
}

#[test]
fn native_result_preserves_structured_payload() {
    let payload = serde_json::json!({"result": [1, true]});
    assert_eq!(NativeResult::new(payload.clone()).structured, payload);
}
