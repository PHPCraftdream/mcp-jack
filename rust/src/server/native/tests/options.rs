use super::*;

#[test]
fn native_options_default_and_random_source_setter() {
    let options = NativeOptions::default();
    assert!(options.random_bytes.is_none());
    let options = options.with_random_bytes(|n| Ok(vec![7; n]));
    assert!(options.random_bytes.is_some());
}
