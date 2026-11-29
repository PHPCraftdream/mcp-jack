use super::HttpResponse;

#[test]
fn constructor_preserves_fields_and_header_helpers() {
    let response = HttpResponse::new(
        201,
        vec![
            ("Content-Type".into(), "application/json".into()),
            ("X-Test".into(), "one".into()),
            ("x-test".into(), "two".into()),
        ],
        vec![1, 2, 3],
    );
    assert_eq!(response.status, 201);
    assert_eq!(response.body, vec![1, 2, 3]);
    assert_eq!(response.header("CONTENT-TYPE"), Some("application/json"));
    assert_eq!(response.header_values("X-TEST"), vec!["one", "two"]);
}
