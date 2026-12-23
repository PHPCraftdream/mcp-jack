//! The Rust blocks of the README are the files of `examples/`, which the compiler checks.

#[test]
fn readme_rust_blocks_are_the_example_files() {
    let readme = include_str!("../README.md").replace("\r\n", "\n");
    let examples = [
        include_str!("../examples/server.rs"),
        include_str!("../examples/client.rs"),
        include_str!("../examples/streams.rs"),
        include_str!("../examples/webhooks.rs"),
        include_str!("../examples/admin.rs"),
    ]
    .map(|example| example.replace("\r\n", "\n"));
    let blocks: Vec<&str> = readme
        .split("\n```rust\n")
        .skip(1)
        .map(|rest| rest.split_once("\n```\n").expect("closed block").0)
        .collect();
    // Also catches `rust,ignore` and other unchecked variants.
    assert_eq!(readme.matches("```rust").count(), examples.len());
    assert_eq!(blocks.len(), examples.len());
    for (block, example) in blocks.iter().zip(&examples) {
        assert_eq!(*block, example.trim_end());
    }
}
