use std::path::Path;

use serde_json::Value;

use super::Sandbox;

use crate::commands::documents;
use crate::commands::grammar::{self, Kind, Membership, COMMANDS};
use crate::commands::output::{self, Fail};
use crate::commands::{names_for, run_for, Group};

fn group_name(group: Group) -> &'static str {
    match group {
        Group::Client => "client",
        Group::Admin => "admin",
        Group::Server => "server",
    }
}

/// `None` for a choice that names an unknown group, which `Group` cannot hold.
fn choice(value: &Value) -> Option<Vec<Group>> {
    texts(value)
        .iter()
        .map(|name| {
            [Group::Client, Group::Admin, Group::Server]
                .into_iter()
                .find(|&group| group_name(group) == name)
        })
        .collect()
}

fn fixture() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../spec/fixtures/commands.json"
    );
    let text = std::fs::read_to_string(path).expect("commands.json");
    serde_json::from_str(&text).expect("JSON")
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|item| item.as_str().expect("string").to_owned())
        .collect()
}

#[cfg(windows)]
const PLACEHOLDERS: (&str, &str) = ("C:\\jack\\p", "\\");
#[cfg(not(windows))]
const PLACEHOLDERS: (&str, &str) = ("/jack/p", "/");

#[test]
fn the_command_table_is_the_fixture_table() {
    let fixture = fixture();
    let commands = fixture["commands"].as_array().expect("commands");
    let names: Vec<&str> = commands
        .iter()
        .map(|command| command["name"].as_str().expect("name"))
        .collect();
    assert_eq!(crate::commands::names(), names.as_slice());
    for (spec, command) in COMMANDS.iter().zip(commands) {
        let roles = command.get("role").map(texts).unwrap_or_default();
        assert_eq!(spec.roles(&[]).collect::<Vec<_>>(), roles, "{}", spec.name);
        match spec.membership {
            Membership::Group(group) => {
                assert_eq!(command["group"], group_name(group), "{}", spec.name);
            }
            Membership::Roles(members) => {
                let expected = command["role_groups"].as_object().expect("role_groups");
                assert_eq!(members.len(), expected.len(), "{}", spec.name);
                for &(role, group) in members {
                    assert_eq!(expected[role], group_name(group), "{role}");
                }
            }
        }
        let options = command["options"].as_array().expect("options");
        assert_eq!(spec.options.len(), options.len(), "{}", spec.name);
        for (option, expected) in spec.options.iter().zip(options) {
            assert_eq!(option.name, expected["name"], "{}", spec.name);
            assert_eq!(option.required, expected["required"], "{}", option.name);
            let kind = match option.kind {
                Kind::Path => "path",
                Kind::Text => "text",
                Kind::Name => "name",
                Kind::Boolean => "boolean",
                Kind::Integer { min, max } => {
                    assert_eq!(expected["min"].as_u64(), Some(min), "{}", option.name);
                    assert_eq!(expected["max"].as_u64(), Some(max), "{}", option.name);
                    "integer"
                }
                Kind::Id => "id",
            };
            assert_eq!(kind, expected["kind"], "{} {}", spec.name, option.name);
        }
    }
}

#[test]
fn help_is_the_fixture_help() {
    let fixture = fixture();
    let expected: String = texts(&fixture["help"])
        .iter()
        .map(|line| line.replace("{program}", "host jack") + "\n")
        .collect();
    assert_eq!(output::help("host jack", &[]), expected);
    // A label that looks like the placeholder is inserted as it is.
    assert!(output::help("{program}", &[]).starts_with("{program} keygen"));
}

#[test]
fn every_selection_has_its_names_and_help() {
    let fixture = fixture();
    let selections = fixture["selections"].as_array().expect("selections");
    assert_eq!(selections.len(), 7);
    for selection in selections {
        let id = selection["groups"].to_string();
        let groups = choice(&selection["groups"]).expect("known groups");
        assert_eq!(names_for(&groups), texts(&selection["names"]), "{id}");
        let expected: String = texts(&selection["help"])
            .iter()
            .map(|line| line.replace("{program}", "host jack") + "\n")
            .collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let help = ["help".to_owned()];
        let status = run_for(&groups, &help, "host jack", &mut out, &mut err);
        assert_eq!((status, err.len()), (0, 0), "{id}");
        assert_eq!(String::from_utf8(out).expect("UTF-8"), expected, "{id}");
    }
    assert_eq!(names_for(&[]), crate::commands::names());
}

#[test]
fn group_cases() {
    let fixture = fixture();
    // No parent directory, so an accepted command stops at its first file
    // check, and `usage` shows that a refused one did not get that far.
    let sandbox = Sandbox::new();
    let path = Path::new(&sandbox.path("missing"))
        .join("p")
        .to_str()
        .expect("UTF-8 path")
        .to_owned();
    let cases = fixture["group_cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let id = case["id"].as_str().expect("id");
        let accepted = case["accepted"].as_bool().expect("accepted");
        let Some(groups) = choice(&case["groups"]) else {
            assert!(!accepted, "{id}");
            continue;
        };
        let args: Vec<String> = texts(&case["args"])
            .iter()
            .map(|arg| arg.replace("{P}", &path))
            .collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = run_for(&groups, &args, "jack", &mut out, &mut err);
        let help = matches!(args.as_slice(), [only] if only == "help" || only == "--help");
        let expected: &[u8] = match (accepted, help) {
            (true, true) => b"",
            (true, false) => b"jack: invalid configuration or private storage\n",
            (false, _) => b"jack: invalid command or options; see help\n",
        };
        assert_eq!(err, expected, "{id}");
        assert_eq!(status, u8::from(!expected.is_empty()), "{id}");
        assert_eq!(out.is_empty(), !(accepted && help), "{id}");
    }
}

#[test]
fn diagnostics_are_the_fixture_messages() {
    let fixture = fixture();
    let messages = fixture["messages"].as_object().expect("messages");
    let ours = [
        ("usage", Fail::Usage),
        ("config", Fail::Config),
        ("protocol", Fail::Protocol),
        ("remote", Fail::Remote),
        ("status", Fail::Status(418)),
        ("enroll-401", Fail::EnrollUnauthorized),
    ];
    for (id, fail) in ours {
        let expected = messages[id].as_str().expect("text");
        assert_eq!(
            fail.to_string(),
            expected.replace("{status}", "418"),
            "{id}"
        );
    }
    // `run` cannot be cancelled, so `cancelled` is the only unused message.
    assert_eq!(messages.len(), ours.len() + 1);
    assert!(messages.contains_key("cancelled"));
}

#[test]
fn argument_cases() {
    let fixture = fixture();
    let (path, separator) = PLACEHOLDERS;
    for case in fixture["argument_cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let args: Vec<String> = texts(&case["args"])
            .iter()
            .map(|arg| arg.replace("{P}", path).replace("{S}", separator))
            .collect();
        let accepted = case["accepted"].as_bool().expect("accepted");
        let help = matches!(args.as_slice(), [only] if only == "help" || only == "--help");
        if accepted && !help {
            assert!(grammar::parse(&args, &[]).is_ok(), "{id}");
            continue;
        }
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = crate::commands::run(&args, "jack", &mut out, &mut err);
        if accepted {
            assert_eq!((status, err.len()), (0, 0), "{id}");
        } else {
            assert_eq!(status, 1, "{id}");
            assert!(out.is_empty(), "{id}");
            assert_eq!(err, b"jack: invalid command or options; see help\n", "{id}");
        }
    }
}

#[test]
fn config_cases() {
    let fixture = fixture();
    let (path, separator) = PLACEHOLDERS;
    // The placeholders stand inside JSON strings.
    let escaped = |text: &str| text.replace('\\', "\\\\");
    let cases = fixture["config_cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let id = case["id"].as_str().expect("id");
        let document = case["document"]
            .as_str()
            .expect("document")
            .replace("{P}", &escaped(path))
            .replace("{S}", &escaped(separator));
        let bytes = document.as_bytes();
        let accepted = match case["type"].as_str() {
            Some("client") => documents::client(bytes).is_ok(),
            Some("nonce") => documents::nonce(bytes).is_ok(),
            Some("server-key") => documents::server_key(bytes).is_ok(),
            other => panic!("{id}: unknown type {other:?}"),
        };
        assert_eq!(Some(accepted), case["accepted"].as_bool(), "{id}");
    }
}

#[test]
fn receipts_are_strict() {
    let good = r#"{"version":1,"deployment_id":"d","store_generation":1,"owner_generation":2,"intent_id":"i","operation_id":"AAAAAAAAAAAAAAAAAAAAAA","kid":"k","nonce":"n","signature":"s","request_hash":"h","timestamp":3,"retain_until":4,"high_water":5}"#;
    assert!(documents::receipt(good.as_bytes()).is_ok());
    for (from, to) in [
        (r#""version":1"#, r#""version":1.0"#),
        (r#""timestamp":3"#, r#""timestamp":3e0"#),
        (r#""timestamp":3"#, r#""timestamp":null"#),
        (r#""timestamp":3,"#, ""),
        (r#""kid":"k""#, r#""kid":"k","kid":"k""#),
        (r#""kid":"k""#, r#""kid":"k","extra":1"#),
        (r#""kid":"k""#, r#""kid":"\ud800""#),
        ("AAAAAAAAAAAAAAAAAAAAAA", "AAAA"),
    ] {
        let document = good.replace(from, to);
        assert!(documents::receipt(document.as_bytes()).is_err(), "{to}");
    }
}

#[test]
fn a_server_endpoint_needs_whole_escapes_and_a_numeric_port() {
    for (endpoint, accepted) in [
        ("https://mcp.test/mcp%20x", true),
        ("https://mcp.test:8443/mcp", true),
        ("https://mcp.test:/mcp", true),
        ("http://[::1]:8443/mcp", true),
        ("http://[::1]/mcp", true),
        ("https://mcp.test/%zz", false),
        ("https://mcp.test/%2", false),
        ("https://mcp.test:https/mcp", false),
        ("http://[::1]:x/mcp", false),
    ] {
        assert_eq!(
            crate::commands::documents::server_endpoint_ok(endpoint),
            accepted,
            "{endpoint}"
        );
    }
}
