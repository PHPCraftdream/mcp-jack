//! Help, diagnostics (spec 07 section 8) and the one-line JSON output.

use std::fmt;
use std::io::Write;

use serde_json::Value;

use super::grammar::{self, Group, COMMANDS};

/// Why a command failed. It carries no supplied value, path or SDK error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fail {
    Usage,
    Config,
    Protocol,
    Remote,
    Status(u16),
    EnrollUnauthorized,
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fail::Usage => f.write_str("invalid command or options; see help"),
            Fail::Config => f.write_str("invalid configuration or private storage"),
            Fail::Protocol => f.write_str("unsupported or invalid protocol message"),
            Fail::Remote => f.write_str("remote call failed; no retry performed"),
            Fail::Status(status) => {
                write!(f, "authenticated HTTP {status}; no retry performed")
            }
            Fail::EnrollUnauthorized => f.write_str(
                "enroll rejected with HTTP 401; the invite may be invalid, expired or already used, or the key unknown",
            ),
        }
    }
}

/// The closing lines of the help, each with the commands it is about; it is
/// shown when one of them exists. A line about no command is always shown.
const NOTES: [(&str, &[&str]); 8] = [
    ("Every FILE is an absolute path. TIME is in Unix seconds.", &[]),
    (
        "Commands with --config that reach a server send one signed request and never repeat it. With encryption on, one more request opens the session.",
        REMOTE,
    ),
    (
        "After a failed remote command the result is unknown: look at the server's state before you try again.",
        REMOTE,
    ),
    (
        "invite-create writes the code only to the new private file; after an error the file is kept.",
        &["invite-create"],
    ),
    (
        "key-rotate writes the new key before the request and does not change the config.",
        &["key-rotate"],
    ),
    (
        "nonce-init-unused and server-key-init-unused are only for a store that has never been used.",
        &["nonce-init-unused", "server-key-init-unused"],
    ),
    (
        "nonce-inspect, nonce-reconcile-terminal and server-key-status do not permit a server to start.",
        &["nonce-inspect", "nonce-reconcile-terminal", "server-key-status"],
    ),
    (
        "The server that uses a store must be stopped before a nonce or server-key command.",
        &[
            "nonce-init-unused",
            "nonce-inspect",
            "nonce-reconcile-terminal",
            "server-key-init-unused",
            "server-key-status",
            "server-key-announce",
        ],
    ),
];

/// The commands that reach a server.
const REMOTE: &[&str] = &[
    "enroll",
    "whoami",
    "key-rotate",
    "user-list",
    "user-get",
    "user-create",
    "user-set-admin",
    "user-revoke",
    "invite-create",
    "invite-list",
    "invite-list-used",
    "invite-revoke",
];

pub(super) fn help(program: &str, groups: &[Group]) -> String {
    let mut lines = Vec::new();
    for spec in COMMANDS.iter().filter(|spec| spec.offered(groups)) {
        let roles: Vec<&str> = spec.roles(groups).collect();
        let mut line = format!("{program} {}", spec.name);
        if !roles.is_empty() {
            line.push(' ');
            line.push_str(&roles.join("|"));
        }
        line.push(' ');
        line.push_str(spec.usage);
        lines.push(line);
    }
    lines.push(format!("{program} help"));
    lines.push(String::new());
    let names = grammar::names_for(groups);
    for (note, about) in NOTES {
        if about.is_empty() || about.iter().any(|name| names.contains(name)) {
            lines.push(note.to_owned());
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

pub(super) fn write(stream: &mut dyn Write, text: &str) -> Result<(), Fail> {
    stream
        .write_all(text.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|_| Fail::Config)
}

/// A JSON value as compact text: only `"`, `\` and controls are escaped.
pub(super) fn value(value: impl Into<Value>) -> String {
    canonical(&value.into())
}

/// An object with its members in the given order.
pub(super) fn object(members: &[(&str, String)]) -> String {
    let body: Vec<String> = members
        .iter()
        .map(|(name, text)| format!("{}:{text}", value(*name)))
        .collect();
    format!("{{{}}}", body.join(","))
}

pub(super) fn array(items: &[String]) -> String {
    format!("[{}]", items.join(","))
}

/// Compact JSON with the members of every object sorted by name. It does not
/// depend on how `serde_json::Map` is configured in the dependency graph.
pub(super) fn canonical(input: &Value) -> String {
    match input {
        Value::Object(members) => {
            let mut sorted: Vec<(&String, &Value)> = members.iter().collect();
            sorted.sort_by(|left, right| left.0.cmp(right.0));
            let body: Vec<String> = sorted
                .into_iter()
                .map(|(name, member)| {
                    format!("{}:{}", Value::from(name.as_str()), canonical(member))
                })
                .collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(items) => {
            let body: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", body.join(","))
        }
        scalar => scalar.to_string(),
    }
}
