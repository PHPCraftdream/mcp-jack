//! Help, diagnostics (spec 07 section 8) and the one-line JSON output.

use std::fmt;
use std::io::Write;

use serde_json::Value;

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

const HELP: [&str; 30] = [
    "{program} keygen server|user --secret FILE --public FILE",
    "{program} bootstrap --state FILE --invite-file FILE",
    "{program} enroll --config FILE --invite-file FILE --name NAME",
    "{program} whoami --config FILE",
    "{program} key-rotate --config FILE --new-key-file FILE",
    "{program} user-list --config FILE",
    "{program} user-get --config FILE --kid KID",
    "{program} user-create --config FILE --public FILE --name NAME --admin true|false [--not-before TIME] [--not-after TIME]",
    "{program} user-set-admin --config FILE --kid KID --admin true|false",
    "{program} user-revoke --config FILE --kid KID",
    "{program} invite-create --config FILE --invite-file FILE --admin true|false [--ttl-seconds N] [--key-ttl-seconds N]",
    "{program} invite-list --config FILE",
    "{program} invite-list-used --config FILE",
    "{program} invite-revoke --config FILE --invite-id INVITE_ID",
    "{program} nonce-init-unused --config FILE --confirm-unused-deployment DEPLOYMENT_ID",
    "{program} nonce-inspect --config FILE",
    "{program} nonce-reconcile-terminal --config FILE --expected-hash HASH --receipt-file FILE --confirm-no-redelivery INTENT_ID",
    "{program} server-key-init-unused --config FILE --confirm-unused-endpoint URL --confirm-unused-aud AUD",
    "{program} server-key-status --config FILE",
    "{program} server-key-announce --config FILE --reference REFERENCE --kid KID",
    "{program} help",
    "",
    "Every FILE is an absolute path. TIME is in Unix seconds.",
    "Commands with --config that reach a server send one signed request and never repeat it.",
    "After a failed remote command the result is unknown: look at the server's state before you try again.",
    "invite-create writes the code only to the new private file; after an error the file is kept.",
    "key-rotate writes the new key before the request and does not change the config.",
    "nonce-init-unused and server-key-init-unused are only for a store that has never been used.",
    "nonce-inspect, nonce-reconcile-terminal and server-key-status do not permit a server to start.",
    "The server that uses a store must be stopped before a nonce or server-key command.",
];

pub(super) fn help(program: &str) -> String {
    let mut text = String::new();
    for line in HELP {
        // Only the leading label is a placeholder, and the label is not re-scanned.
        match line.strip_prefix("{program}") {
            Some(rest) => {
                text.push_str(program);
                text.push_str(rest);
            }
            None => text.push_str(line),
        }
        text.push('\n');
    }
    text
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
