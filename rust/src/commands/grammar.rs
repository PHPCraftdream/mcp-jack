//! The argument grammar of spec 07 section 2 and the command table of section 3.

use super::files::path_ok;
use super::output::Fail;
use crate::encoding::decode_b64url_fixed;
use crate::syntax::valid_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Path,
    Text,
    Name,
    Boolean,
    Integer { min: u64, max: u64 },
    Id,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Opt {
    pub(super) name: &'static str,
    pub(super) kind: Kind,
    pub(super) required: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Spec {
    pub(super) name: &'static str,
    pub(super) roles: &'static [&'static str],
    pub(super) options: &'static [Opt],
}

const fn req(name: &'static str, kind: Kind) -> Opt {
    Opt {
        name,
        kind,
        required: true,
    }
}

const fn optional(name: &'static str, min: u64, max: u64) -> Opt {
    Opt {
        name,
        kind: Kind::Integer { min, max },
        required: false,
    }
}

const fn command(name: &'static str, options: &'static [Opt]) -> Spec {
    Spec {
        name,
        roles: &[],
        options,
    }
}

const MAX_TIME: u64 = 999_999_999_999;
const CONFIG: Opt = req("config", Kind::Path);
const KID: Opt = req("kid", Kind::Id);
const ADMIN: Opt = req("admin", Kind::Boolean);
const INVITE_FILE: Opt = req("invite-file", Kind::Path);

pub(super) const COMMANDS: [Spec; 20] = [
    Spec {
        name: "keygen",
        roles: &["server", "user"],
        options: &[req("secret", Kind::Path), req("public", Kind::Path)],
    },
    command("bootstrap", &[req("state", Kind::Path), INVITE_FILE]),
    command("enroll", &[CONFIG, INVITE_FILE, req("name", Kind::Name)]),
    command("whoami", &[CONFIG]),
    command("key-rotate", &[CONFIG, req("new-key-file", Kind::Path)]),
    command("user-list", &[CONFIG]),
    command("user-get", &[CONFIG, KID]),
    command(
        "user-create",
        &[
            CONFIG,
            req("public", Kind::Path),
            req("name", Kind::Name),
            ADMIN,
            optional("not-before", 0, MAX_TIME),
            optional("not-after", 0, MAX_TIME),
        ],
    ),
    command("user-set-admin", &[CONFIG, KID, ADMIN]),
    command("user-revoke", &[CONFIG, KID]),
    command(
        "invite-create",
        &[
            CONFIG,
            INVITE_FILE,
            ADMIN,
            optional("ttl-seconds", 1, 604_800),
            optional("key-ttl-seconds", 1, 31_536_000),
        ],
    ),
    command("invite-list", &[CONFIG]),
    command("invite-list-used", &[CONFIG]),
    command("invite-revoke", &[CONFIG, req("invite-id", Kind::Id)]),
    command(
        "nonce-init-unused",
        &[CONFIG, req("confirm-unused-deployment", Kind::Text)],
    ),
    command("nonce-inspect", &[CONFIG]),
    command(
        "nonce-reconcile-terminal",
        &[
            CONFIG,
            req("expected-hash", Kind::Id),
            req("receipt-file", Kind::Path),
            req("confirm-no-redelivery", Kind::Text),
        ],
    ),
    command(
        "server-key-init-unused",
        &[
            CONFIG,
            req("confirm-unused-endpoint", Kind::Text),
            req("confirm-unused-aud", Kind::Text),
        ],
    ),
    command("server-key-status", &[CONFIG]),
    command(
        "server-key-announce",
        &[CONFIG, req("reference", Kind::Text), KID],
    ),
];

pub(super) const NAMES: [&str; COMMANDS.len()] = {
    let mut names = [""; COMMANDS.len()];
    let mut index = 0;
    while index < COMMANDS.len() {
        names[index] = COMMANDS[index].name;
        index += 1;
    }
    names
};

/// A command line that satisfies the grammar.
#[derive(Debug)]
pub(super) struct Invocation<'a> {
    pub(super) name: &'static str,
    pub(super) role: Option<&'static str>,
    values: Vec<(&'static str, &'a str)>,
}

impl<'a> Invocation<'a> {
    pub(super) fn optional(&self, name: &str) -> Option<&'a str> {
        self.values
            .iter()
            .find(|(option, _)| *option == name)
            .map(|(_, value)| *value)
    }

    /// A required option; the parser has already seen to its presence.
    pub(super) fn value(&self, name: &str) -> Result<&'a str, Fail> {
        self.optional(name).ok_or(Fail::Usage)
    }

    pub(super) fn integer(&self, name: &str) -> Result<Option<u64>, Fail> {
        self.optional(name)
            .map(|text| text.parse().map_err(|_| Fail::Usage))
            .transpose()
    }
}

pub(super) fn parse(args: &[String]) -> Result<Invocation<'_>, Fail> {
    let (first, mut rest) = args.split_first().ok_or(Fail::Usage)?;
    let spec = COMMANDS
        .iter()
        .find(|spec| spec.name == first)
        .ok_or(Fail::Usage)?;
    let mut role = None;
    if !spec.roles.is_empty() {
        let (word, after) = rest.split_first().ok_or(Fail::Usage)?;
        role = spec.roles.iter().copied().find(|role| role == word);
        if role.is_none() {
            return Err(Fail::Usage);
        }
        rest = after;
    }
    let mut values: Vec<(&'static str, &str)> = Vec::new();
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        let name = word.strip_prefix("--").ok_or(Fail::Usage)?;
        let option = spec
            .options
            .iter()
            .find(|option| option.name == name)
            .ok_or(Fail::Usage)?;
        let value = words.next().ok_or(Fail::Usage)?;
        if values.iter().any(|(seen, _)| *seen == option.name) || !accepts(option.kind, value) {
            return Err(Fail::Usage);
        }
        values.push((option.name, value));
    }
    if spec
        .options
        .iter()
        .any(|option| option.required && values.iter().all(|(seen, _)| *seen != option.name))
    {
        return Err(Fail::Usage);
    }
    let call = Invocation {
        name: spec.name,
        role,
        values,
    };
    if let (Some(before), Some(after)) = (call.integer("not-before")?, call.integer("not-after")?) {
        if before >= after {
            return Err(Fail::Usage);
        }
    }
    Ok(call)
}

fn accepts(kind: Kind, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    match kind {
        Kind::Path => path_ok(value),
        Kind::Text => true,
        Kind::Name => valid_name(value),
        Kind::Boolean => value == "true" || value == "false",
        Kind::Integer { min, max } => {
            value.bytes().all(|byte| byte.is_ascii_digit())
                && (value == "0" || !value.starts_with('0'))
                && value
                    .parse::<u64>()
                    .is_ok_and(|number| (min..=max).contains(&number))
        }
        Kind::Id => decode_b64url_fixed(value, 32).is_ok(),
    }
}
