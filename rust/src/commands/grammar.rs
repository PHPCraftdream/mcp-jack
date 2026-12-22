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

/// A group of commands a host can offer (spec 07 section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Group {
    /// A program that uses a key.
    Client,
    /// A program that administers a server with an administrator key.
    Admin,
    /// A program that runs a server.
    Server,
}

impl Group {
    /// Whether the choice `groups` has this group; an empty choice has all.
    fn chosen(self, groups: &[Group]) -> bool {
        groups.is_empty() || groups.contains(&self)
    }
}

/// What puts a command into a choice: its own group, or those of its roles.
#[derive(Debug, Clone, Copy)]
pub(super) enum Membership {
    Group(Group),
    Roles(&'static [(&'static str, Group)]),
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Spec {
    pub(super) name: &'static str,
    pub(super) membership: Membership,
    /// The options as the help line shows them.
    pub(super) usage: &'static str,
    pub(super) options: &'static [Opt],
}

impl Spec {
    pub(super) fn offered(&self, groups: &[Group]) -> bool {
        match self.membership {
            Membership::Group(group) => group.chosen(groups),
            Membership::Roles(_) => self.roles(groups).next().is_some(),
        }
    }

    /// The roles of this command that exist in the choice.
    pub(super) fn roles<'a>(
        &self,
        groups: &'a [Group],
    ) -> impl Iterator<Item = &'static str> + use<'a> {
        let roles: &'static [(&'static str, Group)] = match self.membership {
            Membership::Group(_) => &[],
            Membership::Roles(roles) => roles,
        };
        roles
            .iter()
            .filter(|(_, group)| group.chosen(groups))
            .map(|(role, _)| *role)
    }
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

const fn command(
    name: &'static str,
    group: Group,
    usage: &'static str,
    options: &'static [Opt],
) -> Spec {
    Spec {
        name,
        membership: Membership::Group(group),
        usage,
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
        membership: Membership::Roles(&[("server", Group::Server), ("user", Group::Client)]),
        usage: "--secret FILE --public FILE",
        options: &[req("secret", Kind::Path), req("public", Kind::Path)],
    },
    command(
        "bootstrap",
        Group::Server,
        "--state FILE --invite-file FILE",
        &[req("state", Kind::Path), INVITE_FILE],
    ),
    command(
        "enroll",
        Group::Client,
        "--config FILE --invite-file FILE --name NAME",
        &[CONFIG, INVITE_FILE, req("name", Kind::Name)],
    ),
    command("whoami", Group::Client, "--config FILE", &[CONFIG]),
    command(
        "key-rotate",
        Group::Client,
        "--config FILE --new-key-file FILE",
        &[CONFIG, req("new-key-file", Kind::Path)],
    ),
    command("user-list", Group::Admin, "--config FILE", &[CONFIG]),
    command(
        "user-get",
        Group::Admin,
        "--config FILE --kid KID",
        &[CONFIG, KID],
    ),
    command(
        "user-create",
        Group::Admin,
        "--config FILE --public FILE --name NAME --admin true|false [--not-before \
         TIME] [--not-after TIME]",
        &[
            CONFIG,
            req("public", Kind::Path),
            req("name", Kind::Name),
            ADMIN,
            optional("not-before", 0, MAX_TIME),
            optional("not-after", 0, MAX_TIME),
        ],
    ),
    command(
        "user-set-admin",
        Group::Admin,
        "--config FILE --kid KID --admin true|false",
        &[CONFIG, KID, ADMIN],
    ),
    command(
        "user-revoke",
        Group::Admin,
        "--config FILE --kid KID",
        &[CONFIG, KID],
    ),
    command(
        "invite-create",
        Group::Admin,
        "--config FILE --invite-file FILE --admin true|false [--ttl-seconds N] \
         [--key-ttl-seconds N]",
        &[
            CONFIG,
            INVITE_FILE,
            ADMIN,
            optional("ttl-seconds", 1, 604_800),
            optional("key-ttl-seconds", 1, 31_536_000),
        ],
    ),
    command("invite-list", Group::Admin, "--config FILE", &[CONFIG]),
    command("invite-list-used", Group::Admin, "--config FILE", &[CONFIG]),
    command(
        "invite-revoke",
        Group::Admin,
        "--config FILE --invite-id INVITE_ID",
        &[CONFIG, req("invite-id", Kind::Id)],
    ),
    command(
        "nonce-init-unused",
        Group::Server,
        "--config FILE --confirm-unused-deployment DEPLOYMENT_ID",
        &[CONFIG, req("confirm-unused-deployment", Kind::Text)],
    ),
    command("nonce-inspect", Group::Server, "--config FILE", &[CONFIG]),
    command(
        "nonce-reconcile-terminal",
        Group::Server,
        "--config FILE --expected-hash HASH --receipt-file FILE \
         --confirm-no-redelivery INTENT_ID",
        &[
            CONFIG,
            req("expected-hash", Kind::Id),
            req("receipt-file", Kind::Path),
            req("confirm-no-redelivery", Kind::Text),
        ],
    ),
    command(
        "server-key-init-unused",
        Group::Server,
        "--config FILE --confirm-unused-endpoint URL --confirm-unused-aud AUD",
        &[
            CONFIG,
            req("confirm-unused-endpoint", Kind::Text),
            req("confirm-unused-aud", Kind::Text),
        ],
    ),
    command(
        "server-key-status",
        Group::Server,
        "--config FILE",
        &[CONFIG],
    ),
    command(
        "server-key-announce",
        Group::Server,
        "--config FILE --reference REFERENCE --kid KID",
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

pub(super) fn names_for(groups: &[Group]) -> Vec<&'static str> {
    COMMANDS
        .iter()
        .filter(|spec| spec.offered(groups))
        .map(|spec| spec.name)
        .collect()
}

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

/// Parses a command line; what the choice `groups` lacks does not exist.
pub(super) fn parse<'a>(args: &'a [String], groups: &[Group]) -> Result<Invocation<'a>, Fail> {
    let (first, mut rest) = args.split_first().ok_or(Fail::Usage)?;
    let spec = COMMANDS
        .iter()
        .find(|spec| spec.name == first && spec.offered(groups))
        .ok_or(Fail::Usage)?;
    let mut role = None;
    if matches!(spec.membership, Membership::Roles(_)) {
        let (word, after) = rest.split_first().ok_or(Fail::Usage)?;
        role = spec.roles(groups).find(|role| role == word);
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
