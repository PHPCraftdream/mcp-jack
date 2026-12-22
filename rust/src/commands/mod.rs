//! The management commands of spec 07 behind one call: keys, users, invites,
//! the nonce store and the server key rotation store.

mod documents;
mod files;
mod grammar;
mod local;
mod output;
mod remote;
#[cfg(test)]
mod tests;

use std::io::Write;

pub use grammar::Group;
use grammar::Invocation;
use output::Fail;

/// The command names in their documented order, for a host that must detect a
/// collision with its own commands.
pub fn names() -> &'static [&'static str] {
    &grammar::NAMES
}

/// The command names of a choice of groups, in the order of [`names`]. An empty
/// choice means all groups.
///
/// ```
/// use mcp_jack::commands::{names_for, Group};
///
/// assert_eq!(
///     names_for(&[Group::Client]),
///     ["keygen", "enroll", "whoami", "key-rotate"]
/// );
/// ```
pub fn names_for(groups: &[Group]) -> Vec<&'static str> {
    grammar::names_for(groups)
}

/// Runs one management command and returns its exit status, `0` or `1`.
///
/// `args` follow the host's program name and command prefix; `program` labels
/// help and diagnostics, and an empty label means `jack`. The call is
/// synchronous and may be made from inside an async runtime thread. It never
/// exits the process or reads standard input or the environment.
///
/// ```
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// let status = mcp_jack::commands::run(&["help".to_owned()], "jack", &mut out, &mut err);
/// assert_eq!(status, 0);
/// assert!(out.starts_with(b"jack keygen"));
/// ```
pub fn run(args: &[String], program: &str, stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    run_for(&[], args, program, stdout, stderr)
}

/// [`run`] for a host that offers only some groups of commands (spec 07 section
/// 3.1); an empty choice means all of them. A command or `keygen` role outside
/// the choice is refused as `usage` before any file or network access, and the
/// help does not show it. The choice limits the program, not the key: the server
/// decides what a key may do.
///
/// ```
/// use mcp_jack::commands::{run_for, Group};
///
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// let args = ["help".to_owned()];
/// let status = run_for(&[Group::Admin], &args, "jack", &mut out, &mut err);
/// assert_eq!(status, 0);
/// assert!(out.starts_with(b"jack user-list"));
/// ```
pub fn run_for(
    groups: &[Group],
    args: &[String],
    program: &str,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let (label, result) = match program {
        "" => ("jack", dispatch(groups, args, "jack", stdout)),
        label if valid_label(label) => (label, dispatch(groups, args, label, stdout)),
        _ => ("jack", Err(Fail::Usage)),
    };
    let Err(fail) = result else {
        return 0;
    };
    // There is nowhere left to report a failing diagnostic stream.
    let _ = stderr
        .write_all(format!("{label}: {fail}\n").as_bytes())
        .and_then(|()| stderr.flush());
    1
}

fn valid_label(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && label.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        && !label.starts_with(' ')
        && !label.ends_with(' ')
}

fn dispatch(
    groups: &[Group],
    args: &[String],
    program: &str,
    stdout: &mut dyn Write,
) -> Result<(), Fail> {
    if let [only] = args {
        if only == "help" || only == "--help" {
            return output::write(stdout, &output::help(program, groups));
        }
    }
    let call = grammar::parse(args, groups)?;
    let line = execute(&call)?;
    match line {
        Some(mut line) => {
            line.push('\n');
            output::write(stdout, &line)
        }
        None => Ok(()),
    }
}

/// The output line of a successful command, if it has one.
fn execute(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    match call.name {
        "keygen" => local::keys::keygen(call),
        "bootstrap" => local::keys::bootstrap(call),
        "enroll" => remote::identity::enroll(call),
        "whoami" => remote::identity::whoami(call),
        "key-rotate" => remote::identity::key_rotate(call),
        "user-list" => remote::admin::user_list(call),
        "user-get" => remote::admin::user_get(call),
        "user-create" => remote::admin::user_create(call),
        "user-set-admin" => remote::admin::user_set_admin(call),
        "user-revoke" => remote::admin::user_revoke(call),
        "invite-create" => remote::admin::invite_create(call),
        "invite-list" => remote::admin::invite_list(call, false),
        "invite-list-used" => remote::admin::invite_list(call, true),
        "invite-revoke" => remote::admin::invite_revoke(call),
        "nonce-init-unused" => local::nonce::init_unused(call),
        "nonce-inspect" => local::nonce::inspect(call),
        "nonce-reconcile-terminal" => local::nonce::reconcile_terminal(call),
        "server-key-init-unused" => local::server_key::init_unused(call),
        "server-key-status" => local::server_key::status(call),
        "server-key-announce" => local::server_key::announce(call),
        _ => Err(Fail::Usage),
    }
}
