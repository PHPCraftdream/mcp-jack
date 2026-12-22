#![forbid(unsafe_code)]
//! Runs the SDK management commands for the identity and cross tests (spec 07
//! section 9). A leading `--host-program LABEL` sets the program label and a
//! leading `--host-groups a,b` the choice of groups, in either order.

use std::io::Write as _;
use std::process::ExitCode;

use mcp_jack::commands::Group;

fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<String>, _>>()
    else {
        return ExitCode::FAILURE;
    };
    let mut program = "jack";
    let mut groups = Vec::new();
    let mut rest = args.as_slice();
    while let [option, value, tail @ ..] = rest {
        match option.as_str() {
            "--host-program" => program = value,
            "--host-groups" => {
                // `Group` cannot hold an unknown name, so it cannot be passed on.
                let Some(chosen) = value.split(',').map(group).collect() else {
                    return ExitCode::FAILURE;
                };
                groups = chosen;
            }
            _ => break,
        }
        rest = tail;
    }
    let mut stdout = std::io::stdout().lock();
    if rest.len() == 1 && rest[0] == "--host-names" {
        let written = serde_json::to_writer(&mut stdout, &mcp_jack::commands::names_for(&groups))
            .map_err(std::io::Error::from)
            .and_then(|()| writeln!(stdout));
        return match written {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let mut stderr = std::io::stderr().lock();
    let status = mcp_jack::commands::run_for(&groups, rest, program, &mut stdout, &mut stderr);
    if stdout.flush().is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(status)
}

fn group(name: &str) -> Option<Group> {
    match name {
        "client" => Some(Group::Client),
        "admin" => Some(Group::Admin),
        "server" => Some(Group::Server),
        _ => None,
    }
}
