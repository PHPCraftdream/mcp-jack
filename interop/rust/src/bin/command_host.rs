#![forbid(unsafe_code)]
//! Runs the SDK management commands for the identity and cross tests (spec 07
//! section 9). A leading `--host-program LABEL` sets the program label.

use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<String>, _>>()
    else {
        return ExitCode::FAILURE;
    };
    let mut stdout = std::io::stdout().lock();
    if args.len() == 1 && args[0] == "--host-names" {
        let written = serde_json::to_writer(&mut stdout, mcp_jack::commands::names())
            .map_err(std::io::Error::from)
            .and_then(|()| writeln!(stdout));
        return match written {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let mut stderr = std::io::stderr().lock();
    let (program, rest) = match args.as_slice() {
        [option, label, rest @ ..] if option == "--host-program" => (label.as_str(), rest),
        all => ("jack", all),
    };
    let status = mcp_jack::commands::run(rest, program, &mut stdout, &mut stderr);
    if stdout.flush().is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(status)
}
