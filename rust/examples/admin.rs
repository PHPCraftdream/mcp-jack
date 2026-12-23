//! The management commands as a part of your own CLI.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    ExitCode::from(mcp_jack::commands::run(
        &args,
        "my-tool admin",
        &mut out,
        &mut err,
    ))
}
