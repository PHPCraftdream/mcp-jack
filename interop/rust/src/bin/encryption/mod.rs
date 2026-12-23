//! The programs of interop/encryption/contract.md.

pub mod client;
pub mod server;

use std::io::Write as _;

use mcp_jack::encryption::Encryption;

fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("encryption interop: {message}");
    std::process::exit(1)
}

/// The value after `--name`.
fn flag(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let at = args.iter().position(|a| a == name)?;
    args.get(at + 1).cloned()
}

fn need(name: &str) -> String {
    flag(name).unwrap_or_else(|| fail(format!("missing {name}")))
}

fn seed(name: &str) -> [u8; 32] {
    crate::interop::hex_decode_32(&need(name)).unwrap_or_else(|e| fail(format!("{name}: {e}")))
}

fn mode() -> Encryption {
    match need("--encryption").as_str() {
        "off" => Encryption::Off,
        "optional" => Encryption::Optional,
        "required" => Encryption::Required,
        other => fail(format!("unknown --encryption {other}")),
    }
}

fn emit(value: &serde_json::Value) {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{value}").and_then(|()| out.flush()).is_err() {
        std::process::exit(1);
    }
}
