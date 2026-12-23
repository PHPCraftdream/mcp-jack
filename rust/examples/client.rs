//! `client enroll <key-file> <server-public-key> <invite-file>`, then
//! `client call <key-file> <server-public-key>`.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;

use mcp_jack::client::{Client, HttpTransport, InMemorySigner, Profile, Signer};
use serde_json::{json, Value};

fn connect(signer: Arc<dyn Signer>, server_public_key: &str) -> Result<Client, Box<dyn Error>> {
    // Public data only; `load_profile` and `save_profile` read and write it as JSON.
    let profile = Profile {
        url: "http://127.0.0.1:8080/mcp".to_owned(), // http only for 127.x.y.z and [::1]
        aud: "https://svc.example.test".to_owned(),
        server_public_key: server_public_key.to_owned(),
        kid: String::new(),
        name: String::new(),
    };
    let transport = Arc::new(HttpTransport::new()?);
    Ok(Client::from_profile(&profile, signer, transport)?)
}

fn enroll(key_file: &str, server_public_key: &str, invite: &str) -> Result<(), Box<dyn Error>> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(key_file)?.write_all(&seed)?; // store the key before enrolling it
    let signer = Arc::new(InMemorySigner::from_seed(&seed)?);
    let client = connect(signer.clone(), server_public_key)?;
    client.enroll(invite.trim(), "alice", signer.as_ref())?;
    Ok(())
}

fn call(key_file: &str, server_public_key: &str) -> Result<(), Box<dyn Error>> {
    let signer = Arc::new(InMemorySigner::from_seed(&fs::read(key_file)?)?);
    let client = connect(signer, server_public_key)?;
    println!("{:?}", client.whoami()?);

    // `tools/call`: returns `structuredContent`, decoded into the type you ask for.
    let echo: Value = client.call_tool("echo", Some(&json!({ "text": "hi" })))?;
    println!("{echo}");

    // Any MCP method: returns the `result` member as received.
    println!("{}", client.call("tools/list", None)?);
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["enroll", key, server, invite] => enroll(key, server, &fs::read_to_string(invite)?),
        ["call", key, server] => call(key, server),
        _ => Err("usage: client enroll|call <key-file> <server-public-key> [invite-file]".into()),
    }
}
