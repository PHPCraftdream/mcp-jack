//! `enroll`, `whoami` and `key-rotate`.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use super::{Answer, Connection};
use crate::commands::files::{self, read_private, Secret};
use crate::commands::grammar::Invocation;
use crate::commands::output::{self, Fail};
use crate::encoding::encode_b64url;
use crate::user_key::ClientSigningKey;

const INVITE_BYTES: usize = 43;

fn now() -> Result<i64, Fail> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Fail::Config)?;
    i64::try_from(elapsed.as_secs()).map_err(|_| Fail::Config)
}

pub(in crate::commands) fn enroll(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let name = call.value("name")?;
    let connection = Connection::load(call.value("config")?)?;
    let code = read_private(call.value("invite-file")?, INVITE_BYTES)?;
    let code = std::str::from_utf8(&code).map_err(|_| Fail::Config)?;
    // The proof and the request must carry the same ts.
    let ts = now()?;
    let kid = connection.signer.kid().to_owned();
    let proof = crate::signing::enroll_proof(code, &connection.aud, &kid, name, ts)
        .map_err(|_| Fail::Config)?;
    let arguments = json!({
        "invite_key": proof.invite_key,
        "invite_proof": proof.invite_proof,
        "name": name,
        "public_key": encode_b64url(&connection.signer.public_key()),
    });
    let answer = Answer(connection.call(crate::client::TOOL_ENROLL, arguments, Some(ts), true)?);
    if answer.string("kid")? != kid || answer.string("name")? != name {
        return Err(Fail::Remote);
    }
    Ok(None)
}

pub(in crate::commands) fn whoami(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let connection = Connection::load(call.value("config")?)?;
    let answer = Answer(connection.call(crate::client::TOOL_WHOAMI, json!({}), None, false)?);
    Ok(Some(output::object(&[
        ("kid", output::value(answer.string("kid")?)),
        ("name", output::value(answer.string("name")?)),
        ("admin", output::value(answer.boolean("admin")?)),
        ("not_before", output::value(answer.time("not_before")?)),
        ("not_after", output::value(answer.time("not_after")?)),
    ])))
}

/// The new key replaces neither the current key nor the server key.
pub(in crate::commands) fn distinct(connection: &Connection, new_kid: &str) -> Result<(), Fail> {
    if new_kid == connection.signer.kid() || new_kid == connection.server_kid {
        return Err(Fail::Config);
    }
    Ok(())
}

pub(in crate::commands) fn key_rotate(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let connection = Connection::load(call.value("config")?)?;
    let mut seed = Secret::new(vec![0; 32]);
    getrandom::fill(seed.bytes_mut()).map_err(|_| Fail::Config)?;
    let new_key = ClientSigningKey::from_seed(&seed).map_err(|_| Fail::Config)?;
    distinct(&connection, new_key.kid())?;
    // Written and flushed before the request: a lost answer cannot lose the key.
    files::create([(call.value("new-key-file")?, &seed[..])])?;
    let ts = now()?;
    let proof = crate::signing::rotate_proof_string(
        &connection.aud,
        connection.signer.kid(),
        new_key.kid(),
        ts,
    );
    let arguments = json!({
        "proof": encode_b64url(&new_key.sign(proof.as_bytes())),
        "public_key": encode_b64url(&new_key.public_key()),
    });
    let answer =
        Answer(connection.call(crate::client::TOOL_ROTATE_KEY, arguments, Some(ts), false)?);
    if answer.string("kid")? != new_key.kid() {
        return Err(Fail::Remote);
    }
    Ok(Some(output::object(&[(
        "kid",
        output::value(new_key.kid()),
    )])))
}
