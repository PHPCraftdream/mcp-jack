//! The user and invite administration commands.

use serde_json::{json, Map, Value};

use super::{Answer, Connection};
use crate::commands::files::{self, read_private, Secret};
use crate::commands::grammar::Invocation;
use crate::commands::output::{self, Fail};
use crate::encoding::encode_b64url;

const MAX_ENVELOPE_BYTES: usize = 4096;
const DEFAULT_INVITE_TTL: u64 = 3600;

fn send(connection: &Connection, tool: &str, arguments: Value) -> Result<Answer, Fail> {
    connection.call(tool, arguments, None, false).map(Answer)
}

/// Loads the config and sends the command's one request.
fn exchange(call: &Invocation<'_>, tool: &str, arguments: Value) -> Result<Answer, Fail> {
    send(&Connection::load(call.value("config")?)?, tool, arguments)
}

fn entry(entry: &Answer) -> Result<String, Fail> {
    Ok(output::object(&[
        ("kid", output::value(entry.string("kid")?)),
        ("public_key", output::value(entry.string("public_key")?)),
        ("name", output::value(entry.string("name")?)),
        ("admin", output::value(entry.boolean("admin")?)),
        ("not_before", output::value(entry.time("not_before")?)),
        ("not_after", output::value(entry.time("not_after")?)),
    ]))
}

fn kid_line(kid: &str) -> Option<String> {
    Some(output::object(&[("kid", output::value(kid))]))
}

pub(in crate::commands) fn user_list(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let answer = exchange(call, crate::client::TOOL_ADMIN_USER_LIST, json!({}))?;
    let users = answer.list("users")?;
    let lines = users.iter().map(entry).collect::<Result<Vec<_>, _>>()?;
    Ok(Some(output::array(&lines)))
}

pub(in crate::commands) fn user_get(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let kid = call.value("kid")?;
    let answer = exchange(
        call,
        crate::client::TOOL_ADMIN_USER_GET,
        json!({ "kid": kid }),
    )?;
    if answer.string("kid")? != kid {
        return Err(Fail::Remote);
    }
    entry(&answer).map(Some)
}

pub(in crate::commands) fn user_create(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let envelope = read_private(call.value("public")?, MAX_ENVELOPE_BYTES)?;
    let public =
        crate::user_key::server::import_public_envelope(&envelope).map_err(|_| Fail::Config)?;
    let mut arguments = Map::new();
    arguments.insert("admin".into(), (call.value("admin")? == "true").into());
    arguments.insert("name".into(), call.value("name")?.into());
    arguments.insert(
        "public_key".into(),
        encode_b64url(&public.public_key()).into(),
    );
    for (option, member) in [("not-before", "not_before"), ("not-after", "not_after")] {
        if let Some(time) = call.integer(option)? {
            arguments.insert(member.into(), time.into());
        }
    }
    let answer = exchange(
        call,
        crate::client::TOOL_ADMIN_USER_CREATE,
        Value::Object(arguments),
    )?;
    if answer.string("kid")? != public.kid() {
        return Err(Fail::Remote);
    }
    Ok(kid_line(public.kid()))
}

pub(in crate::commands) fn user_set_admin(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let kid = call.value("kid")?;
    let admin = call.value("admin")? == "true";
    let answer = exchange(
        call,
        crate::client::TOOL_ADMIN_USER_SET_ADMIN,
        json!({ "admin": admin, "kid": kid }),
    )?;
    if answer.string("kid")? != kid || answer.boolean("admin")? != admin {
        return Err(Fail::Remote);
    }
    Ok(Some(output::object(&[
        ("kid", output::value(kid)),
        ("admin", output::value(admin)),
    ])))
}

pub(in crate::commands) fn user_revoke(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let kid = call.value("kid")?;
    let answer = exchange(
        call,
        crate::client::TOOL_ADMIN_USER_REVOKE,
        json!({ "kid": kid }),
    )?;
    if answer.string("kid")? != kid {
        return Err(Fail::Remote);
    }
    Ok(kid_line(kid))
}

pub(in crate::commands) fn invite_create(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let admin = call.value("admin")? == "true";
    let mut arguments = Map::new();
    arguments.insert("admin".into(), admin.into());
    let ttl = call.integer("ttl-seconds")?.unwrap_or(DEFAULT_INVITE_TTL);
    arguments.insert("ttl_seconds".into(), ttl.into());
    if let Some(key_ttl) = call.integer("key-ttl-seconds")? {
        arguments.insert("key_ttl_seconds".into(), key_ttl.into());
    }
    let path = call.value("invite-file")?;
    let connection = Connection::load(call.value("config")?)?;
    // The empty reservation stays when the result of the call is unknown.
    let [mut file] = files::reserve([path])?;
    file.flush()?;
    let mut answer = send(
        &connection,
        crate::client::TOOL_ADMIN_INVITE_CREATE,
        Value::Object(arguments),
    )?;
    let Some(Value::String(code)) = answer.0.remove("code") else {
        return Err(Fail::Remote);
    };
    let code = Secret::new(code.into_bytes());
    let invite_id = answer.string("invite_id")?;
    let expires_at = answer.integer("expires_at")?;
    let derived = std::str::from_utf8(&code)
        .ok()
        .and_then(|code| crate::signing::invite_id(code).ok());
    if derived.as_deref() != Some(invite_id) || expires_at <= 0 {
        return Err(Fail::Remote);
    }
    file.write(&code)?;
    Ok(Some(output::object(&[
        ("invite_id", output::value(invite_id)),
        ("expires_at", output::value(expires_at)),
    ])))
}

fn invite(invite: &Answer, used: bool) -> Result<String, Fail> {
    let mut members = vec![
        ("invite_id", output::value(invite.string("invite_id")?)),
        ("admin", output::value(invite.boolean("admin")?)),
        ("created_by", output::value(invite.string("created_by")?)),
        ("created_at", output::value(invite.integer("created_at")?)),
        ("expires_at", output::value(invite.integer("expires_at")?)),
    ];
    if used {
        members.push(("used_by", output::value(invite.string("used_by")?)));
        members.push(("used_at", output::value(invite.integer("used_at")?)));
    }
    Ok(output::object(&members))
}

fn invites(answer: &Answer, name: &str, used: bool) -> Result<Vec<String>, Fail> {
    answer
        .list(name)?
        .iter()
        .map(|item| invite(item, used))
        .collect()
}

pub(in crate::commands) fn invite_list(
    call: &Invocation<'_>,
    used: bool,
) -> Result<Option<String>, Fail> {
    let answer = exchange(call, crate::client::TOOL_ADMIN_INVITE_LIST, json!({}))?;
    // Both lists belong to the answer of the tool and both must be well formed.
    let live = invites(&answer, "invites", false)?;
    let spent = invites(&answer, "used_invites", true)?;
    Ok(Some(output::array(if used { &spent } else { &live })))
}

pub(in crate::commands) fn invite_revoke(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let invite_id = call.value("invite-id")?;
    let answer = exchange(
        call,
        crate::client::TOOL_ADMIN_INVITE_REVOKE,
        json!({ "invite_id": invite_id }),
    )?;
    if answer.string("invite_id")? != invite_id {
        return Err(Fail::Remote);
    }
    Ok(Some(output::object(&[(
        "invite_id",
        output::value(invite_id),
    )])))
}
