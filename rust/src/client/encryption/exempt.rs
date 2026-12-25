//! Which requests the client sends in the clear (spec section 5.3). Stricter
//! than the server's rule by name: an enrollment or an opening is exempt only
//! when it carries exactly its own arguments, so nothing else leaves unencrypted
//! under their names.

use serde_json::{Map, Value};

use crate::client::transport::HttpRequest;
use crate::encoding::decode_b64url_fixed;
use crate::server::verify::exempt_from_encryption;
use crate::syntax::valid_name;

/// The members of an object, when it has exactly the named ones.
fn exactly<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Map<String, Value>> {
    let members = value.as_object()?;
    (members.len() == names.len() && names.iter().all(|name| members.contains_key(*name)))
        .then_some(members)
}

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

/// The `_meta` the SDK itself puts into an exempt call, and nothing more.
fn is_exempt_meta(meta: &Value) -> bool {
    exactly(meta, &[META_VERSION, META_CAPABILITIES]).is_some_and(|members| {
        members[META_VERSION].as_str().is_some_and(valid_name)
            && members[META_CAPABILITIES]
                .as_object()
                .is_some_and(Map::is_empty)
    })
}

/// The `arguments` of an exempt call, whose `params` hold nothing else than its
/// name and at most `_meta`.
fn only_arguments(params: &Value) -> Option<&Value> {
    let allowed = match params.get("_meta") {
        Some(meta) => {
            is_exempt_meta(meta) && exactly(params, &["_meta", "arguments", "name"]).is_some()
        }
        None => exactly(params, &["arguments", "name"]).is_some(),
    };
    allowed.then(|| &params["arguments"])
}

fn holds_bytes(value: &Value, size: usize) -> bool {
    value
        .as_str()
        .is_some_and(|text| decode_b64url_fixed(text, size).is_ok())
}

/// The arguments of `jack.enroll` (spec 03 section 3.2).
fn is_enrollment(arguments: &Value) -> bool {
    let names = ["invite_key", "invite_proof", "name", "public_key"];
    exactly(arguments, &names).is_some_and(|a| {
        holds_bytes(&a["invite_key"], 32)
            && holds_bytes(&a["public_key"], 32)
            && holds_bytes(&a["invite_proof"], 64)
            && a["name"].as_str().is_some_and(valid_name)
    })
}

/// The arguments of `jack.session.open` (enc1 section 3.1).
fn is_opening(arguments: &Value) -> bool {
    exactly(arguments, &["public_key", "suite"])
        .is_some_and(|a| a["suite"] == "enc1" && holds_bytes(&a["public_key"], 32))
}

pub(super) fn is_exempt(request: &HttpRequest) -> bool {
    // By name first: it also refuses a body with duplicate members, which the
    // parse below would silently merge.
    if !exempt_from_encryption(&request.method, &request.body) {
        return false;
    }
    let Ok(message) = serde_json::from_slice::<Value>(&request.body) else {
        return false;
    };
    let bare = exactly(&message, &["id", "jsonrpc", "method", "params"])
        .is_some_and(|m| m["id"].as_u64().is_some_and(|id| id < 1 << 53));
    if !bare {
        return false;
    }
    let params = &message["params"];
    let arguments = only_arguments(params);
    match params["name"].as_str() {
        Some("jack.enroll") => arguments.is_some_and(is_enrollment),
        Some("jack.session.open") => arguments.is_some_and(is_opening),
        _ => false,
    }
}

/// The form of an MCP protocol version, `YYYY-MM-DD`.
fn is_date(value: &str) -> bool {
    value.len() == 10
        && value.bytes().enumerate().all(|(at, byte)| match at {
            4 | 7 => byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

/// Keeps of the `Mcp-*` headers only those that describe the exempt call itself:
/// nothing else of the caller, an MCP session id least of all, may be readable
/// (spec section 5.3). Headers are unsigned, so they are dropped before signing.
pub(super) fn with_own_headers(mut request: HttpRequest) -> HttpRequest {
    let tool = serde_json::from_slice::<Value>(&request.body)
        .ok()
        .and_then(|message| message["params"]["name"].as_str().map(str::to_owned));
    request.headers.retain(|(name, value)| {
        let name = name.to_ascii_lowercase();
        match name.as_str() {
            "mcp-method" => value == "tools/call",
            "mcp-name" => Some(value) == tool.as_ref(),
            "mcp-protocol-version" => is_date(value),
            _ => !name.starts_with("mcp-"),
        }
    });
    request
}
