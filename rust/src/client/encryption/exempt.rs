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
/// name and, in the modern form only, `_meta`.
fn only_arguments(params: &Value, modern: bool) -> Option<&Value> {
    let names: &[&str] = if modern {
        &["_meta", "arguments", "name"]
    } else {
        &["arguments", "name"]
    };
    let params = exactly(params, names)?;
    (!modern || is_exempt_meta(&params["_meta"])).then(|| &params["arguments"])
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
    let params = &message["params"];
    let arguments = only_arguments(params, request.header("Mcp-Method").is_some());
    match params["name"].as_str() {
        Some("jack.enroll") => arguments.is_some_and(is_enrollment),
        Some("jack.session.open") => arguments.is_some_and(is_opening),
        _ => false,
    }
}

/// An exempt call never carries the MCP session id (spec section 3.1); headers
/// are unsigned, so it is dropped before signing.
pub(super) fn without_mcp_session(mut request: HttpRequest) -> HttpRequest {
    request
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("Mcp-Session-Id"));
    request
}
