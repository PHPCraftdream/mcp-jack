//! Which requests the client sends in the clear (spec section 5.3). Stricter
//! than the server's rule by name: an enrollment is exempt only when it carries
//! exactly its own arguments, so nothing else leaves unencrypted under its name.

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

/// The `_meta` the SDK itself puts into an enrollment, and nothing more.
fn is_enrollment_meta(meta: &Value) -> bool {
    exactly(meta, &[META_VERSION, META_CAPABILITIES]).is_some_and(|members| {
        members[META_VERSION].as_str().is_some_and(valid_name)
            && members[META_CAPABILITIES]
                .as_object()
                .is_some_and(Map::is_empty)
    })
}

/// `params` of spec 03 section 3.2, with `_meta` in the modern form only.
fn is_enrollment(params: &Value, modern: bool) -> bool {
    let names: &[&str] = if modern {
        &["_meta", "arguments", "name"]
    } else {
        &["arguments", "name"]
    };
    let Some(params) = exactly(params, names) else {
        return false;
    };
    if modern && !is_enrollment_meta(&params["_meta"]) {
        return false;
    }
    let arguments = ["invite_key", "invite_proof", "name", "public_key"];
    let Some(arguments) = exactly(&params["arguments"], &arguments) else {
        return false;
    };
    let text = |name: &str| arguments[name].as_str();
    let bytes = |name: &str, size| text(name).is_some_and(|t| decode_b64url_fixed(t, size).is_ok());
    bytes("invite_key", 32)
        && bytes("public_key", 32)
        && bytes("invite_proof", 64)
        && text("name").is_some_and(valid_name)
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
    match params["name"].as_str() {
        Some("jack.enroll") => is_enrollment(params, request.header("Mcp-Method").is_some()),
        _ => true,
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
