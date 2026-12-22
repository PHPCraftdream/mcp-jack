//! Server rules `S1`-`S12` of the modern profile (spec 04 section 5): the
//! classification of one already authenticated request.
//!
//! [`classify_request`] mirrors `classifyRequest` of
//! `spec/tools/modern/headers/reference/server.mjs` step for step. The era
//! decision (`S3`) runs first; a legacy-era request is forwarded untouched, no
//! rule of section 5 (`S1` included) may refuse it; every other rule then runs
//! only in the modern era, in table order, and the first failure decides.

use std::collections::HashMap;

use serde_json::value::RawValue;

use super::{
    decide_era, Era, HeaderField, ModernOutcome, ModernRequest, Profile, Refusal, RefusalReason,
    INVALID_BODY_MESSAGE,
};
use crate::modern::{
    decode_header_value, is_field_value, is_session_header, is_version, name_source, NameSource,
    META_VERSION_KEY, TOOLS_CALL_NAME_MESSAGE,
};

/// The three mirror headers `S1` recognises, in lowercase for comparison with
/// a lowercased received name.
const MIRROR_NAMES: [&str; 3] = ["mcp-protocol-version", "mcp-method", "mcp-name"];

/// Prefix of a mirrored argument header `Mcp-Param-{Name}` (spec 04 section 5,
/// `S1` and `S7`); the bare prefix alone is not a recognised header.
const PARAM_PREFIX: &str = "mcp-param-";

/// Which of the three body shapes of spec 02 section 2 the verified bytes
/// hold. A body exists only for a `POST` whose bytes decode to a JSON object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    /// A JSON-RPC request: a string `method` and an `id` member, whatever its
    /// type.
    Request,
    /// A JSON-RPC notification: a string `method` and no `id` member at all.
    Notification,
    /// A client-sent response object: no string `method` member.
    Response,
}

/// The members of one object as raw text. The verifier accepted the body in
/// this form; a `Value` parse would refuse some of the bodies it accepts (a
/// number outside `f64`, the deepest allowed nesting) and rewrite others.
type Members = HashMap<String, Box<RawValue>>;

fn members(raw: &RawValue) -> Option<Members> {
    serde_json::from_str(raw.get()).ok()
}

fn text(raw: &RawValue) -> Option<String> {
    serde_json::from_str(raw.get()).ok()
}

/// The members of the verified body the rules read.
struct Body {
    /// Which body shape it is, decided once.
    kind: BodyKind,
    /// The body `method` when it is a JSON string.
    method: Option<String>,
    /// The body `params` when it is a JSON object.
    params: Option<Members>,
    /// The raw JSON text of the `id` member.
    id: Option<String>,
}

impl Body {
    /// Classifies a parsed JSON object once (spec 02 section 2): no string
    /// `method` makes it a response object, a string `method` plus an `id`
    /// member (of any type) makes it a request, and a string `method` without
    /// one makes it a notification.
    fn new(root: &Members) -> Self {
        let method = root.get("method").and_then(|raw| text(raw));
        let id = root.get("id").map(|raw| raw.get().to_owned());
        let kind = match (&method, &id) {
            (None, _) => BodyKind::Response,
            (Some(_), Some(_)) => BodyKind::Request,
            (Some(_), None) => BodyKind::Notification,
        };
        Self {
            kind,
            method,
            params: root.get("params").and_then(|raw| members(raw)),
            id,
        }
    }

    /// The string member `name` of `params`.
    fn param(&self, name: &str) -> Option<String> {
        self.params.as_ref()?.get(name).and_then(|raw| text(raw))
    }

    /// The raw JSON text of the request id (the quoted literal for a string),
    /// and only for a request: a notification or response has no id to echo.
    /// `S10` echoes a string or an integer, and `null` for every other id.
    fn id_text(&self) -> Option<&str> {
        let id = self.id.as_deref()?;
        let echoed = self.kind == BodyKind::Request && (id.starts_with('"') || exact_integer(id));
        echoed.then_some(id)
    }

    /// The `_meta` protocol version `M` of a request or notification: the
    /// string `params["_meta"]["io.modelcontextprotocol/protocolVersion"]`. A
    /// root-level `_meta` and a response object never carry a mirror.
    fn meta_version(&self) -> Option<String> {
        if self.kind == BodyKind::Response {
            return None;
        }
        let meta = members(self.params.as_ref()?.get("_meta")?)?;
        meta.get(META_VERSION_KEY).and_then(|raw| text(raw))
    }
}

/// Digits and exponent beyond which an id counts as out of range (Go:
/// maxIDMantissa, maxIDExponent).
const MAX_ID_SCALE: usize = 400;

/// Whether a JSON number token denotes an integer within `i64`, decided from
/// its text without rounding: `1e2` and `7.0` do, `1.5` and `1e400` do not
/// (Go: exactInteger).
fn exact_integer(token: &str) -> bool {
    let (negative, token) = match token.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, token),
    };
    let (mantissa, exponent) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    if digits.is_empty()
        || digits.len() > MAX_ID_SCALE
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    // A longer exponent text can still be small ("1e+0002"); an overflow of
    // the parse is out of range anyway.
    let Ok(exponent) = exponent.parse::<i64>() else {
        return false;
    };
    if exponent.unsigned_abs() > MAX_ID_SCALE as u64 {
        return false;
    }
    let mut digits = digits.trim_start_matches('0').to_owned();
    if digits.is_empty() {
        return true;
    }
    let mut scale = exponent - fraction.len() as i64;
    while scale < 0 {
        if digits.pop() != Some('0') {
            return false;
        }
        scale += 1;
    }
    if digits.len() as i64 + scale > 19 {
        return false;
    }
    digits.extend(std::iter::repeat_n('0', scale as usize));
    let sign = if negative { "-" } else { "" };
    format!("{sign}{digits}").parse::<i64>().is_ok()
}

/// Parses the verified body bytes once. A body exists only for a `POST` whose
/// bytes decode to a JSON object; a `POST` with any other body has no body
/// here and is refused below, and a non-`POST` request has none at all.
fn parse_body(request: &ModernRequest<'_>) -> Option<Body> {
    if request.method != "POST" {
        return None;
    }
    let root: Members = serde_json::from_slice(request.body).ok()?;
    Some(Body::new(&root))
}

/// Builds a signed refusal (`S10`) and keeps the id rule in one place: the raw
/// body id for a request, `null` (rendered by the caller) otherwise.
fn refusal(reason: RefusalReason, id: Option<&str>) -> ModernOutcome {
    ModernOutcome::Refuse(Refusal {
        reason,
        id: id.map(str::to_owned),
    })
}

/// The values of every header named `name` (name compared ASCII
/// case-insensitively), in received order.
fn header_values<'a>(headers: &'a [HeaderField], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
        .collect()
}

/// `S3` for one already authenticated request: the era the engine decides for
/// it, with the `_meta` protocol version of its body when it is a request or
/// notification.
///
/// [`classify_request`] runs the body classification before `S3`, so its era-
/// neutral [`ModernOutcome::ClassificationRefusal`] carries no era. A caller
/// that has to interpret such a refusal (to pick the 0.1.x bytes or the fixed
/// modern message) asks this function with the same request; it is `S3` and
/// nothing else, so it cannot disagree with the era `classify_request` used
/// for a request it forwards.
#[cfg(feature = "http")]
pub(crate) fn request_era(profile: Profile, request: &ModernRequest<'_>) -> Era {
    let meta_version = parse_body(request).and_then(|body| body.meta_version());
    decide_era(profile, request.headers, meta_version.as_deref())
}

/// `S3`-`S12` of spec 04 section 5: classifies one already authenticated
/// request and says how the wrapped handler must receive it.
///
/// The caller has authenticated the request (spec 01 section 4 steps 1-8) and
/// classified its body (spec 02 section 2), so the body of a `POST` is an
/// acceptable JSON-RPC object here: the [`INVALID_BODY_MESSAGE`] outcome is
/// unreachable through that caller and is kept only for parity with the
/// reference implementation.
pub fn classify_request(profile: Profile, request: &ModernRequest<'_>) -> ModernOutcome {
    let body = parse_body(request);

    // A `tools/call` request or notification without a string `params.name` is
    // refused at body classification, era-neutral and before `S3`, so it never
    // reaches the era decision.
    if let Some(body) = body.as_ref() {
        let is_rpc = matches!(body.kind, BodyKind::Request | BodyKind::Notification);
        if is_rpc && body.method.as_deref() == Some("tools/call") && body.param("name").is_none() {
            return ModernOutcome::ClassificationRefusal {
                message: TOOLS_CALL_NAME_MESSAGE,
            };
        }
    }

    // `S3` runs first and never refuses: `meta_version` is the request or
    // notification mirror `M`, never a root-level `_meta` version.
    let meta_version = body.as_ref().and_then(Body::meta_version);
    let era = decide_era(profile, request.headers, meta_version.as_deref());

    // Legacy era: spec 01 and 02 apply byte-identically and no rule of section
    // 5 runs, `S1` included, so the header list is forwarded unfiltered.
    if era == Era::Legacy {
        return ModernOutcome::Forward {
            era: Era::Legacy,
            headers: request.headers.to_vec(),
        };
    }

    // A `POST` always has a body after spec 02 section 2, which refuses an
    // unacceptable one first: unreachable through the caller.
    if body.is_none() && request.method == "POST" {
        return ModernOutcome::ClassificationRefusal {
            message: INVALID_BODY_MESSAGE,
        };
    }

    let id = body.as_ref().and_then(Body::id_text);
    let refuse = |reason: RefusalReason| refusal(reason, id);

    // S1, first half: at most one instance of each mirror header, the second
    // one being `header_repeated` however its name is cased.
    for name in MIRROR_NAMES {
        let count = request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .count();
        if count > 1 {
            return refuse(RefusalReason::HeaderRepeated);
        }
    }

    // S1, second half: the three mirrors and every recognised
    // `Mcp-Param-{Name}` carry a field-value-syntax value. A header named
    // exactly `Mcp-Param-` has an empty `{Name}` and is not recognised, so it
    // is forwarded like any unknown header.
    for header in request.headers {
        let name = header.name.to_ascii_lowercase();
        let recognised_param = name.starts_with(PARAM_PREFIX) && name.len() > PARAM_PREFIX.len();
        if !MIRROR_NAMES.contains(&name.as_str()) && !recognised_param {
            continue;
        }
        if !is_field_value(&header.value) {
            return refuse(RefusalReason::HeaderValueInvalid);
        }
    }

    // S2: the modern era defines `POST` only, and a non-`POST` request carries
    // no JSON-RPC id.
    if request.method != "POST" {
        return refusal(RefusalReason::MethodNotAllowed, None);
    }

    // S12: a client-sent response object has no mirror obligation; `S1` and
    // `S8` still apply to it.
    if let Some(body) = body.as_ref() {
        if body.kind != BodyKind::Response {
            if let Some(outcome) = check_mirrors(request, body, id) {
                return outcome;
            }
        }
    }

    // S8: every session and resume header is removed before the handler sees
    // the request. S7 and S9 add, rewrite and reorder nothing else: `Mcp-Param-*`
    // and every unknown header keep their name casing, value bytes, order and
    // repetition.
    let headers: Vec<HeaderField> = request
        .headers
        .iter()
        .filter(|h| !is_session_header(&h.name))
        .cloned()
        .collect();
    ModernOutcome::Forward {
        era: Era::Modern,
        headers,
    }
}

/// `S4`-`S6` for a request or notification body, in table order, first failure
/// first: returns the refusal, or `None` when every present mirror agrees.
fn check_mirrors(
    request: &ModernRequest<'_>,
    body: &Body,
    id: Option<&str>,
) -> Option<ModernOutcome> {
    let is_request = body.kind == BodyKind::Request;
    // A request or notification body always carries a string `method`.
    let method = body.method.as_deref()?;

    // S4: the `MCP-Protocol-Version` mirror; only the first value is compared.
    let versions = header_values(request.headers, "MCP-Protocol-Version");
    if let Some(header) = versions.first() {
        if !is_version(header) {
            return Some(refusal(RefusalReason::VersionHeaderMalformed, id));
        }
        let Some(meta) = body.meta_version() else {
            return Some(refusal(RefusalReason::VersionMetaMissing, id));
        };
        if *header != meta {
            return Some(refusal(RefusalReason::VersionMismatch, id));
        }
    } else if is_request {
        return Some(refusal(RefusalReason::VersionHeaderMissing, id));
    }

    // S5: the `Mcp-Method` mirror, byte-equal to the body method, so `Tools/Call`
    // is a mismatch.
    let methods = header_values(request.headers, "Mcp-Method");
    if let Some(header) = methods.first() {
        if *header != method {
            return Some(refusal(RefusalReason::MethodHeaderMismatch, id));
        }
    } else if is_request {
        return Some(refusal(RefusalReason::MethodHeaderMissing, id));
    }

    // S6: the `Mcp-Name` mirror of the closed source table; a method without a
    // row must not carry the header.
    let names = header_values(request.headers, "Mcp-Name");
    let Some(source) = name_source(method) else {
        if !names.is_empty() {
            return Some(refusal(RefusalReason::NameHeaderNotApplicable, id));
        }
        return None;
    };
    let field = match source {
        NameSource::Name => "name",
        NameSource::Uri => "uri",
    };
    let Some(value) = body.param(field) else {
        return Some(refusal(RefusalReason::NameSourceMissing, id));
    };
    match names.first() {
        None if is_request => Some(refusal(RefusalReason::NameHeaderMissing, id)),
        None => None,
        Some(header) => {
            let Ok(decoded) = decode_header_value(header) else {
                return Some(refusal(RefusalReason::NameHeaderBadEncoding, id));
            };
            if decoded == value {
                None
            } else {
                Some(refusal(RefusalReason::NameHeaderMismatch, id))
            }
        }
    }
}
