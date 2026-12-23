//! The exchange of spec 07 section 6: one signed request, one deadline, and an
//! answer accepted only under the pinned server key.

pub(super) mod admin;
pub(super) mod identity;

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Map, Value};

use super::documents::{self, KeyFormat, MAX_DOCUMENT_BYTES};
use super::files::read_private;
use super::output::{canonical, Fail};
use crate::client::http_transport::HttpTransport;
use crate::client::one_shot;
use crate::client::transport::{
    HttpRequest, HttpResponse, SigningTransport, Transport, TransportError,
};
use crate::encryption::Encryption;
use crate::user_key::{self, ClientSigningKey, ExpectedIdentity};

const MAX_KEY_FILE_BYTES: usize = 4096;
const LEGACY_VERSION: &str = "2025-11-25";
const MODERN_VERSION: &str = crate::modern::MODERN_MIN;
/// Levels of arrays and objects an answer may reach, the outer object included.
const MAX_ANSWER_DEPTH: usize = 64;
const TOOL_SESSION_OPEN: &str = "jack.session.open";

/// A client configuration with its loaded key.
pub(super) struct Connection {
    pub(super) endpoint: String,
    pub(super) aud: String,
    pub(super) server_key: [u8; 32],
    pub(super) server_kid: String,
    pub(super) signer: Arc<ClientSigningKey>,
    timeout: std::time::Duration,
    modern: bool,
    encryption: Encryption,
}

impl Connection {
    pub(super) fn load(path: &str) -> Result<Self, Fail> {
        let document = documents::client(&read_private(path, MAX_DOCUMENT_BYTES)?)?;
        let bytes = read_private(&document.key_file, MAX_KEY_FILE_BYTES)?;
        let signer = match document.key_format {
            KeyFormat::RawSeed => ClientSigningKey::from_seed(&bytes),
            KeyFormat::PrivateEnvelope => user_key::client::import_private_envelope(&bytes),
            KeyFormat::Credential => user_key::client::import_credential(
                &bytes,
                &ExpectedIdentity {
                    url: document.endpoint.clone(),
                    aud: document.aud.clone(),
                    server_public_key: document.server_public_key.clone(),
                    server_kid: document.server_kid.clone(),
                },
            )
            .map(|imported| imported.signer),
        }
        .map_err(|_| Fail::Config)?;
        if signer.kid() == document.server_kid {
            return Err(Fail::Config);
        }
        Ok(Self {
            endpoint: document.endpoint,
            aud: document.aud,
            server_key: document.server_key,
            server_kid: document.server_kid,
            signer: Arc::new(signer),
            timeout: document.timeout,
            modern: document.modern,
            encryption: document.encryption,
        })
    }

    /// The body and headers of one `tools/call` request.
    fn request(&self, tool: &str, arguments: Value) -> Result<HttpRequest, Fail> {
        let mut params = json!({ "arguments": arguments, "name": tool });
        let mut headers = vec![
            ("Content-Type".to_owned(), "application/json".to_owned()),
            (
                "Accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
            ("Connection".to_owned(), "close".to_owned()),
        ];
        if self.modern {
            let mirrors = crate::client::build_mirrors(MODERN_VERSION, "tools/call", &params)
                .map_err(|_| Fail::Config)?;
            params["_meta"] = mirrors.meta;
            headers.extend(mirrors.headers);
        } else {
            headers.push(("MCP-Protocol-Version".to_owned(), LEGACY_VERSION.to_owned()));
        }
        let body = json!({ "id": 1, "jsonrpc": "2.0", "method": "tools/call", "params": params });
        Ok(HttpRequest {
            method: "POST".to_owned(),
            url: self.endpoint.clone(),
            headers,
            body: canonical(&body).into_bytes(),
        })
    }

    /// Sends one request and returns the `structuredContent` of its verified
    /// answer. `ts` pins the signing time where a proof names it.
    fn call(
        &self,
        tool: &str,
        arguments: Value,
        ts: Option<i64>,
        enroll: bool,
    ) -> Result<Map<String, Value>, Fail> {
        let request = self.request(tool, arguments)?;
        let version = if self.modern {
            MODERN_VERSION
        } else {
            LEGACY_VERSION
        };
        let status = Arc::new(AtomicU16::new(0));
        let transport = StatusTap {
            inner: HttpTransport::builder()
                .timeout(self.timeout)
                .buffer_event_stream()
                .build()
                .map_err(|_| Fail::Config)?,
            status: Arc::clone(&status),
            // The opening and the call share one `call_timeout_ms`.
            deadline: Instant::now() + self.timeout,
        };
        let signer = self.signer.clone();
        let signing = SigningTransport::new(transport, self.aud.clone(), signer, self.server_key);
        let answer = one_shot(
            &signing,
            self.encryption,
            self.signer.as_ref(),
            ts,
            request,
            |arguments| self.request(TOOL_SESSION_OPEN, arguments).ok(),
        );
        // Signed or not: the hint is about the invite, not a verified fact.
        if enroll && status.load(Ordering::SeqCst) == 401 {
            return Err(Fail::EnrollUnauthorized);
        }
        accept(answer.map_err(|_| Fail::Remote)?, version)
    }
}

/// Remembers the status of the one response, verified or not.
struct StatusTap {
    inner: HttpTransport,
    status: Arc<AtomicU16>,
    deadline: Instant,
}

impl Transport for StatusTap {
    fn round_trip(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let response = self.inner.round_trip_until(request, self.deadline)?;
        self.status.store(response.status, Ordering::SeqCst);
        Ok(response)
    }
}

fn json_media_type(value: &str) -> bool {
    let mut parts = value.split(';');
    let base = parts.next().unwrap_or_default().trim();
    base.eq_ignore_ascii_case("application/json")
        && parts.all(|part| {
            let part = part.trim();
            part.is_empty()
                || part
                    .split_once('=')
                    .is_some_and(|(name, value)| !name.is_empty() && !value.is_empty())
        })
}

/// The checks of a verified answer, in the order of section 6.
fn accept(response: HttpResponse, version: &str) -> Result<Map<String, Value>, Fail> {
    if response.status != 200 {
        return Err(Fail::Status(response.status));
    }
    let content_types = response.header_values("Content-Type");
    let versions = response.header_values("MCP-Protocol-Version");
    if !response.header_values("Content-Encoding").is_empty()
        || !matches!(content_types.as_slice(), [only] if json_media_type(only))
        || !matches!(versions.as_slice(), [] | [_])
        || versions.first().is_some_and(|sent| *sent != version)
    {
        return Err(Fail::Protocol);
    }
    structured_content(&response.body)
}

/// A JSON-RPC result with `id` 1 and a successful tool result. The size cap has
/// been applied by the signing transport.
fn structured_content(body: &[u8]) -> Result<Map<String, Value>, Fail> {
    if std::str::from_utf8(body).is_err()
        || crate::server::verify::unacceptable_nesting(body, MAX_ANSWER_DEPTH)
    {
        return Err(Fail::Remote);
    }
    let Ok(Value::Object(mut message)) = serde_json::from_slice(body) else {
        return Err(Fail::Remote);
    };
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || message.get("id").and_then(Value::as_u64) != Some(1)
        || message.contains_key("error")
    {
        return Err(Fail::Remote);
    }
    let Some(Value::Object(mut result)) = message.remove("result") else {
        return Err(Fail::Remote);
    };
    if !matches!(result.get("isError"), None | Some(Value::Bool(false))) {
        return Err(Fail::Remote);
    }
    match result.remove("structuredContent") {
        Some(Value::Object(structured)) => Ok(structured),
        _ => Err(Fail::Remote),
    }
}

/// Members of an answer, each required with its type.
pub(super) struct Answer(pub(super) Map<String, Value>);

impl Answer {
    pub(super) fn from_value(value: Value) -> Result<Self, Fail> {
        match value {
            Value::Object(members) => Ok(Self(members)),
            _ => Err(Fail::Remote),
        }
    }

    pub(super) fn string(&self, name: &str) -> Result<&str, Fail> {
        self.0.get(name).and_then(Value::as_str).ok_or(Fail::Remote)
    }

    pub(super) fn boolean(&self, name: &str) -> Result<bool, Fail> {
        self.0
            .get(name)
            .and_then(Value::as_bool)
            .ok_or(Fail::Remote)
    }

    pub(super) fn integer(&self, name: &str) -> Result<i64, Fail> {
        self.0.get(name).and_then(Value::as_i64).ok_or(Fail::Remote)
    }

    /// Present, and `null` or an integer.
    pub(super) fn time(&self, name: &str) -> Result<Option<i64>, Fail> {
        match self.0.get(name) {
            Some(Value::Null) => Ok(None),
            _ => self.integer(name).map(Some),
        }
    }

    pub(super) fn list(&self, name: &str) -> Result<Vec<Answer>, Fail> {
        match self.0.get(name) {
            Some(Value::Array(items)) => items.iter().cloned().map(Self::from_value).collect(),
            _ => Err(Fail::Remote),
        }
    }
}
