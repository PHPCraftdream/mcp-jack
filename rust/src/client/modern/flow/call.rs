//! `Client::call`: one signed, verified request for any MCP method, over the
//! same era flow as `tools/call` (spec 04 section 6).

use serde_json::{json, Map, Value};

use super::{
    check_era, is_header_mismatch, legacy_exchange, lock_modern, map_reply_failure, next_id,
    offers_legacy, refresh_event_catalog, refresh_tool_catalog, renegotiate_legacy,
    resolve_auto_era, send_modern_with, send_rpc, session_headers,
};
use crate::client::error::{ClientError, RpcError};
use crate::client::modern::{ClientEra, EventCatalog, ToolCatalog};
use crate::client::rpc::{Client, JsonRpcError};
use crate::client::transport::HttpResponse;
use crate::modern::Era;

impl Client {
    /// Sends one signed, response-verified JSON-RPC request for any MCP method
    /// and returns its `result` member as received (Go: `Client.Call`; TS:
    /// `ModernClient.call`). `isError` and `structuredContent` are not
    /// interpreted; use [`Client::call_tool`] for that.
    ///
    /// `method` must be non-empty without control characters; `params` must be
    /// a JSON object, `None` sends `{}`. The request follows the client's era
    /// like a tool call: modern requests add `params._meta` (replacing a
    /// caller's one) and the mirror headers, and require a string
    /// `params.name` or `params.uri` where the method mirrors it.
    ///
    /// In the modern era `tools/call` and the `events/*` methods that name a
    /// catalog entry project `Mcp-Param-*` from the cached catalog
    /// ([`Client::refresh_tool_catalog`], [`Client::refresh_event_catalog`]) and
    /// retry once after `-32020`; `tools/list` and `events/list` results drop
    /// invalid definitions (`C5`, `C11`). A legacy session `404` is never
    /// replayed.
    ///
    /// # Errors
    ///
    /// [`ClientError::Rpc`] for a verified JSON-RPC error,
    /// [`ClientError::Http`] for another verified non-2xx answer; an unsigned
    /// or wrongly signed response is an error and its body is not returned.
    pub fn call(&self, method: &str, params: Option<&Value>) -> Result<Value, ClientError> {
        if method.is_empty() || method.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ClientError::Client(
                "jack client: invalid JSON-RPC method".to_owned(),
            ));
        }
        let empty = Value::Object(Map::new());
        let params = params.unwrap_or(&empty);
        if !params.is_object() {
            return Err(ClientError::Client(
                "jack client: params must be a JSON object".to_owned(),
            ));
        }
        match self.era {
            ClientEra::Legacy => result_of(method, direct_legacy(self, method, params)?, false),
            ClientEra::Modern => result_of(method, modern(self, method, params)?, true),
            ClientEra::Auto => match resolve_auto_era(self, None, None)? {
                Era::Modern => {
                    let resp = modern(self, method, params)?;
                    if !offers_legacy(&resp) {
                        return result_of(method, resp, true);
                    }
                    // A verified version refusal: the request did not run.
                    renegotiate_legacy(self, None, None)?;
                    result_of(method, legacy(self, method, params)?, false)
                }
                Era::Legacy => result_of(method, legacy(self, method, params)?, false),
            },
        }
    }
}

/// The one-shot request of an explicitly legacy client: no lifecycle headers.
fn direct_legacy(
    client: &Client,
    method: &str,
    params: &Value,
) -> Result<HttpResponse, ClientError> {
    let text = params.to_string();
    send_rpc(
        client,
        None,
        None,
        Some(next_id(client)),
        method,
        &text,
        &[],
    )
}

/// One request over the legacy session an `Auto` probe negotiated.
fn legacy(client: &Client, method: &str, params: &Value) -> Result<HttpResponse, ClientError> {
    let text = params.to_string();
    legacy_exchange(client, None, None, |version, session| {
        send_rpc(
            client,
            None,
            None,
            Some(next_id(client)),
            method,
            &text,
            &session_headers(version, session),
        )
    })
}

/// The catalog a method projects its `Mcp-Param-*` headers from.
#[derive(Clone, Copy)]
enum Catalog {
    Tools,
    Events,
}

impl Catalog {
    fn of(method: &str) -> Option<Self> {
        match method {
            "tools/call" => Some(Catalog::Tools),
            "events/poll" | "events/stream" | "events/subscribe" | "events/unsubscribe" => {
                Some(Catalog::Events)
            }
            _ => None,
        }
    }

    fn is_cached(self, client: &Client) -> bool {
        let state = lock_modern(client);
        match self {
            Catalog::Tools => !state.tools.entries().is_empty(),
            Catalog::Events => !state.events.entries().is_empty(),
        }
    }

    fn project(
        self,
        client: &Client,
        name: &str,
        arguments: &Value,
    ) -> Result<Vec<(String, String)>, ClientError> {
        let state = lock_modern(client);
        match self {
            Catalog::Tools => state.tools.project(name, arguments),
            Catalog::Events => state.events.project(name, arguments),
        }
        .map_err(|e| ClientError::Client(format!("jack client: {e}")))
    }

    fn refresh(self, client: &Client) -> Result<(), ClientError> {
        match self {
            Catalog::Tools => refresh_tool_catalog(client),
            Catalog::Events => refresh_event_catalog(client),
        }
    }
}

/// One modern request with the `C6` projection and the `C10`/`C12` resync.
fn modern(client: &Client, method: &str, params: &Value) -> Result<HttpResponse, ClientError> {
    let target = Catalog::of(method).zip(params.get("name").and_then(Value::as_str));
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let projected = match target {
        Some((catalog, name)) => catalog.project(client, name, &arguments)?,
        None => Vec::new(),
    };
    let resync = target.filter(|(catalog, _)| catalog.is_cached(client));
    let mut resp = send_modern_with(client, None, None, method, params, &projected)?;
    if let Some((catalog, name)) = resync {
        if is_header_mismatch(&resp) {
            catalog.refresh(client)?;
            let projected = catalog.project(client, name, &arguments)?;
            resp = send_modern_with(client, None, None, method, params, &projected)?;
        }
    }
    check_era(client, &resp, Era::Modern);
    Ok(resp)
}

/// The `result` of a verified reply; a modern catalog listing is filtered.
fn result_of(method: &str, resp: HttpResponse, modern: bool) -> Result<Value, ClientError> {
    if let Some(error) = map_reply_failure(&resp) {
        return Err(error);
    }
    // Fixed: a parser's message can quote the answer, decrypted content included.
    let decode_error = |_: serde_json::Error| {
        ClientError::Client("jack client: decoding json-rpc response".to_owned())
    };
    let mut wire: Map<String, Value> = serde_json::from_slice(&resp.body).map_err(decode_error)?;
    if let Some(error) = wire.remove("error").filter(|e| !e.is_null()) {
        let error: JsonRpcError = serde_json::from_value(error).map_err(decode_error)?;
        return Err(ClientError::Rpc(RpcError {
            code: error.code,
            message: error.message,
            data: error.data,
        }));
    }
    let mut result = wire.remove("result").ok_or_else(|| {
        ClientError::Client(
            "jack client: json-rpc response has neither result nor error".to_owned(),
        )
    })?;
    if modern {
        filter_listing(method, &mut result);
    }
    Ok(result)
}

/// Drops the definitions `C5`/`C11` exclude from a listing result.
fn filter_listing(method: &str, result: &mut Value) {
    let (member, valid) = match method {
        "tools/list" => ("tools", ToolCatalog::from_tools_list(result).definitions()),
        "events/list" => (
            "events",
            EventCatalog::from_events_list(result)
                .entries()
                .iter()
                .map(|entry| entry.descriptor.clone())
                .collect(),
        ),
        _ => return,
    };
    if let Some(entries) = result.get_mut(member).filter(|v| v.is_array()) {
        *entries = Value::Array(valid);
    }
}
