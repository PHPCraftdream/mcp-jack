//! The client program.

use std::io::BufRead as _;
use std::sync::Arc;

use serde_json::{json, Value};

use mcp_jack::client::http_transport::HttpTransport;
use mcp_jack::client::signer::InMemorySigner;
use mcp_jack::client::transport::{
    HttpRequest, HttpResponse, OpenStreamResult, SigningTransport, Transport as _, TransportError,
};
use mcp_jack::client::EncryptingTransport;
use mcp_jack::encoding::decode_b64url_fixed;

use super::{emit, fail, mode, need, seed};

#[derive(serde::Deserialize)]
struct Operation {
    op: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
}

fn failure(error: &TransportError) -> Value {
    eprintln!("encryption client: {error}");
    let code = match error {
        TransportError::Protocol(e) => e.code.as_str(),
        _ => "error",
    };
    json!({"status": null, "code": code})
}

fn answer(response: &HttpResponse) -> Value {
    let body = String::from_utf8_lossy(&response.body);
    let code = (response.status >= 400)
        .then(|| serde_json::from_str::<Value>(&body).ok())
        .flatten()
        .map(|refusal| refusal["error"]["code"].clone());
    json!({
        "status": response.status,
        "code": code,
        "body": body,
        "session": response.header_values("Mcp-Session-Id").first(),
    })
}

fn run_one(transport: &EncryptingTransport<HttpTransport>, url: &str, op: Operation) -> Value {
    let request = HttpRequest {
        method: if op.op == "get" { "GET" } else { "POST" }.to_owned(),
        url: url.to_owned(),
        headers: op.headers,
        body: op.body.into_bytes(),
    };
    if op.op != "stream" {
        return match transport.round_trip(request) {
            Ok(response) => answer(&response),
            Err(error) => failure(&error),
        };
    }
    match transport.open_stream(request) {
        Ok(OpenStreamResult::Response(response)) => answer(&response),
        Ok(OpenStreamResult::Stream(stream)) => {
            let mut messages = Vec::new();
            let mut code = None;
            for message in stream {
                match message {
                    Ok(data) => messages.push(data),
                    Err(error) => {
                        code = Some(error.code.as_str());
                        break;
                    }
                }
            }
            json!({"status": 200, "code": code, "messages": messages})
        }
        Err(error) => failure(&error),
    }
}

pub fn run() -> ! {
    let url = need("--url");
    let signer = InMemorySigner::from_seed(&seed("--seed-hex")).unwrap_or_else(|e| fail(e));
    let pin: [u8; 32] = decode_b64url_fixed(&need("--server-public-key"), 32)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .unwrap_or_else(|| fail("--server-public-key must be 32 bytes"));
    let http = HttpTransport::new().unwrap_or_else(|e| fail(e));
    let signing = SigningTransport::new(http, need("--aud"), Arc::new(signer), pin);
    let transport = EncryptingTransport::new(signing, mode());
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap_or_else(|e| fail(e));
        let op = serde_json::from_str(&line).unwrap_or_else(|e| fail(e));
        emit(&run_one(&transport, &url, op));
    }
    std::process::exit(0)
}
