//! `webhooks send <key-file> <callback-url> <whsec-file>` and
//! `webhooks receive <webhook-public-key> <callback-url> <whsec-file>`.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use mcp_jack::encoding::{decode_b64url_fixed, encode_b64url, key_id};
use mcp_jack::user_key::ServerSigningKey;
use mcp_jack::webhook::card::jwk::accept_jwk_set;
use mcp_jack::webhook::encoding::WebhookSecret;
use mcp_jack::webhook::http::{
    accept, Clock, HttpsTransport, OutgoingMessage, SendOutcome, SenderBuilder, SystemResolver,
};
use mcp_jack::webhook::receiver::{JackConfigBuilder, Receiver, ReceiverBuilder, ReceiverSecret};
use mcp_jack::webhook::subscription::subscription_key;
use mcp_jack::webhook::verification::gate::EndpointGate;
use mcp_jack::webhook::MessageKind;
use serde_json::json;

const AUD: &str = "https://receiver.example.test";
const PRINCIPAL: &str = "alice";
const EVENT: &str = "build.finished";

struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as i64)
    }
    fn sleep_until_ms(&self, at_ms: i64) {
        let wait = at_ms.saturating_sub(self.now_ms()).max(0);
        std::thread::sleep(Duration::from_millis(wait as u64));
    }
}

/// Sender side. `seed` belongs to a dedicated webhook key, never the server response key.
fn send(seed: &[u8], callback_url: &str, whsec: &str) -> Result<SendOutcome, Box<dyn Error>> {
    let key = Arc::new(ServerSigningKey::from_seed(seed)?);
    let kid = key.kid().to_owned();
    println!("webhook public key: {}", encode_b64url(&key.public_key()));
    let subscription = subscription_key(PRINCIPAL, callback_url, EVENT, None)?;
    // HTTPS only, private addresses refused, no redirects.
    let sender = SenderBuilder::new(
        Arc::new(HttpsTransport::new()?),
        Arc::new(SystemResolver::new()?),
        Arc::new(SystemClock),
        // Empty allowlist: the endpoint must answer a challenge before it gets events.
        Arc::new(EndpointGate::new(Vec::new(), Some(3_600_000))),
    )
    .build();
    let event = json!({
        "eventId": "evt-1", "name": EVENT, "timestamp": "2026-01-01T00:00:00Z",
        "data": { "ok": true }, "cursor": null,
    });
    // Blocks while it retries by the spec schedule (up to 900 seconds).
    Ok(sender.deliver(&OutgoingMessage {
        principal: PRINCIPAL.to_owned(),
        url: callback_url.to_owned(),
        subscription_id: subscription.id,
        kind: MessageKind::Event,
        body: event.to_string().into_bytes(),
        secrets: vec![WebhookSecret::parse(whsec)?], // chosen by the subscriber
        signing_keys: vec![(kid.clone(), Arc::clone(&key))],
        aud: Some(AUD.to_owned()),
        jack_signing: Some((kid, key)),
        expires_at_ms: None,
    }))
}

/// Receiver side: pins the sender's public key and one subscription.
fn receiver(public_key: &str, callback_url: &str, whsec: &str) -> Result<Receiver, Box<dyn Error>> {
    let kid = key_id(&decode_b64url_fixed(public_key, 32)?);
    let jwk = json!({ "kty": "OKP", "crv": "Ed25519", "x": public_key, "kid": kid });
    let keys = accept_jwk_set(Some(&json!({ "keys": [jwk] })), None, None).accepted;
    let id = subscription_key(PRINCIPAL, callback_url, EVENT, None)?.id;
    let jack = JackConfigBuilder::new()
        .audience(AUD)
        .callback_urls(BTreeMap::from([(id.clone(), callback_url.to_owned())]))
        .build();
    Ok(ReceiverBuilder::new()
        .keys(keys)
        .secrets(vec![ReceiverSecret {
            secret: WebhookSecret::parse(whsec)?,
            subscription_id: Some(id.clone()),
            callback_url: Some(callback_url.to_owned()),
        }])
        .routed(vec![id])
        .jack(jack)
        .try_build()?)
}

/// Serve it behind HTTPS at the callback URL.
async fn serve(receiver: Receiver) -> Result<(), Box<dyn Error>> {
    let receiver = Arc::new(receiver);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8443").await?;
    let connections = Arc::new(tokio::sync::Semaphore::new(64));
    loop {
        let permit = Arc::clone(&connections).acquire_owned().await?;
        let (stream, _) = listener.accept().await?;
        let receiver = Arc::clone(&receiver);
        let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
            let receiver = Arc::clone(&receiver);
            async move {
                let now = SystemClock.now_ms() / 1000;
                let reply = accept(&receiver, now, request, |events| {
                    // Store the events durably before returning `Ok`.
                    println!("{} event(s)", events.len());
                    Ok(())
                })
                .await;
                Ok::<_, Infallible>(reply.map(Full::new))
            }
        });
        tokio::spawn(async move {
            let mut http = http1::Builder::new();
            http.keep_alive(false);
            let connection = http.serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(Duration::from_secs(30), connection).await;
            drop(permit);
        });
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["send", key, url, whsec] => {
            let outcome = send(&fs::read(key)?, url, fs::read_to_string(whsec)?.trim())?;
            println!("{outcome:?}");
            Ok(())
        }
        ["receive", public_key, url, whsec] => {
            let receiver = receiver(public_key, url, fs::read_to_string(whsec)?.trim())?;
            tokio::runtime::Runtime::new()?.block_on(serve(receiver))
        }
        _ => Err("usage: webhooks send|receive <key> <callback-url> <whsec-file>".into()),
    }
}
