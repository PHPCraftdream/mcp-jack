use std::collections::BTreeMap;

use serde_json::json;

use crate::webhook::card::WebhookKeyRecord;
use crate::webhook::codes;
use crate::webhook::receiver::body::INVALID_PARAMS;
use crate::webhook::receiver::config::{JackConfig, JackConfigBuilder, ReceiverBuilder};
use crate::webhook::receiver::errors::MAX_BODY_BYTES;
use crate::webhook::receiver::tests::{
    headers, secret, EVENT_BODY, NOW, SUBSCRIPTION_ID, WEBHOOK_ID,
};
use crate::webhook::receiver::{ReceiverConfig, ReceiverSecret};

#[test]
fn receiver_builder_defaults_match_the_historical_configuration() {
    let defaults = ReceiverConfig::default();
    assert_eq!(defaults.window, 300);
    assert_eq!(defaults.max_body, MAX_BODY_BYTES);
    assert_eq!(defaults.dedup_retention, 1200);
    assert!(!defaults.enforce_server_identity);
    assert_eq!(defaults.mcp_server_kid, None);
    assert_eq!(defaults.mcp_server_public_key, None);
    assert!(defaults.keys.is_empty());
    assert!(defaults.key_source.is_none());
    assert!(!defaults.require_webhook_key_check);
    assert_eq!(defaults.webhook_key_tool, None);
    assert!(defaults.jack.is_none());
    assert!(defaults.secrets.is_empty());
    assert!(defaults.routed.is_empty());
    let receiver = ReceiverBuilder::new().try_build().expect("valid defaults");
    let outcome = receiver.handle(NOW, &[], EVENT_BODY, |_| Ok(()));
    assert_eq!(outcome.code.as_deref(), Some(codes::MISSING_WEBHOOK_HEADER));
    assert_eq!(outcome.status, 400);

    let too_large = match ReceiverBuilder::new()
        .max_body(MAX_BODY_BYTES + 1)
        .try_build()
    {
        Ok(_) => panic!("oversized max body must be rejected"),
        Err(error) => error,
    };
    assert_eq!(too_large.http_status, 0);
    assert_eq!(too_large.code, INVALID_PARAMS);
    assert_eq!(
        too_large.message,
        "the body limit is above the profile maximum"
    );

    let valid = ReceiverBuilder::new()
        .max_body(MAX_BODY_BYTES)
        .window(defaults.window)
        .dedup_retention(defaults.dedup_retention)
        .try_build()
        .expect("historical defaults remain valid");
    assert_eq!(
        valid
            .handle(NOW, &[], EVENT_BODY, |_| Ok(()))
            .code
            .as_deref(),
        Some(codes::MISSING_WEBHOOK_HEADER)
    );
}

#[test]
fn jack_builder_defaults_match_historical_jack_defaults() {
    let default = JackConfig::default();
    assert_eq!(default.aud, "");
    assert_eq!(default.window, 30);
    assert!(default.callback_urls.is_empty());
    let built = JackConfigBuilder::new().build();
    assert_eq!(built, default);
}

#[test]
fn jack_builder_setters_configure_audience_window_and_callbacks() {
    let callbacks = BTreeMap::from([(
        SUBSCRIPTION_ID.to_owned(),
        "https://example.test/hook".to_owned(),
    )]);
    let configured = JackConfigBuilder::new()
        .audience("https://server.example")
        .window(17)
        .callback_urls(callbacks.clone())
        .build();
    assert_eq!(configured.aud, "https://server.example");
    assert_eq!(configured.window, 17);
    assert_eq!(configured.callback_urls, callbacks);
}

#[test]
fn receiver_builder_setters_affect_delivery_behavior() {
    let fixture_secret = secret();
    let receiver = ReceiverBuilder::new()
        .window(1)
        .max_body(1)
        .dedup_retention(1200)
        .enforce_server_identity(true)
        .mcp_server_kid(Some("server-key".into()))
        .mcp_server_public_key(Some("invalid-public-key".into()))
        .keys(vec![WebhookKeyRecord {
            kid: "ignored".into(),
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: "".into(),
            public_key: "".into(),
        }])
        .require_webhook_key_check(true)
        .webhook_key_tool(Some(json!({"webhook_key": "value"})))
        .secrets(vec![ReceiverSecret {
            secret: fixture_secret,
            subscription_id: Some(SUBSCRIPTION_ID.into()),
            callback_url: None,
        }])
        .routed(vec![SUBSCRIPTION_ID.into()])
        .try_build()
        .expect("settings are stored without eagerly validating delivery-specific values");
    let outcome = receiver.handle(
        NOW,
        &headers(WEBHOOK_ID, EVENT_BODY),
        EVENT_BODY,
        |_| Ok(()),
    );
    assert_eq!(outcome.status, 413);
    assert_eq!(outcome.code.as_deref(), Some(codes::BODY_TOO_LARGE));

    let no_routing = ReceiverBuilder::new()
        .secrets(vec![ReceiverSecret {
            secret: secret(),
            subscription_id: Some(SUBSCRIPTION_ID.into()),
            callback_url: None,
        }])
        .try_build()
        .expect("unset routing is valid");
    let outcome = no_routing.handle(
        NOW,
        &headers(WEBHOOK_ID, EVENT_BODY),
        EVENT_BODY,
        |_| Ok(()),
    );
    assert_eq!(
        outcome.code.as_deref(),
        Some(codes::SUBSCRIPTION_NOT_ROUTED)
    );
}

#[test]
fn receiver_builder_jack_config_makes_jack_auth_required() {
    let receiver = ReceiverBuilder::new()
        .secrets(vec![ReceiverSecret {
            secret: secret(),
            subscription_id: Some(SUBSCRIPTION_ID.into()),
            callback_url: None,
        }])
        .routed(vec![SUBSCRIPTION_ID.into()])
        .jack(JackConfigBuilder::new().audience("aud").build())
        .try_build()
        .expect("valid Jack receiver");
    let outcome = receiver.handle(
        NOW,
        &headers(WEBHOOK_ID, EVENT_BODY),
        EVENT_BODY,
        |_| Ok(()),
    );
    assert_eq!(outcome.status, 401);
    assert_eq!(outcome.code.as_deref(), Some(codes::MISSING_JACK_AUTH));
}

#[test]
fn receiver_builder_window_and_dedup_setters_affect_delivery_behavior() {
    let window_receiver = ReceiverBuilder::new()
        .window(1)
        .secrets(vec![ReceiverSecret {
            secret: secret(),
            subscription_id: Some(SUBSCRIPTION_ID.into()),
            callback_url: None,
        }])
        .routed(vec![SUBSCRIPTION_ID.into()])
        .try_build()
        .expect("configured receiver");
    let outcome = window_receiver.handle(
        NOW + 10,
        &headers(WEBHOOK_ID, EVENT_BODY),
        EVENT_BODY,
        |_| Ok(()),
    );
    assert_eq!(outcome.code.as_deref(), Some(codes::STALE_TIMESTAMP));
}

#[test]
fn receiver_builder_try_build_preserves_old_validation_error() {
    let error = match ReceiverBuilder::new()
        .max_body(MAX_BODY_BYTES + 1)
        .try_build()
    {
        Ok(_) => panic!("the previous Receiver::new validation must remain"),
        Err(error) => error,
    };
    assert_eq!(error.http_status, 0);
    assert_eq!(error.code, INVALID_PARAMS);
    assert_eq!(error.message, "the body limit is above the profile maximum");
}

#[test]
fn receiver_config_debug_hides_the_tool_result_and_the_secret() {
    let config = crate::webhook::receiver::config::ReceiverConfig {
        webhook_key_tool: Some(json!({"d": "private-marker"})),
        secrets: vec![ReceiverSecret {
            secret: secret(),
            subscription_id: Some(SUBSCRIPTION_ID.into()),
            callback_url: None,
        }],
        ..Default::default()
    };
    let text = format!("{config:?}");
    assert!(text.contains("ToolResult"), "{text}");
    assert!(!text.contains("private-marker"), "{text}");
    assert!(text.contains("<redacted>"), "{text}");
}

/// The window is at most 300 s and the retention at least 1200 s
/// (spec 06 R3.9, R3.16).
#[test]
fn limits_weaker_than_the_profile_are_refused() {
    for (window, valid) in [
        (-1, false),
        (0, false),
        (1, true),
        (300, true),
        (301, false),
    ] {
        let built = ReceiverBuilder::new().window(window).try_build();
        assert_eq!(built.is_ok(), valid, "window {window}");
    }
    for (retention, valid) in [(-1, false), (1199, false), (1200, true), (i64::MAX, true)] {
        let built = ReceiverBuilder::new()
            .dedup_retention(retention)
            .try_build();
        assert_eq!(built.is_ok(), valid, "retention {retention}");
    }
}

/// The Jack window is never more than 120 s (spec 06 R4.4).
#[test]
fn a_jack_window_outside_1_to_120_seconds_is_refused() {
    for (window, valid) in [
        (0, false),
        (1, true),
        (120, true),
        (121, false),
        (-1, false),
    ] {
        let built = ReceiverBuilder::new()
            .jack(
                JackConfigBuilder::new()
                    .audience("aud")
                    .window(window)
                    .build(),
            )
            .try_build();
        assert_eq!(built.is_ok(), valid, "window {window}");
    }
}

/// A secret bound by its challenge verifies the first event without a
/// configured callback url, and a rotated tool result reaches the running
/// receiver (spec 06 R4.3, R5.6, R7.4, R7.6).
#[test]
fn a_challenge_bound_secret_verifies_the_next_event_and_the_tool_result_is_live() {
    use crate::encoding::{encode_b64url, key_id};
    use crate::user_key::ServerSigningKey;
    use crate::webhook::card::WebhookKeyRecord;
    use crate::webhook::receiver::tests::{
        headers, secret, verification_body, EVENT_BODY, NOW, OTHER_WEBHOOK_ID, SUBSCRIPTION_ID,
        TIMESTAMP, WEBHOOK_ID,
    };
    use crate::webhook::w1::{self, JackSigningParts};

    const CALLBACK: &str = "https://hooks.example.test/hooks/alice";
    let key = ServerSigningKey::from_bytes(&[1; 32]);
    let raw = key.verifying_key().to_bytes();
    let record = WebhookKeyRecord {
        kid: key_id(&raw),
        kty: "OKP".to_owned(),
        crv: "Ed25519".to_owned(),
        x: encode_b64url(&raw),
        public_key: encode_b64url(&raw),
    };
    let jwk = json!({"kty": record.kty, "crv": record.crv, "x": record.x, "kid": record.kid});
    let tool =
        |keys: serde_json::Value| Some(json!({"webhook_key": {"signing_keys": {"keys": keys}}}));
    let receiver = ReceiverBuilder::new()
        .keys(vec![record.clone()])
        .jack(JackConfigBuilder::new().audience("aud").build())
        .require_webhook_key_check(true)
        .webhook_key_tool(tool(json!([jwk])))
        .secrets(vec![crate::webhook::receiver::ReceiverSecret {
            secret: secret(),
            subscription_id: None,
            callback_url: Some(CALLBACK.to_owned()),
        }])
        .try_build()
        .expect("valid receiver");
    let deliver = |id: &str, body: &[u8]| {
        let mut signed = headers(id, body);
        let parts = JackSigningParts {
            aud: "aud",
            subscription_id: SUBSCRIPTION_ID,
            webhook_id: id,
            timestamp: TIMESTAMP,
            callback_url: CALLBACK,
            body,
        };
        signed.push((
            "Jack-Webhook-Auth".to_owned(),
            w1::sign(&key, &record.kid, &parts),
        ));
        receiver.handle(NOW, &signed, body, |_| Ok(()))
    };
    let challenge = deliver(OTHER_WEBHOOK_ID, &verification_body());
    assert_eq!(challenge.status, 200, "{:?}", challenge.code);

    receiver.set_webhook_key_tool(tool(json!([])));
    let refused = deliver(WEBHOOK_ID, EVENT_BODY);
    assert_eq!(
        refused.code.as_deref(),
        Some(crate::webhook::codes::WEBHOOK_KEY_MISMATCH)
    );
    receiver.set_webhook_key_tool(tool(json!([jwk])));
    let accepted = deliver(WEBHOOK_ID, EVENT_BODY);
    assert_eq!(accepted.status, 200, "{:?}", accepted.code);
}
