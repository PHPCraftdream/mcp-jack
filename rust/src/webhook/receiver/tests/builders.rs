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
        .window(0)
        .max_body(1)
        .dedup_retention(0)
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
        .window(0)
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
