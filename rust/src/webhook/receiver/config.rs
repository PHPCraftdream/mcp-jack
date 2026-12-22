//! The configuration of the framework-neutral receiver (spec 06 section 3,
//! R3.1-R3.18, plus R5.6, R7.6 and R4.5/R4.6).
//!
//! Every field is a plain value: an audience, a window in seconds, the static
//! accepted card keys or the rotating key source that replaces them, the Jack
//! signing keys, the delivery secrets and the subscription ids the receiver
//! was told to route. Nothing here performs I/O and nothing here holds a
//! clock, so the same configuration produces the same answers on every call
//! (spec 06 section 3, R7.1-R7.4).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::webhook::card::keys::KeySource;
use crate::webhook::card::WebhookKeyRecord;
use crate::webhook::encoding::WebhookSecret;

/// The freshness window used when the configuration names none, in seconds
/// (spec 06 R3.9).
const DEFAULT_WINDOW: i64 = 300;

/// The body limit used when the configuration names none, in bytes
/// (spec 06 R1.2, R3.6).
const DEFAULT_MAX_BODY: usize = super::errors::MAX_BODY_BYTES;

/// How long an accepted `webhook-id` is remembered when the configuration
/// names no retention, in seconds (spec 06 R3.16).
const DEFAULT_DEDUP_RETENTION: i64 = 1200;

/// The Jack window used when the configuration names none, in seconds
/// (spec 06 R4.4).
const DEFAULT_JACK_WINDOW: i64 = 30;

/// A monotonic clock reading, used to measure how long an enqueue ran.
pub(crate) type MonotonicClock = Arc<dyn Fn() -> Duration + Send + Sync>;

/// The Jack `w1` settings of a receiver (spec 06 R4.2-R4.6).
///
/// A configured [`JackConfig`] makes the `Jack-Webhook-Auth` header required
/// on every delivery (spec 06 R4.6); a receiver without one ignores the
/// header entirely, its grammar included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JackConfig {
    pub(crate) aud: String,
    pub(crate) window: i64,
    pub(crate) callback_urls: BTreeMap<String, String>,
}

/// Builder for Jack webhook authentication settings.
pub struct JackConfigBuilder {
    config: JackConfig,
}

impl JackConfigBuilder {
    /// Starts with [`JackConfig::default`].
    pub fn new() -> Self {
        Self {
            config: JackConfig::default(),
        }
    }
    /// Sets the Jack audience.
    pub fn audience(mut self, value: impl Into<String>) -> Self {
        self.config.aud = value.into();
        self
    }
    /// Sets the freshness window in seconds, 1 to 120 (spec 06 R4.4); the
    /// receiver refuses any other value when it is built.
    pub fn window(mut self, value: i64) -> Self {
        self.config.window = value;
        self
    }
    /// Sets callback urls by subscription id.
    pub fn callback_urls(mut self, value: BTreeMap<String, String>) -> Self {
        self.config.callback_urls = value;
        self
    }
    /// Produces the configured Jack settings.
    pub fn build(self) -> JackConfig {
        self.config
    }
}

impl Default for JackConfig {
    /// Returns the R4.4 defaults: an empty audience, the 30 s window and no
    /// known callback urls (spec 06 R4.4).
    fn default() -> Self {
        Self {
            aud: String::new(),
            window: DEFAULT_JACK_WINDOW,
            callback_urls: BTreeMap::new(),
        }
    }
}

/// One delivery secret of a receiver (spec 06 R3.7, R5.6).
///
/// A registered entry carries the `subscription_id` it belongs to; a pending
/// entry keeps `None` until a verification envelope binds it, and then keeps
/// the `callback_url` it was registered with (spec 06 R5.6).
#[derive(Debug, Clone)]
pub struct ReceiverSecret {
    /// The decoded `whsec_` secret, never rendered (spec 06 R2.1).
    pub secret: WebhookSecret,
    /// The subscription id this secret is registered for, or `None` for a
    /// pending entry of section 5 (spec 06 R3.7, R5.6).
    pub subscription_id: Option<String>,
    /// The callback url the pending entry expects its challenge under
    /// (spec 06 R5.6).
    pub callback_url: Option<String>,
}

/// The configuration of one [`super::Receiver`] (spec 06 section 3).
///
/// The defaults are the ones the reference receiver applies: a 300 s window,
/// the 262144-byte body limit, a 1200 s dedup retention, no enforced server
/// identity, no accepted keys, no key source, no Jack settings, no secrets and
/// no routed ids (spec 06 R1.2, R3.6, R3.9, R3.14, R3.16, R4.6, R5.6, R7.1).
///
/// [`Debug`] is written by hand because [`KeySource`] is a trait object
/// without one; the source renders as a fixed marker, never as the keys it
/// reported (spec 06 R7.1).
#[derive(Clone)]
pub struct ReceiverConfig {
    /// The freshness window on the receiver clock, in seconds
    /// (spec 06 R3.9). Defaults to 300.
    pub(crate) window: i64,
    pub(crate) max_body: usize,
    pub(crate) dedup_retention: i64,
    pub(crate) enforce_server_identity: bool,
    pub(crate) mcp_server_kid: Option<String>,
    pub(crate) mcp_server_public_key: Option<String>,
    pub(crate) keys: Vec<WebhookKeyRecord>,
    pub(crate) key_source: Option<Arc<dyn KeySource>>,
    pub(crate) require_webhook_key_check: bool,
    pub(crate) webhook_key_tool: Option<Value>,
    pub(crate) jack: Option<JackConfig>,
    pub(crate) secrets: Vec<ReceiverSecret>,
    pub(crate) routed: Vec<String>,
    /// `None` means [`std::time::Instant`].
    pub(crate) monotonic_clock: Option<MonotonicClock>,
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            window: DEFAULT_WINDOW,
            max_body: DEFAULT_MAX_BODY,
            dedup_retention: DEFAULT_DEDUP_RETENTION,
            enforce_server_identity: false,
            mcp_server_kid: None,
            mcp_server_public_key: None,
            keys: Vec::new(),
            key_source: None,
            require_webhook_key_check: false,
            webhook_key_tool: None,
            jack: None,
            secrets: Vec::new(),
            routed: Vec::new(),
            monotonic_clock: None,
        }
    }
}

/// Builder for a webhook receiver, initialized with [`ReceiverConfig::default`].
pub struct ReceiverBuilder {
    config: ReceiverConfig,
}

impl ReceiverBuilder {
    pub fn new() -> Self {
        Self {
            config: ReceiverConfig::default(),
        }
    }
    /// The freshness window in seconds, 1 to 300 (spec 06 R3.9);
    /// [`Self::try_build`] refuses any other value. A window under 300 s is
    /// local policy: it can refuse deliveries the profile allows.
    pub fn window(mut self, value: i64) -> Self {
        self.config.window = value;
        self
    }
    pub fn max_body(mut self, value: usize) -> Self {
        self.config.max_body = value;
        self
    }
    /// How long an accepted id is remembered, at least 1200 s (spec 06 R3.16),
    /// counted from the successful enqueue. Sample `now` right before
    /// `handle`: time spent before the call is not measured.
    pub fn dedup_retention(mut self, value: i64) -> Self {
        self.config.dedup_retention = value;
        self
    }
    pub fn enforce_server_identity(mut self, value: bool) -> Self {
        self.config.enforce_server_identity = value;
        self
    }
    pub fn mcp_server_kid(mut self, value: Option<String>) -> Self {
        self.config.mcp_server_kid = value;
        self
    }
    pub fn mcp_server_public_key(mut self, value: Option<String>) -> Self {
        self.config.mcp_server_public_key = value;
        self
    }
    pub fn keys(mut self, value: Vec<WebhookKeyRecord>) -> Self {
        self.config.keys = value;
        self
    }
    pub fn key_source(mut self, value: Option<Arc<dyn KeySource>>) -> Self {
        self.config.key_source = value;
        self
    }
    /// Compares the card keys with the tool result. It does not replace control
    /// of where the Server Card comes from (same origin, cache lifetime).
    pub fn require_webhook_key_check(mut self, value: bool) -> Self {
        self.config.require_webhook_key_check = value;
        self
    }
    pub fn webhook_key_tool(mut self, value: Option<Value>) -> Self {
        self.config.webhook_key_tool = value;
        self
    }
    pub fn jack(mut self, value: JackConfig) -> Self {
        self.config.jack = Some(value);
        self
    }
    pub fn secrets(mut self, value: Vec<ReceiverSecret>) -> Self {
        self.config.secrets = value;
        self
    }
    pub fn routed(mut self, value: Vec<String>) -> Self {
        self.config.routed = value;
        self
    }
    /// Replaces the monotonic clock that measures the time from the start of
    /// `handle` to acceptance.
    pub fn monotonic_clock(mut self, value: Arc<dyn Fn() -> Duration + Send + Sync>) -> Self {
        self.config.monotonic_clock = Some(value);
        self
    }
    pub fn try_build(self) -> Result<super::state::Receiver, crate::webhook::WebhookError> {
        super::state::Receiver::new(self.config)
    }
}

impl Default for ReceiverBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for JackConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ReceiverConfig {
    /// Renders every plain field, and the presence of a key source and of the
    /// raw tool result as fixed markers, so a log line never carries what
    /// they reported (spec 06 R7.1, R7.6).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiverConfig")
            .field("window", &self.window)
            .field("max_body", &self.max_body)
            .field("dedup_retention", &self.dedup_retention)
            .field("enforce_server_identity", &self.enforce_server_identity)
            .field("mcp_server_kid", &self.mcp_server_kid)
            .field("mcp_server_public_key", &self.mcp_server_public_key)
            .field("keys", &self.keys)
            .field("key_source", &self.key_source.as_ref().map(|_| "KeySource"))
            .field("require_webhook_key_check", &self.require_webhook_key_check)
            .field(
                "webhook_key_tool",
                &self.webhook_key_tool.as_ref().map(|_| "ToolResult"),
            )
            .field("jack", &self.jack)
            .field("secrets", &self.secrets)
            .field("routed", &self.routed)
            .finish()
    }
}

#[cfg(test)]
mod builder_tests {
    use super::*;
    use crate::webhook::card::keys::KeySnapshot;

    struct EmptyKeys;
    impl KeySource for EmptyKeys {
        fn snapshot(&self, _: i64) -> KeySnapshot {
            KeySnapshot::empty()
        }
    }

    #[test]
    fn receiver_builder_new_holds_each_historical_default() {
        let builder = ReceiverBuilder::new();
        let config = &builder.config;
        assert_eq!(config.window, DEFAULT_WINDOW);
        assert_eq!(config.max_body, DEFAULT_MAX_BODY);
        assert_eq!(config.dedup_retention, DEFAULT_DEDUP_RETENTION);
        assert!(!config.enforce_server_identity);
        assert_eq!(config.mcp_server_kid, None);
        assert_eq!(config.mcp_server_public_key, None);
        assert!(config.keys.is_empty());
        assert!(config.key_source.is_none());
        assert!(!config.require_webhook_key_check);
        assert_eq!(config.webhook_key_tool, None);
        assert!(config.jack.is_none());
        assert!(config.secrets.is_empty());
        assert!(config.routed.is_empty());
    }

    #[test]
    fn receiver_builder_setters_assign_every_config_field() {
        let key = WebhookKeyRecord {
            kid: "kid-1".into(),
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: "x-1".into(),
            public_key: "public-1".into(),
        };
        let secret = ReceiverSecret {
            secret: WebhookSecret::parse("whsec_+Zzlgla8N3pwerY+qnV84RsV/0dtERRT")
                .expect("fixture secret"),
            subscription_id: Some("sub-1".into()),
            callback_url: Some("https://example.test/hook".into()),
        };
        let jack = JackConfigBuilder::new()
            .audience("aud-1")
            .window(19)
            .build();
        let builder = ReceiverBuilder::new()
            .window(41)
            .max_body(1024)
            .dedup_retention(53)
            .enforce_server_identity(true)
            .mcp_server_kid(Some("server-kid".into()))
            .mcp_server_public_key(Some("server-public".into()))
            .keys(vec![key.clone()])
            .key_source(Some(Arc::new(EmptyKeys)))
            .require_webhook_key_check(true)
            .webhook_key_tool(Some(serde_json::json!({"tool":"marker"})))
            .jack(jack.clone())
            .secrets(vec![secret])
            .routed(vec!["route-1".into()]);
        let config = &builder.config;
        assert_eq!(config.window, 41);
        assert_eq!(config.max_body, 1024);
        assert_eq!(config.dedup_retention, 53);
        assert!(config.enforce_server_identity);
        assert_eq!(config.mcp_server_kid.as_deref(), Some("server-kid"));
        assert_eq!(
            config.mcp_server_public_key.as_deref(),
            Some("server-public")
        );
        assert_eq!(config.keys, vec![key]);
        assert!(config.key_source.is_some());
        assert!(config.require_webhook_key_check);
        assert_eq!(
            config.webhook_key_tool,
            Some(serde_json::json!({"tool":"marker"}))
        );
        assert_eq!(config.jack.as_ref(), Some(&jack));
        assert_eq!(config.secrets.len(), 1);
        assert_eq!(config.secrets[0].subscription_id.as_deref(), Some("sub-1"));
        assert_eq!(
            config.secrets[0].callback_url.as_deref(),
            Some("https://example.test/hook")
        );
        assert_eq!(config.routed, vec!["route-1"]);
    }
}
