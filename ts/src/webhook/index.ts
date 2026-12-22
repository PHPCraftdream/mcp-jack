/**
 * This module supplies the webhook building blocks of spec 06: subscription key and id derivation, TTL grant,
 * active-secret selection, envelopes, sender, receiver, endpoint verification, the hardened delivery path and Server Card discovery.
 * The wrapped MCP server owns subscriptions, events and cursors, so the SDK deliberately provides no subscription store
 * and no authenticated subscribe/unsubscribe endpoint.
 *
 * Two duties stay with the application, and nothing here performs them:
 * - Rate limiting of endpoint verification per destination host (R5.12, SHOULD). The sender may send a well-known GET
 *   and challenge POSTs for every message of an unverified pair; limit them before calling it, or in the injected
 *   resolver or transport.
 * - Publishing webhook keys (R7.6). `WebhookKeyTool` does not read the Server Card: whoever configures it and
 *   publishes the card must give it a subset of the card keys, preferably from one source.
 */
export * from "./crypto/primitives.js";
export * from "./crypto/signatures.js";
export * from "./ssrf/tables.js";
export * from "./ssrf/address.js";
export * from "./ssrf/url.js";
export * from "./ssrf/delivery.js";
export * from "./subscription/canonical.js";
export * from "./subscription/lifecycle.js";
export * from "./receiver/envelope.js";
export * from "./receiver/core.js";
export * from "./receiver/adapter.js";
export * from "./verification/nonce.js";
export * from "./verification/allowlist.js";
export * from "./verification/document.js";
export * from "./verification/routes.js";
export * from "./card/remote.js";
export * from "./card/jwk.js";
export * from "./card/fetch.js";
export * from "./card/source.js";
export * from "./ssrf/client.js";
export * from "./sender/message.js";
export * from "./sender/delivery.js";
export * from "./native/webhook-key-tool.js";
