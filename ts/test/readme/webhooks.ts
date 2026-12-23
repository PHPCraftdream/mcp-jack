import { createServer } from "node:http";
import {
  EndpointVerifier, HardenedTransport, WebhookReceiver, WebhookSender, acceptJwkSet, createNodeHandler, encodeBase64URL,
  eventMessage, parseWhsec, subscriptionKey, webhookSigningKeyFromSeed,
} from "mcp-jack";

const AUD = "https://receiver.example.test";

/** The public JWK of the webhook signing key, for the receiver (and your Server Card). */
export function webhookJwk(webhookSeed: Uint8Array) {
  const key = webhookSigningKeyFromSeed(webhookSeed);
  return { kty: "OKP", crv: "Ed25519", x: encodeBase64URL(key.publicKey), kid: key.kid };
}

/** Sender side. `webhookSeed` is a dedicated key, never the server response key. */
export async function sendEvent(webhookSeed: Uint8Array, principal: string, callbackUrl: string, whsec: string) {
  const subscription = subscriptionKey({ principal, url: callbackUrl, name: "build.finished", arguments: {} });
  const secret = parseWhsec(whsec); // chosen by the subscriber
  if (!subscription.ok || !secret.ok) throw new Error("invalid subscription");

  const transport = new HardenedTransport(); // HTTPS only, private addresses refused, no redirects
  const sender = new WebhookSender({
    transport,
    verifier: new EndpointVerifier({ transport }),
    jack: { aud: AUD, signingKey: webhookSigningKeyFromSeed(webhookSeed) },
    now: () => Math.floor(Date.now() / 1000),
  });
  const event = {
    eventId: "evt-1", name: "build.finished", timestamp: new Date().toISOString(), data: { ok: true }, cursor: null,
  };
  // Verifies the endpoint first, then retries by the spec schedule (up to 900 seconds).
  return sender.deliver(
    { subscriptionId: subscription.id, principal, callbackUrl, secrets: [{ secret: secret.key, current: true }] },
    eventMessage(new TextEncoder().encode(JSON.stringify(event))),
  );
}

export interface Subscription {
  readonly id: string;
  readonly callbackUrl: string;
  readonly whsec: string;
}

/** Receiver side; serve it behind HTTPS at the callback URL. */
export function startReceiver(
  subscription: Subscription,
  jwk: ReturnType<typeof webhookJwk>,
  enqueue: (events: readonly Record<string, unknown>[]) => Promise<void>,
) {
  const receiver = new WebhookReceiver({
    secrets: [{ secret: subscription.whsec, subscriptionId: subscription.id, callbackUrl: subscription.callbackUrl }],
    routed: [subscription.id],
    keys: acceptJwkSet({ keys: [jwk] }).accepted,
    jack: { aud: AUD, callbackUrls: { [subscription.id]: subscription.callbackUrl } },
    enqueue, // resolve only after the events are durably stored
  });
  const handle = createNodeHandler(receiver);
  return createServer((req, res) => {
    handle({ headers: req.headersDistinct, body: req }).then(
      (reply) => res.writeHead(reply.status, reply.headers).end(reply.body),
      () => res.writeHead(500).end(),
    );
  }).listen(8443, "127.0.0.1");
}
