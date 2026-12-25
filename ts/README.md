# mcp-jack (TypeScript SDK)

Signed MCP over HTTP: Ed25519 request and response signatures, a verified caller identity, admin tools and audit. `mcp-jack` wraps an unmodified MCP endpoint on the server side and ships the matching client (the `client` namespace of the root export). Go and Rust SDKs speak the same [protocol](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/README.md).

The protocol has had no human or third-party audit; see the [security policy](https://github.com/PHPCraftdream/mcp-jack/blob/main/SECURITY.md) and the [threat model](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/threat-model.md).

## Install

```sh
npm install mcp-jack@^0.1.0
```

Requirements: Node >= 20. The package is ESM only, ships its own type declarations and has no runtime dependencies (Node built-ins only).

| Import | Content |
|---|---|
| `mcp-jack` | server adapters, `client`, `rotation`, signed streams, webhooks, user keys |
| `mcp-jack/commands` | management commands for your own CLI |
| `mcp-jack/conformance` | conformance kit for custom storage |

The snippets below are the files of [`ts/test/readme/`](https://github.com/PHPCraftdream/mcp-jack/tree/main/ts/test/readme).

## Server

Setup and start are separate steps, both on an existing private directory:

1. `initServer(dir)`, once: creates the server key, the state file and `admin.invite`, the one-time code of the first administrator. It refuses if any of them exists. Give the code to the administrator and delete the file. If the code expired unused, or setup stopped halfway, clear the directory and run it again; do this only for a server that has no users.
2. `startServer(dir)`, every time: creates nothing and refuses to start without the key or the state file. A missing file on a working server means lost data: restore it from a backup.

```ts
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import {
  ClientUserKey, Native, NonceStore, Verifier, bootstrapAdmin, encodeBase64URL, jackFetchHandler, jackIdentity, openFileState,
  serveNode,
} from "mcp-jack";

/** Your MCP endpoint, unaware of signatures: only verified requests reach it. */
export async function mcpEndpoint(req: Request): Promise<Response> {
  const caller = jackIdentity(req); // read it from this very Request object
  const message = (await req.json()) as { id?: number | string; method: string; params?: { arguments?: unknown } };
  if (message.id === undefined) return new Response(null, { status: 202 }); // notification
  const result = message.method === "tools/list"
    ? { tools: [{ name: "echo", inputSchema: { type: "object", properties: { text: { type: "string" } } } }] }
    : { content: [], structuredContent: { caller: caller?.name ?? null, arguments: message.params?.arguments ?? null } };
  return Response.json({ jsonrpc: "2.0", id: message.id, result });
}

const files = (dir: string) => ({
  key: join(dir, "server.seed"), state: join(dir, "state.json"), invite: join(dir, "admin.invite"),
});
const now = () => Math.floor(Date.now() / 1000);

/** Run once, by hand. Keep `dir` private: it holds the server key, the registry and the invite. */
export function initServer(dir: string): void {
  const path = files(dir);
  if (Object.values(path).some((file) => existsSync(file))) throw new Error(`already initialized: ${dir}`);
  const seed = randomBytes(32);
  writeFileSync(path.key, seed, { mode: 0o600, flag: "wx" });
  // One-time invite of the first administrator, valid for 900 seconds; never log it.
  const invite = bootstrapAdmin(openFileState(path.state), now(), 900);
  writeFileSync(path.invite, invite, { mode: 0o600, flag: "wx" });
  // Clients pin this public value; hand it to them over a trusted channel.
  console.log("server public key:", encodeBase64URL(new ClientUserKey(seed).publicKey()));
}

/** The normal start: opens what `initServer` made and creates nothing. */
export function startServer(dir: string) {
  const path = files(dir);
  // openFileState takes a missing file for an empty registry, so check it first.
  if (!existsSync(path.state)) throw new Error(`no state file: ${path.state}`);
  const seed = readFileSync(path.key); // throws if the key is missing
  const state = openFileState(path.state);

  const verifier = new Verifier({ aud: "https://svc.example.test", state, nonces: new NonceStore(), native: new Native(), now });
  const handler = jackFetchHandler({ verifier, serverKey: seed, profile: "both" }, mcpEndpoint);
  return createServer(serveNode(handler)).listen(8080, "127.0.0.1");
}
```

- `jackFetchHandler(config, next)` is a Fetch-standard `(Request) => Promise<Response>` handler; `serveNode` adapts it to `node:http`. Terminate TLS in front of it, or set `encryption: "required"` on both sides: otherwise clients accept `http` only for loopback IP literals.
- The verifier authenticates and authorizes every request, answers the `jack.*` tools itself and forwards the rest to `next`. Verified answers are signed with `serverKey`. The audience check uses the configured `aud`, never the `Host` header.
- `jackIdentity(req)` returns a frozen `{ kid, name, admin }` snapshot, taken only from a verified signature. The `admin` flag gates only the `jack.admin.*` tools; authorizing your own MCP operations is your job.
- `FileState` rewrites its file atomically and keeps the registry in memory, so one process must own the file. Protect its directory, especially on Windows.
- `NonceStore` is in memory: a restart forgets the replay history. For durable replay protection set `VerifierConfig.durable` (a `DurableNonceAdmission` over a `DurableNonceStore`, see [operations](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/operations.md)) instead of `nonces`. The adapters release the durable lease themselves; if you call `verifier.verify` directly, call `finishAdmission(result)` on the returned object after answering.

### Limits

- Responses are buffered so that they can be signed. A `text/event-stream` answer is refused with a signed `501 streaming_unsupported`, unless [signed streams](#signed-streams) are configured and the request opted in.
- `maxBodyBytes` (default 1 MiB): a larger request gets `413`.
- `maxResponseBytes` (default 1 MiB): a larger upstream body gets a signed `502 response_too_large` and the upstream body is cancelled.
- Both caps bound bytes, not time. There is no timeout option: put a deadline around the whole `handler(req)` call if you need one.

## Client

```ts
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { ClientUserKey, client } from "mcp-jack";

export async function enrollAndCall(keyFile: string, serverPublicKey: string, inviteCode: string) {
  const seed = randomBytes(32);
  writeFileSync(keyFile, seed, { mode: 0o600, flag: "wx" }); // store the key before enrolling it
  const signer = new ClientUserKey(seed);

  // A profile holds public data only; `loadProfile` and `saveProfile` read and write it as JSON.
  const profile: client.Profile = {
    url: "http://127.0.0.1:8080/mcp", // http only for 127.x.y.z and [::1] or with encryption "required", otherwise https
    aud: "https://svc.example.test",
    serverPublicKey,
  };
  const jack = client.clientFromProfile(profile, signer);
  await jack.enroll(inviteCode, "alice", signer);
  console.log(await jack.whoAmI());

  // MCP tools/call in the legacy era: resolves to `structuredContent`.
  console.log(await jack.callTool("echo", { text: "hi" }));

  // Modern profile (MCP 2026-07-28): `_meta` and mirror headers are added for you.
  const modern = new client.ModernClient(jack, { era: "modern" });
  console.log(await modern.call("tools/call", { name: "echo", arguments: { text: "hi" } }));
}
```

`Client` also has `rotateKey` and the `adminUser*` / `adminInvite*` methods for administrators. A `Signer` is anything with `sign`, `publicKey` and `kid`, so the private key may live outside the process memory. Get the invite code and the server public key over a trusted channel: there is no trust-on-first-use.

### Client URL policy

The destination is checked as a raw string before anything is signed or sent (`client.checkDestination`):

- `https` for any well-formed host; `http` only for a literal canonical `127.x.y.z` or `[::1]` (not `localhost`), or for any host with `encryption: "required"`; then `Authorization`, `Proxy-Authorization` and `Cookie` are refused, because encryption does not cover them;
- userinfo, percent escapes in the authority, backslashes, non-ASCII or whitespace bytes and bad ports are refused with `DestinationRefusedError`;
- redirects are never followed (`RedirectRefusedError`);
- there is no insecure opt-out. A custom `fetchImpl` must use TLS for `https`, connect to exactly the given URL and not follow redirects.

## Modern profile

`HandlerConfig.profile` is `"legacy"` (default), `"modern"` (MCP 2026-07-28) or `"both"` ([spec 04](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/04-modern-profile.md)).

- The server validates `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` against the signed body, forwards `Mcp-Param-*` untouched, strips `Mcp-Session-Id` and `Last-Event-ID`, and answers refusals with signed JSON-RPC errors. `jackHeaders(req)` returns the forwarded header instances in the modern era.
- On the client, `new client.ModernClient(client, options)` adds `call`, `listTools`, `listEvents` and `detectEra`. `era` is `"legacy"`, `"modern"` or `"auto"` (probe once). `cacheResults: true` enables a private per-client cache of verified results.

## Signed streams

With `HandlerConfig.streams` set, a modern-era JSON-RPC request carrying `Jack-Accept: s1` may get a `text/event-stream` answer whose events are signed one by one ([spec 05](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/05-signed-streams.md)). `client.openSignedStream` adds that header and verifies the stream; the modern `_meta` and headers are yours to build, as below.

```ts
import { MODERN_MIN, buildRequestMirrors, client, jackFetchHandler, jackStream } from "mcp-jack";
import type { Verifier } from "mcp-jack";

/** An MCP endpoint that answers with plain SSE; mcp-jack signs every event. */
export async function countEndpoint(req: Request): Promise<Response> {
  const stream = jackStream(req); // defined only when a signed stream may be opened
  const { id } = (await req.json()) as { id: number | string };
  const final = { jsonrpc: "2.0", id, result: { content: [], structuredContent: { count: 2 } } };
  if (stream === undefined) return Response.json(final);
  const progress = { jsonrpc: "2.0", method: "notifications/progress", params: { progressToken: id, progress: 1 } };
  const event = (message: object) => new TextEncoder().encode(`event: message\ndata: ${JSON.stringify(message)}\n\n`);
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(event(progress));
      controller.enqueue(event(final));
      controller.close();
    },
  });
  // A long-running producer must stop when `stream.signal` aborts.
  return new Response(body, { headers: { "content-type": "text/event-stream" } });
}

/** `streams: {}` turns signed streams on with the default limits. */
export function streamingHandler(verifier: Verifier, serverKey: Uint8Array) {
  return jackFetchHandler({ verifier, serverKey, profile: "both", streams: {} }, countEndpoint);
}

export async function readStream(signer: client.Signer, serverKey: Uint8Array) {
  const params = { name: "count", arguments: {} };
  const mirrors = buildRequestMirrors({ version: MODERN_MIN, method: "tools/call", params });
  const session = await client.openSignedStream(
    { aud: "https://svc.example.test", signer, serverKey },
    "http://127.0.0.1:8080/mcp",
    {
      method: "POST",
      headers: [["content-type", "application/json"], ...mirrors.headers.map(([name, value]): [string, string] => [name, value])],
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { ...params, _meta: mirrors.meta } }),
    },
  );
  // Each value is verified before you see it; a bad or truncated stream throws.
  for await (const data of session.messages()) console.log(JSON.parse(data));
  console.log((await session.done).terminal);
}
```

`streams` accepts `frameMaxBytes`, `maxConcurrentStreams` (per key, default 4), `maxStreamDurationMs` (default one hour) and `heartbeatMs`. The session also offers `sse()` (the verified data as SSE bytes) and `cancel()`.

## Encrypted sessions

Candidate profile `enc1` ([specification](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/candidate/session-encryption.md)): bodies, stream values and `Mcp-*` headers are encrypted inside TLS. Both sides have the option `encryption`: `"off"` (default), `"optional"` or `"required"`.

- Client: set it on `client.Client`, `createSigningFetch`, `openSignedStream`, `clientFromProfile` options or `rotation.RotationHTTPClient`. Sessions are opened and renewed inside; they belong to the configuration object, so reuse it between calls to share them.
- Server: `HandlerConfig.encryption`, with `encryptionLimits` (`lifetimeSeconds`, `sessionsPerKey`, counted per registered user, and `totalSessions`). The wrapped handler receives the decrypted request; `jackEncrypted(req)` tells how it arrived.
- Management commands read the member `encryption` of the client configuration.

With `"required"` a client refuses, before signing, what it cannot encrypt (`GET`, a repeated or non-ASCII `Mcp-*` header). The construction has not had an independent cryptographic review.

## Webhooks

`WebhookSender` delivers signed events to a subscriber; `WebhookReceiver` verifies them ([spec 06](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/06-webhooks.md)). The SDK has no subscription store and no `events/subscribe` endpoint: your application owns subscriptions, events and cursors. It must also rate-limit endpoint verification per destination host and publish the webhook public keys.

```ts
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
```

- `deliver` resolves to an outcome with `accepted`, `attempts` and `lastError`; it does not throw for a refusing receiver.
- The receiver keeps routing and deduplication in memory. `enqueue` must be safe for concurrent calls.
- To publish keys, pass `WebhookKeyTool` as `VerifierConfig.webhookKey`; `ServerCardKeySource` reads them from a Server Card.

## Management commands

The key, user, invite and store commands of the `jack` binary, for your program to embed ([spec 07](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/07-commands.md), [procedures](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/operations.md#management-commands)):

```ts
import { runCommand } from "mcp-jack/commands";

export async function admin(args: readonly string[]): Promise<void> {
  process.exitCode = await runCommand(args, { program: "my-tool admin", stdout: process.stdout, stderr: process.stderr });
}
```

`admin(["help"])` lists the commands. `groups` (`"client"`, `"admin"`, `"server"`) limits them to one side; `commandNamesFor(groups)` lists their names. The promise resolves to `0` or `1` and never rejects. The `nonce-*` and `server-key-*` commands work only with stores created by this SDK. On Windows protect the directory yourself.

## User keys

`generateClientUserKey()` and `new ClientUserKey(seed)` create client keys that have no private export; `ServerUserKey` holds a public key only; `issueUserKey()` and `issueUserKeyCredential()` issue keys on the server side. The root export also has the portable envelope functions (`exportUserKeyPublicEnvelope`, `importClientUserKeyCredential` and others, see the [design](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/design/user-keys.md)). A client credential is accepted only against a server identity you already trust. Private envelopes, credentials and exported seeds are unencrypted secrets that JavaScript cannot zeroize.

## Server-key rotation

The server can rotate its response-signing key without clients re-pinning by hand. The specification files live in [`spec/candidate/`](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/candidate/README.md) and still use the word "candidate": the profile is implemented and wire-frozen for 0.1.x, and each deployment selects it explicitly (it is never negotiated). Static clients and servers are unaffected.

A new key is announced once and takes over 48 hours later. Everything is in the `rotation` namespace ([specification](https://github.com/PHPCraftdream/mcp-jack/blob/main/spec/candidate/server-key-rotation.md)):

| Side | Use |
|---|---|
| Server | `RotationServerStore` and `RotationServerProvider` as `HandlerConfig.rotationKeys` (instead of `serverKey`); `ServerKeyTool` as `VerifierConfig.serverKeys`; `server-key-*` commands |
| Client | `RotationTrustStore` with `RotationHTTPClient` (`call`, `refresh`); `RotationController` if you bring your own transport |

Rules to know before using it:

- Take `binding`, `window` and `checkpoint` from an independent trusted source, never from a response or from a store file you are adopting.
- `initializeUnused` is only for a profile that has never been used. Normal startup is `open`; a missing, dirty or unsafe state is a refusal, not a reason to reset.
- Refresh is explicit and fetches one page: no automatic refresh, pagination or retry. A thrown error does not prove that trust is unchanged.
- One owner per store. Do not delete owner markers or state to make startup succeed.
- A rollback to a self-consistent backup is not detected.
- File stores have a strict Linux profile (owner, mode, links, file system). On Windows, macOS and other platforms you must protect the directory yourself, and power-loss durability is not verified: see [operations](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/operations.md) and the [portable file profile](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/design/portable-file-profile.md).

## Conformance kit

`mcp-jack/conformance` checks your own `StateStore` and `DurableAdmission` implementations: `runStateStore(f, t, opts)` and `runNonceDurable(f, t, opts)`, independent of any test runner. See the [guide](https://github.com/PHPCraftdream/mcp-jack/blob/main/docs/conformance-kit.md).

## Developing this package

In `ts/` of the [repository](https://github.com/PHPCraftdream/mcp-jack): `npm ci`, `npm run build`, `npm run typecheck`, `npm test` (loads the shared fixtures of `spec/fixtures/`).

- `npm run build` also compiles the interop executables into `dist/interop/`; the package is built with `npm run build:package`, which excludes them. They are run from the repository root:

```sh
node ts/dist/interop/server.js --aud <aud> --state <file> --server-seed-hex <64 hex> [--bootstrap-ttl <seconds>] [--verify-only]
node ts/dist/interop/client.js --url <base-url> --seed-hex <64 hex> --server-public-key <b64u> --aud <aud> --scenario <name> [--seeds <file>] [--ts <n>] [--nonce <b64u>] [--arg k=v]...
```

- CI packs the tarball and installs it in an isolated consumer: `tools/consumer/package-ts.mjs`, then `verify-ts.mjs`.

## License

MIT OR Apache-2.0.
