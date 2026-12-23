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
