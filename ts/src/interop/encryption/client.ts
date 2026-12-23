// The client program of interop/encryption/contract.md.
import { createInterface } from "node:readline";
import { InMemorySigner } from "../../client/signing/signer.js";
import { createSigningFetch } from "../../client/transport/transport.js";
import { decodeBase64URLFixed } from "../../core/encoding.js";
import { emit, flags, modeOf } from "./common.js";

interface Operation {
  readonly op: "post" | "get" | "stream";
  readonly headers?: [string, string][];
  readonly body?: string;
}

/** The code of the error or of the first cause that has one. */
function failure(error: unknown): string {
  process.stderr.write(`encryption client: ${String(error)}\n`);
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : "error";
}

const flag = flags();
// Sessions belong to the one configuration object of this fetch.
const send = createSigningFetch({
  aud: flag("aud"), signer: new InMemorySigner(Buffer.from(flag("seed-hex"), "hex")), serverKey: decodeBase64URLFixed(flag("server-public-key"), 32),
  encryption: modeOf(flag("encryption")), streams: {},
});
const url = flag("url");

/** The data values of a re-emitted stream, whose failure is the read error. */
async function readStream(response: Response): Promise<unknown> {
  let text = "";
  let code: string | null = null;
  const decoder = new TextDecoder();
  try {
    for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) text += decoder.decode(chunk, { stream: true });
  } catch (error) {
    code = failure(error);
  }
  const messages = text.split("\n").filter((line) => line.startsWith("data: ")).map((line) => line.slice(6));
  return { status: response.status, code, messages };
}

async function run(operation: Operation): Promise<unknown> {
  try {
    const response = operation.op === "get"
      ? await send(url)
      : await send(url, { method: "POST", headers: operation.headers ?? [], body: operation.body ?? "" });
    if (response.headers.get("content-type")?.startsWith("text/event-stream") === true) return await readStream(response);
    const body = await response.text();
    const code = response.status >= 400 ? (JSON.parse(body) as { error?: { code?: string } }).error?.code ?? null : null;
    return { status: response.status, code, body, session: response.headers.get("mcp-session-id") };
  } catch (error) {
    return { status: null, code: failure(error) };
  }
}

for await (const line of createInterface({ input: process.stdin })) emit(await run(JSON.parse(line) as Operation));
