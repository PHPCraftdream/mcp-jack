/** The plaintext of spec/candidate/session-encryption.md section 4.1: uint32be(len(H)) || H || body. */

export type HeaderPairs = readonly (readonly [string, string])[];

/** Which side wrote the message: only a response may carry `content-type`. */
export type Direction = "request" | "response";

export interface Message {
  readonly headers: HeaderPairs;
  readonly body: Uint8Array;
}

export const MAX_HEADER_BLOCK = 16384;

const TOKEN = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;
// No leading or trailing SP/HTAB and no other control byte: a value can never inject a header line.
const VALUE = /^(?:[\x21-\x7e](?:[\t\x20-\x7e]*[\x21-\x7e])?)?$/;
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Whether `name` is a header that travels inside `H`. */
export function innerName(name: string, direction: Direction): boolean {
  return TOKEN.test(name) && ((name.startsWith("mcp-") && name.length > 4) || (direction === "response" && name === "content-type"));
}

function validPairs(headers: unknown, direction: Direction): headers is HeaderPairs {
  if (!Array.isArray(headers)) return false;
  const seen = new Set<string>();
  for (const pair of headers as unknown[]) {
    if (!Array.isArray(pair) || pair.length !== 2) return false;
    const name: unknown = pair[0];
    const value: unknown = pair[1];
    if (typeof name !== "string" || typeof value !== "string") return false;
    if (!innerName(name, direction) || !VALUE.test(value) || seen.has(name)) return false;
    seen.add(name);
  }
  return true;
}

/** undefined when the headers cannot be carried; the message never names a value. */
export function encodePlaintext(headers: HeaderPairs, body: Uint8Array, direction: Direction): Buffer | undefined {
  if (!validPairs(headers, direction)) return undefined;
  const block = Buffer.from(JSON.stringify(headers), "utf8");
  if (block.length > MAX_HEADER_BLOCK) return undefined;
  const out = Buffer.alloc(4 + block.length + body.length);
  out.writeUInt32BE(block.length);
  out.set(block, 4);
  out.set(body, 4 + block.length);
  return out;
}

/** undefined for every violation of section 4.1; `body` is a view of `plaintext`. */
export function decodePlaintext(plaintext: Uint8Array, direction: Direction): Message | undefined {
  if (plaintext.length < 4) return undefined;
  const view = Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
  const length = view.readUInt32BE(0);
  if (length > MAX_HEADER_BLOCK || length > view.length - 4) return undefined;
  let headers: unknown;
  try {
    headers = JSON.parse(UTF8.decode(view.subarray(4, 4 + length)));
  } catch {
    // The parser's message would quote the decrypted bytes, so it is dropped.
    return undefined;
  }
  return validPairs(headers, direction) ? { headers, body: plaintext.subarray(4 + length) } : undefined;
}
