import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { formatResponseAuth, parseRequestAuth } from "../../src/core/auth-header.js";
import { encodeBase64URL } from "../../src/core/encoding.js";
import { inviteIdOf, responseSigningString } from "../../src/core/signing.js";
import { ClientUserKey } from "../../src/user-key/key.js";
import { exportUserKeyPublicEnvelope } from "../../src/user-key/transfer.js";
import { SERVER_KEY, clientConfig, loopback, privateDirectory, privateFile, run } from "./support.js";

interface Answer {
  status?: number;
  body?: string | Buffer;
  headers?: Record<string, string | string[]>;
  signer?: ClientUserKey | null;
  age?: number;
  tamper?: boolean;
  stall?: "headers" | "body";
}

const rpc = (structured: string): string => `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":${structured}}}`;
const ME = '{"kid":"k","name":"n","admin":true,"not_before":null,"not_after":5}';
const REMOTE = "remote call failed; no retry performed";
const PROTOCOL = "unsupported or invalid protocol message";
const UNAUTHORIZED = "enroll rejected with HTTP 401; the invite may be invalid, expired or already used, or the key unknown";

async function fake(context: TestContext) {
  const dir = privateDirectory(context);
  const answer: { current: Answer } = { current: {} };
  const server = await loopback(context, (request, response) => {
    request.on("end", () => {
      const { status = 200, body = rpc(ME), headers = {}, signer = SERVER_KEY, age = 0, tamper = false, stall } = answer.current;
      if (stall === "headers") return;
      const bytes = Buffer.from(body);
      const all: Record<string, string | string[]> = { "Content-Type": "application/json", ...headers };
      if (signer !== null) {
        const requestSig = parseRequestAuth([request.headers["jack-auth"] as string]).sig;
        const ts = Math.floor(Date.now() / 1000) - age;
        const text = responseSigningString(status, requestSig, signer.kid(), ts, bytes);
        all["Jack-Auth"] = formatResponseAuth({ kid: signer.kid(), ts, sig: encodeBase64URL(signer.sign(Buffer.from(text))) });
      }
      for (const [name, value] of Object.entries(all)) response.setHeader(name, value);
      response.statusCode = status;
      if (stall === "body") {
        response.write(bytes);
        return;
      }
      response.end(tamper ? Buffer.concat([bytes, Buffer.from(" ")]) : bytes);
    });
  });
  const seed = privateFile(join(dir, "seed"), randomBytes(32));
  const config = clientConfig(dir, "c.json", server.endpoint, seed);
  const expect = async (given: Answer, message: string | null, ...line: string[]): Promise<string> => {
    answer.current = given;
    server.seen.length = 0;
    const ran = await run(...(line.length === 0 ? ["whoami", "--config", config] : line));
    assert.equal(ran.err, message === null ? "" : `jack: ${message}\n`, JSON.stringify(given).slice(0, 200));
    assert.equal(ran.status, message === null ? 0 : 1);
    if (message !== null) assert.equal(ran.out, "");
    assert.equal(server.seen.length, 1, "exactly one request");
    return ran.out;
  };
  return { dir, seed, config, expect };
}

test("answer checks in contract order", async (context) => {
  const { expect } = await fake(context);
  assert.equal(await expect({}, null), ME + "\n");
  await expect({ headers: { "Content-Type": " Application/JSON ; charset=utf-8", "MCP-Protocol-Version": "2025-11-25" } }, null);
  for (const given of [{ signer: null }, { signer: new ClientUserKey(randomBytes(32)) }, { age: 3600 }, { tamper: true },
    { status: 500, signer: null }, { signer: null, headers: { "Content-Encoding": "gzip" } }]) await expect(given, REMOTE);
  for (const status of [301, 302, 303, 307, 308]) {
    for (const signer of [SERVER_KEY, null]) await expect({ status, signer, headers: { Location: "/other" } }, REMOTE);
  }
  for (const status of [202, 300, 401, 500]) {
    await expect({ status, headers: { Location: "/other", "Content-Type": "text/plain" } }, `authenticated HTTP ${status}; no retry performed`);
  }
  for (const headers of <Record<string, string | string[]>[]>[{ "Content-Encoding": "identity" }, { "Content-Type": "text/plain" },
    { "Content-Type": ["application/json", "application/json"] }, { "Content-Type": "application/json; =x" },
    { "MCP-Protocol-Version": "2026-07-28" }, { "MCP-Protocol-Version": ["2025-11-25", "2025-11-25"] }]) {
    await expect({ headers, body: "not json" }, PROTOCOL);
  }
});

test("the body must be an exact JSON-RPC result", async (context) => {
  const { expect } = await fake(context);
  const good = rpc(ME);
  const bad = ["", "[]", "not json", `\ufeff${good}`, `${good}{}`, good.replace('"id":1', '"id":"1"'), good.replace('"id":1', '"id":1.0'),
    good.replace('"id":1', '"id":2'), good.replace('"2.0"', '"1.0"'), good.replace('"id":1', '"id":1,"id":1'),
    good.replace('"id":1', '"id":1,"error":null'),
    good.replace('"result":{', '"result":{"isError":true,'), good.replace('"result":{', '"result":{"isError":null,'),
    good.replace('"result":{', '"result":{"x":{"a":1,"a":2},'), good.replace('"name":"n"', '"name":"\\ud800"'),
    rpc("null"), rpc("[]"), rpc(ME.replace('"kid":"k",', "")), rpc(ME.replace('"admin":true', '"admin":"true"')),
    rpc(ME.replace('"not_before":null,', "")), rpc(ME.replace('"not_after":5', '"not_after":5.0')),
    rpc(ME.replace('"not_after":5', '"not_after":9223372036854775808')), rpc(ME.replace('"not_after":5', '"not_after":-0')),
    Buffer.concat([Buffer.from(good.slice(0, -1)), Buffer.from(',"x":"'), Buffer.from([0xff]), Buffer.from('"}')])];
  for (const body of bad) await expect({ body }, REMOTE);
  // Unknown members are ignored; integers stay exact; only the required escapes are written.
  const rich = rpc('{"extra":[1],"not_after":9223372036854775807,"not_before":0,"admin":false,"name":"\\u003c\\u2028\\"\\\\\\n\\u001F","kid":"k"}')
    .replace('"result":{', '"x":1,"result":{"isError":false,');
  assert.equal(await expect({ body: rich }, null),
    '{"kid":"k","name":"<\u2028\\"\\\\\\n\\u001f","admin":false,"not_before":0,"not_after":9223372036854775807}\n');
  // An unknown member of the envelope is ignored, `method` included.
  await expect({ body: good.replace('"id":1', '"id":1,"method":"x"') }, null);
  const padded = (size: number): string => good + " ".repeat(size - good.length);
  await expect({ body: padded(1 << 20) }, null);
  await expect({ body: padded((1 << 20) + 1) }, REMOTE);
});

test("an answer is nested at most 64 levels", async (context) => {
  const { expect } = await fake(context);
  // The extra member sits in structuredContent, itself level 3.
  const nested = (levels: number, inner: string): string =>
    rpc(ME.replace("{", `{"x":${"[".repeat(levels - 3)}${inner}${"]".repeat(levels - 3)},`));
  for (const inner of ["", "1"]) {
    await expect({ body: nested(64, inner) }, null);
    await expect({ body: nested(65, inner) }, REMOTE);
  }
  await expect({ body: nested(63, "{}") }, null);
  await expect({ body: nested(64, "{}") }, REMOTE);
});

test("the request has exactly the headers of the contract", async (context) => {
  const dir = privateDirectory(context);
  let head = "";
  const server = createServer((socket) => {
    let received = Buffer.alloc(0);
    socket.on("error", () => {});
    socket.on("data", (chunk: Buffer) => {
      received = Buffer.concat([received, chunk]);
      const end = received.indexOf("\r\n\r\n");
      const length = /\r\ncontent-length: *([0-9]+)\r\n/i.exec(received.toString("latin1"));
      if (end < 0 || length === null || received.length < end + 4 + Number(length[1])) return;
      head = received.subarray(0, end).toString("latin1");
      socket.destroy();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  context.after(() => server.close());
  const host = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  const seed = privateFile(join(dir, "seed"), randomBytes(32));
  const common = ["accept", "connection", "content-length", "content-type", "host", "jack-auth", "mcp-protocol-version"];
  for (const era of ["legacy", "modern"]) {
    head = "";
    assert.equal((await run("whoami", "--config", clientConfig(dir, `${era}.json`, `http://${host}/mcp`, seed, { era }))).status, 1);
    const [line, ...fields] = head.split("\r\n");
    assert.equal(line, "POST /mcp HTTP/1.1");
    const headers = new Map(fields.map((field) => [field.slice(0, field.indexOf(":")).toLowerCase(), field.slice(field.indexOf(":") + 1).trim()]));
    assert.equal(headers.size, fields.length, "no repeated header");
    assert.deepEqual([...headers.keys()].sort(), [...common, ...(era === "modern" ? ["mcp-method", "mcp-name"] : [])].sort());
    assert.equal(headers.get("host"), host);
    assert.equal(headers.get("connection"), "close");
  }
});

test("the deadline covers the headers and the body", async (context) => {
  const { dir, seed, config, expect } = await fake(context);
  const endpoint = (JSON.parse(readFileSync(config, "utf8")) as { endpoint: string }).endpoint;
  const short = clientConfig(dir, "short.json", endpoint, seed, { call_timeout_ms: 300 });
  for (const stall of ["headers", "body"] as const) await expect({ stall }, REMOTE, "whoami", "--config", short);
  const closed = clientConfig(dir, "closed.json", "http://127.0.0.1:1/mcp", seed);
  assert.equal((await run("whoami", "--config", closed)).err, `jack: ${REMOTE}\n`);
});

test("the answer repeats what the request named", async (context) => {
  const { dir, config, expect } = await fake(context);
  const id = "A".repeat(43);
  const entry = (kid: string): string => `{"kid":"${kid}","public_key":"p",${ME.slice('{"kid":"k",'.length)}`;
  const line = (command: string, ...rest: string[]) => [command, "--config", config, ...rest];
  await expect({ body: rpc(entry("other")) }, REMOTE, ...line("user-get", "--kid", id));
  await expect({ body: rpc('{"kid":"other","admin":true}') }, REMOTE, ...line("user-set-admin", "--kid", id, "--admin", "true"));
  await expect({ body: rpc(`{"kid":"${id}","admin":false}`) }, REMOTE, ...line("user-set-admin", "--kid", id, "--admin", "true"));
  await expect({ body: rpc('{"kid":"other"}') }, REMOTE, ...line("user-revoke", "--kid", id));
  await expect({ body: rpc('{"invite_id":"other"}') }, REMOTE, ...line("invite-revoke", "--invite-id", id));
  await expect({ body: rpc('{"users":null}') }, REMOTE, ...line("user-list"));
  await expect({ body: rpc('{"invites":[]}') }, REMOTE, ...line("invite-list"));
  await expect({ body: rpc('{"invites":[{}],"used_invites":[]}') }, REMOTE, ...line("invite-list"));
  const pub = privateFile(join(dir, "pub"), exportUserKeyPublicEnvelope(new ClientUserKey(randomBytes(32))));
  await expect({ body: rpc('{"kid":"other"}') }, REMOTE, ...line("user-create", "--public", pub, "--name", "x", "--admin", "false"));
  await expect({ body: rpc('{"kid":"other"}') }, REMOTE, ...line("key-rotate", "--new-key-file", join(dir, "next")));

  const code = encodeBase64URL(randomBytes(32));
  const answers = [`{"invite_id":"${id}","code":"${code}","expires_at":9}`, `{"invite_id":"${inviteIdOf(code)}","code":"short","expires_at":9}`,
    `{"invite_id":"${inviteIdOf(code)}","code":"${code}","expires_at":0}`, `{"invite_id":"${inviteIdOf(code)}","code":"${code}"}`];
  for (const [index, structured] of answers.entries()) {
    const file = join(dir, `invite${index}`);
    await expect({ body: rpc(structured) }, REMOTE, ...line("invite-create", "--invite-file", file, "--admin", "false"));
    assert.equal(readFileSync(file).length, 0);
  }
});

test("enroll: a 401 has its own diagnostic, signed or not", async (context) => {
  const { dir, config, expect } = await fake(context);
  const invite = privateFile(join(dir, "invite"), encodeBase64URL(randomBytes(32)));
  const line = ["enroll", "--config", config, "--invite-file", invite, "--name", "x"];
  await expect({ status: 401, signer: null, body: "{}" }, UNAUTHORIZED, ...line);
  await expect({ status: 401 }, UNAUTHORIZED, ...line);
  await expect({ status: 403 }, "authenticated HTTP 403; no retry performed", ...line);
  await expect({ status: 500, signer: null }, REMOTE, ...line);
  await expect({ status: 302, headers: { Location: "/other" } }, REMOTE, ...line);
  await expect({ body: rpc('{"kid":"other","name":"x"}') }, REMOTE, ...line);
  assert.equal(readFileSync(invite).length, 43);
});
