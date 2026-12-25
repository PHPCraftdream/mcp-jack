// The scripted server: records every request byte and signs its answers with
// the reference encoding of spec 01 section 5.
import { createServer } from 'node:http';
import { networkInterfaces } from 'node:os';
import { parseAuth, responseSigningString } from '../../spec/tools/reference-verifier.mjs';

/** An address of this machine that is not loopback: what another host would dial. */
export function externalAddress() {
  const found = Object.values(networkInterfaces()).flat().find((a) => !a.internal && a.family === 'IPv4');
  if (!found) throw new Error('this machine has no IPv4 address besides loopback');
  return found.address;
}

/**
 * handler(request, raw) returns {status, headers, body, sign: {seed, kid} | null,
 * drop, hang, onClose, delayMs}; `request` is {method, target, headers, body} with the
 * body as text and `raw` its bytes. The returned object's `handler` may be replaced.
 */
export async function startServer(handler, { signText, host = '127.0.0.1' }) {
  const requests = [];
  const server = { handler };
  const pending = new Set();
  const http = createServer((req, res) => {
    const done = new Promise((finish) => {
      const chunks = [];
      req.on('data', (d) => chunks.push(d));
      req.on('error', finish);
      req.on('aborted', finish);
      req.on('end', () => {
        const body = Buffer.concat(chunks);
        const headers = [];
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          headers.push([req.rawHeaders[i].toLowerCase(), req.rawHeaders[i + 1]]);
        }
        headers.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
        const request = { method: req.method, target: req.url, headers, body: body.toString('utf8') };
        requests.push(request);
        finish();
        answer(req, res, request, body, server.handler, signText);
      });
    });
    pending.add(done);
    done.then(() => pending.delete(done));
  });
  http.on('clientError', (_, socket) => socket.destroy());
  await new Promise((r) => http.listen(0, host, r));
  const { port } = http.address();
  Object.assign(server, {
    authority: `${host}:${port}`,
    url: `http://${host}:${port}/mcp`,
    requests,
    settle: () => Promise.all(pending),
    close: () => new Promise((r) => { http.close(r); http.closeAllConnections(); }),
  });
  return server;
}

function answer(req, res, request, raw, handler, signText) {
  let reply;
  try {
    reply = handler(request, raw);
  } catch {
    reply = { status: 500, body: 'scripted server: cannot answer', sign: null };
  }
  if (reply.drop) return req.socket.destroy();
  if (reply.hang) {
    req.socket.once('close', () => reply.onClose?.());
    return undefined;
  }
  if (reply.delayMs) {
    const { delayMs, ...later } = reply;
    return void setTimeout(() => answer(req, res, request, raw, () => later, signText), delayMs);
  }
  const status = reply.status ?? 200;
  const body = Buffer.from(reply.body ?? '');
  const headers = [...(reply.headers ?? [['Content-Type', 'application/json']])];
  if (reply.sign) {
    const auth = request.headers.find(([n]) => n === 'jack-auth')?.[1];
    const reqSig = auth ? parseAuth([auth], ['kid', 'ts', 'nonce', 'sig']).sig : '';
    const ts = Math.floor(Date.now() / 1000);
    const { seed, kid } = reply.sign;
    const sig = signText(seed, responseSigningString({ status, reqSig, kid, ts, body }));
    headers.push(['Jack-Auth', `v1 kid=${kid},ts=${ts},sig=${sig}`]);
  }
  headers.push(['Content-Length', String(body.length)]);
  res.writeHead(status, headers.flat());
  return res.end(body);
}
