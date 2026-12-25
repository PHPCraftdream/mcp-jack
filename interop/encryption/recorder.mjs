// The relay of the encryption matrix: records each exchange as it crosses the
// wire, and can replace or lose an answer.
import { randomBytes } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { parseAuth, requestSigningString, responseSigningString } from '../../spec/tools/reference-verifier.mjs';
import { KEYS, signText } from '../commands/lib.mjs';

const pairs = (raw) => Array.from({ length: raw.length / 2 }, (_, i) => [raw[2 * i], raw[2 * i + 1]]);
const REFUSAL = JSON.stringify({ error: { code: 'operation_denied', message: 'no' } });
const hopByHop = new Set(['connection', 'transfer-encoding', 'keep-alive']);

function kindOf(body) {
  if (body.subarray(0, 4).toString('latin1') === 'JKE1') return 'envelope';
  return body.includes('"jack.session.open"') ? 'open' : 'plain';
}

const authOf = (headers, members) => parseAuth(headers.filter(([n]) => n.toLowerCase() === 'jack-auth').map(([, v]) => v), members);

/** The refusal an `optional` client waits for, signed with another key under the server's kid. */
export function foreignRefusal(request) {
  const { sig: reqSig } = authOf(request.headers, ['kid', 'ts', 'nonce', 'sig']);
  const ts = Math.floor(Date.now() / 1000);
  const { kid } = KEYS.svc;
  const sig = signText(KEYS.erin.seed, responseSigningString({ status: 403, reqSig, kid, ts, body: Buffer.from(REFUSAL) }));
  return { status: 403, headers: [['Content-Type', 'application/json'], ['Jack-Auth', `v1 kid=${kid},ts=${ts},sig=${sig}`]], body: REFUSAL };
}

export async function startRecorder(upstream, host = '127.0.0.1') {
  const recorder = { upstream, fault: null, exchanges: [] };
  const wire = [];
  let refusal = null;

  /** Sends a recorded or new request to the server. */
  function forward(request, onHead) {
    return new Promise((done, failed) => {
      const out = httpRequest({
        host: '127.0.0.1', port: recorder.upstream, method: request.method, path: request.target, agent: false,
        headers: [...request.headers.filter(([n]) => !hopByHop.has(n.toLowerCase())), ['Connection', 'close']].flat(),
      }, (response) => {
        const chunks = [];
        const headers = pairs(response.rawHeaders);
        const pass = onHead?.(response.statusCode, headers);
        response.on('data', (d) => { chunks.push(d); wire.push(d); pass?.write(d); });
        response.on('error', failed);
        response.on('end', () => {
          done({ status: response.statusCode, headers, body: Buffer.concat(chunks) });
          pass?.end();
        });
      });
      out.on('error', failed);
      out.end(request.body);
    });
  }

  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (d) => chunks.push(d));
    req.on('error', () => {});
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      const record = { kind: kindOf(body), method: req.method, target: req.url, headers: pairs(req.rawHeaders), body, answer: null };
      recorder.exchanges.push(record);
      wire.push(Buffer.from(`${req.method} ${req.url}\n${req.rawHeaders.join('\n')}\n`), body);
      const fault = recorder.fault?.(record);
      if (fault?.drop) return req.socket.destroy();
      if (fault?.status) {
        res.writeHead(fault.status, [...fault.headers, ['Content-Length', String(Buffer.byteLength(fault.body))], ['Connection', 'close']].flat());
        return res.end(fault.body);
      }
      try {
        record.answer = await forward(record, (status, headers) => {
          record.answer = { status, headers };
          wire.push(Buffer.from(headers.flat().join('\n')));
          if (fault?.dropAnswer) return undefined;
          res.writeHead(status, [...headers.filter(([n]) => !hopByHop.has(n.toLowerCase())), ['Connection', 'close']].flat());
          res.flushHeaders();
          return res;
        });
        if (fault?.dropAnswer) req.socket.destroy();
      } catch {
        req.socket.destroy();
      }
      return undefined;
    });
  });
  server.on('clientError', (_, socket) => socket.destroy());
  await new Promise((done) => server.listen(0, host, done));

  return Object.assign(recorder, {
    port: server.address().port,
    shows: (marker) => Buffer.concat(wire).includes(marker),
    resend: (record) => forward(record),
    /** A genuine `operation_denied` of this server, given to another request. */
    async recordRefusal(aud) {
      const body = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'jack.undefined', arguments: {} } }));
      const { seed, kid } = KEYS.alice;
      const ts = Math.floor(Date.now() / 1000);
      const nonce = randomBytes(16).toString('base64url');
      const sig = signText(seed, requestSigningString({ method: 'POST', target: '/mcp', aud, kid, ts, nonce, body }));
      refusal = await forward({
        method: 'POST', target: '/mcp', body,
        headers: [['Host', 'relay'], ['Content-Type', 'application/json'], ['Content-Length', String(body.length)],
          ['Jack-Auth', `v1 kid=${kid},ts=${ts},nonce=${nonce},sig=${sig}`]],
      });
      if (refusal.status !== 403 || !refusal.body.includes('operation_denied')) throw new Error(`no refusal to replay (status ${refusal.status})`);
      wire.length = 0;
    },
    replayRefusal: () => ({
      ...refusal, headers: refusal.headers.filter(([n]) => !hopByHop.has(n.toLowerCase()) && n.toLowerCase() !== 'content-length'),
    }),
    close: () => new Promise((done) => { server.close(done); server.closeAllConnections(); }),
  });
}
