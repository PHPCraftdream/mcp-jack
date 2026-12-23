// A fake host that answers the self-test scenarios as the contract says, with
// one deliberate difference chosen by its first argument.
import { randomBytes } from 'node:crypto';
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { b64u, deriveSession, encodePlaintext, openResponse, sealRequest, transcript, unb64u, x25519, x25519Public } from '../../../spec/tools/enc1/reference.mjs';
import { requestSigningString } from '../../../spec/tools/reference-verifier.mjs';
import { diagnostic, fixtures, identityOf, signText } from '../lib.mjs';
import { HELP, NAMES } from '../scenarios/local.mjs';
import { publicEnvelope } from '../scenarios/remote.mjs';

const [mutation, ...args] = process.argv.slice(2);
const is = (name) => mutation === name;
const option = (name) => args[args.indexOf(name) + 1];
// The fixture's selection of a leading `--host-groups a,b`.
const chosen = args[0] === '--host-groups' ? args.splice(0, 2)[1] : null;
const selection = fixtures.selections.find((s) => s.groups.join(',') === chosen);

async function whoami() {
  const config = JSON.parse(readFileSync(option('--config'), 'utf8'));
  const seed = readFileSync(config.key_file);
  const { kid } = identityOf(seed);
  let body = '{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"jack.whoami"}}';
  if (is('body-byte')) body = body.replace('jack.whoami', 'jack.whoamI');
  const url = new URL(config.endpoint);
  const version = ['MCP-Protocol-Version', '2025-11-25'];
  const post = (bytes, type, extra) => new Promise((done, failed) => {
    const ts = Math.floor(Date.now() / 1000);
    const nonce = randomBytes(16).toString('base64url');
    const sig = signText(seed, requestSigningString({ method: 'POST', target: url.pathname, aud: config.aud, kid, ts, nonce, body: bytes }));
    const headers = {
      Accept: 'application/json, text/event-stream',
      'Content-Type': type,
      'Content-Length': bytes.length,
      'Jack-Auth': `v1 kid=${kid},ts=${ts},nonce=${nonce},sig=${sig}`,
      ...extra,
      ...(is('library-header') ? { 'User-Agent': 'fake' } : {}),
    };
    const req = request(url, { method: 'POST', headers, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => done({ sig, status: res.statusCode, signed: 'jack-auth' in res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', failed);
    req.end(bytes);
  });
  const type = is('header') ? 'application/json; charset=utf-8' : 'application/json';
  const plain = async () => JSON.parse((await post(Buffer.from(body), type, Object.fromEntries([version]))).body.toString('utf8'));
  let send = plain;
  if (config.encryption === 'required' || config.encryption === 'optional') {
    const own = randomBytes(32);
    const clientPublic = x25519Public(own);
    const opened = await post(Buffer.from(JSON.stringify({
      id: 1, jsonrpc: '2.0', method: 'tools/call', params: { arguments: { public_key: b64u(clientPublic), suite: 'enc1' }, name: 'jack.session.open' },
    })), type, Object.fromEntries([version]));
    if (opened.status !== 200 && !(config.encryption === 'optional' && (opened.signed || is('trusts-unsigned')))) return refuse('remote');
    if (opened.status === 200 && !is('plain-after-opening')) {
      const answer = JSON.parse(opened.body.toString('utf8')).result.structuredContent;
      const [sid, serverPublic] = [unb64u(answer.sid), unb64u(answer.public_key)];
      const keys = deriveSession(x25519(own, serverPublic), transcript({
        aud: config.aud, clientKid: kid, requestSig: unb64u(opened.sig), clientPublic, serverPublic, sid,
      }));
      send = async () => {
        const plaintext = encodePlaintext([[version[0].toLowerCase(), version[1]]], Buffer.from(body));
        const envelope = sealRequest({ c2s: keys.c2s, sid, mid: randomBytes(16), method: 'POST', target: url.pathname, plaintext });
        const got = await post(envelope, 'application/jack-encrypted', is('outer-mcp-header') ? Object.fromEntries([version]) : {});
        const message = openResponse({ s2c: keys.s2c, sid, requestSig: unb64u(got.sig), status: got.status, envelope: got.body });
        return JSON.parse(message.body.toString('utf8'));
      };
    }
  }
  const answer = await send();
  if (is('extra-request')) await send();
  const { kid: id, name, admin, not_before: from, not_after: to } = answer.result.structuredContent;
  let text = `${JSON.stringify({ kid: id, name, admin, not_before: from, not_after: to })}\n`;
  if (is('stdout-byte')) text = text.replace('true', 'trUe');
  process.stdout.write(text);
  if (is('secret')) process.stderr.write(seed.toString('base64url'));
}

function keygen() {
  const key = identityOf(randomBytes(32));
  writeFileSync(option('--public'), publicEnvelope(key), { mode: 0o600, flag: 'wx' });
  writeFileSync(option('--secret'), key.seed, { mode: 0o600, flag: 'wx' });
  if (is('file-mode')) chmodSync(option('--secret'), 0o640);
  if (is('extra-file')) writeFileSync(`${option('--secret')}.bak`, 'x', { mode: 0o600 });
}

function refuse(id) {
  let text = diagnostic(id);
  if (is('stderr-byte')) text = text.replace('help', 'helP');
  process.stderr.write(text);
  process.exitCode = is('exit-status') ? 2 : 1;
}

if (selection && args[0] === '--host-names') {
  process.stdout.write(JSON.stringify(is('selection-names') ? NAMES : selection.names));
} else if (selection && args[0] === 'help') {
  const text = `${selection.help.join('\n').replaceAll('{program}', 'jack')}\n`;
  process.stdout.write(is('selection-help') ? HELP : text);
} else if (selection && is('selection-accepts')) {
  refuse('config');
} else if (args[0] === '--host-names') {
  process.stdout.write(JSON.stringify(is('missing-command') ? NAMES.slice(1) : NAMES));
} else if (args[0] === 'help') {
  process.stdout.write(is('changed-help') || is('between-subjects') ? HELP.replace('FILE', 'PATH') : HELP);
} else if (args[0] === 'whoami') await whoami();
else if (args[0] === 'keygen') keygen();
else if (is('extra-option') && args.includes('--kid')) refuse('config');
else refuse('usage');
