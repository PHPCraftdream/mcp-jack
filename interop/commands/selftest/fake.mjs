// A fake host that answers the self-test scenarios as the contract says, with
// one deliberate difference chosen by its first argument.
import { randomBytes } from 'node:crypto';
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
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
  const ts = Math.floor(Date.now() / 1000);
  const nonce = randomBytes(16).toString('base64url');
  const url = new URL(config.endpoint);
  const sig = signText(seed, requestSigningString({ method: 'POST', target: url.pathname, aud: config.aud, kid, ts, nonce, body: Buffer.from(body) }));
  const headers = {
    Accept: 'application/json, text/event-stream',
    'Content-Type': is('header') ? 'application/json; charset=utf-8' : 'application/json',
    'Content-Length': Buffer.byteLength(body),
    'MCP-Protocol-Version': '2025-11-25',
    'Jack-Auth': `v1 kid=${kid},ts=${ts},nonce=${nonce},sig=${sig}`,
    ...(is('library-header') ? { 'User-Agent': 'fake' } : {}),
  };
  const send = () => new Promise((done, failed) => {
    const req = request(url, { method: 'POST', headers, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (d) => chunks.push(d));
      res.on('end', () => done(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
    });
    req.on('error', failed);
    req.end(body);
  });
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
