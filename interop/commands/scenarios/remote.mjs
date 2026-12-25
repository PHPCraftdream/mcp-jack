// Remote commands against the scripted server (spec 07 section 6).
import { enrollProofString, inviteKeyOf, kidOf, parseAuth, requestSigningString, rotateProofString, strictB64u, verifySig } from '../../../spec/tools/reference-verifier.mjs';
import { AUD, KEYS, created, ensure, fixedSecret, identityOf, near, refusal } from '../lib.mjs';

const SERVER = { seed: KEYS.svc.seed, kid: KEYS.svc.kid };
const b64u = (b) => Buffer.from(b).toString('base64url');
export const INVITE_CODE = b64u(fixedSecret('invite code'));
const INVITE_ID = inviteKeyOf(INVITE_CODE).invite_id;
const BOB = KEYS.bob;
const TEXT = 'q"b\\s/\b\t\n\f\r\u0001\u001f\u007f<&>\u00e9\u2028\u{1F600}';

export const publicEnvelope = (key) =>
  JSON.stringify({ crv: 'Ed25519', kid: key.kid, kty: 'OKP', type: 'user-key/public', v: 1, x: key.public_key });
export const privateEnvelope = (key) => JSON.stringify({
  crv: 'Ed25519', d: b64u(key.seed), kid: key.kid, kty: 'OKP', type: 'user-key/private', v: 1, x: key.public_key,
});

export function clientConfig(run, server, overrides = {}) {
  return {
    version: 1, endpoint: server.url, aud: AUD, server_public_key: KEYS.svc.public_key, server_kid: KEYS.svc.kid,
    key_file: run.path('key'), key_format: 'raw-seed', call_timeout_ms: 20000, ...overrides,
  };
}

/** Writes the client key and config; returns the config path. */
export function client(run, server, { overrides = {}, key = KEYS.alice.seed, name = 'client.json' } = {}) {
  run.secret(key);
  run.secret(KEYS.svc.seed);
  const config = clientConfig(run, server, overrides);
  run.file('key', key);
  return run.file(name, JSON.stringify(config));
}

const canonical = (value) => JSON.stringify(value, (_, v) => (v && typeof v === 'object' && !Array.isArray(v)
  ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]])) : v));

export function result(structured, members = {}) {
  return JSON.stringify({ jsonrpc: '2.0', id: 1, result: { content: [], structuredContent: structured, isError: false }, ...members });
}
export const signed = (body, extra = {}) => ({ status: 200, body, sign: SERVER, ...extra });
export const failureBody = (code) => JSON.stringify({ error: { code, message: `server says ${code}` } });

const argumentsOf = (request) => JSON.parse(request.body).params.arguments;

/**
 * Checks the meaning of one request and replaces its fresh values by labels.
 * `extra` handles tool arguments that are fresh; `raw` is the received body
 * where `request.body` holds the decrypted one.
 */
function checkRequest(request, { server, caller, extra, raw }) {
  const header = (name) => request.headers.find(([n]) => n === name);
  const auth = header('jack-auth');
  ensure(auth, 'request has no Jack-Auth');
  const parsed = parseAuth([auth[1]], ['kid', 'ts', 'nonce', 'sig']);
  ensure(!parsed.code, 'request Jack-Auth is malformed');
  ensure(parsed.kid === caller.kid, 'request is signed under another kid than the configured key');
  ensure(near(parsed.ts), 'request ts is not the current time');
  const body = raw ?? Buffer.from(request.body, 'utf8');
  const signing = requestSigningString({ method: request.method, target: request.target, aud: AUD, ...parsed, body });
  ensure(verifySig(caller.public_key, signing, parsed.sig), 'request signature does not verify');
  auth[1] = auth[1].replace(parsed.nonce, '<nonce>').replace(`ts=${parsed.ts}`, 'ts=<ts>').replace(parsed.sig, '<sig>');
  const host = header('host');
  if (host?.[1] === server.authority) host[1] = '<host>';
  const length = header('content-length');
  if (length?.[1] === String(body.length)) length[1] = '<length>';
  if (extra) request.body = extra(request.body, parsed);
}

export function expectedRequest(tool, args, { caller = KEYS.alice, modern = false } = {}) {
  const meta = modern ? {
    _meta: { 'io.modelcontextprotocol/clientCapabilities': {}, 'io.modelcontextprotocol/protocolVersion': '2026-07-28' },
  } : {};
  // The exact header set of a request: no User-Agent, no Accept-Encoding and
  // nothing else. Names are compared in lower case and in any order.
  const headers = [
    ['accept', 'application/json, text/event-stream'],
    ['connection', 'close'],
    ['content-length', '<length>'],
    ['content-type', 'application/json'],
    ['host', '<host>'],
    ['jack-auth', `v1 kid=${caller.kid},ts=<ts>,nonce=<nonce>,sig=<sig>`],
    ...(modern ? [['mcp-method', 'tools/call'], ['mcp-name', tool]] : []),
    ['mcp-protocol-version', modern ? '2026-07-28' : '2025-11-25'],
  ];
  const body = canonical({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool, arguments: args, ...meta } });
  return { method: 'POST', target: '/mcp', headers, body };
}

/**
 * One command against one scripted answer. `reply(args)` builds the answer
 * from the request arguments. `encrypted` is the enc1 side of encryption.mjs.
 */
export async function exchange(run, command, { reply, overrides = {}, caller = KEYS.alice, extra, expect, at, encrypted, host } = {}) {
  const plainHandler = (request) => reply(argumentsOf(request));
  const handler = encrypted ? encrypted.handler(plainHandler) : plainHandler;
  const server = at?.server ?? await run.server(handler, host === undefined ? {} : { host });
  server.handler = handler;
  const path = at?.config ?? client(run, server, { overrides, key: caller.seed });
  const observation = await run.exec([command[0], '--config', path, ...command.slice(1)], { server });
  encrypted?.reveal(observation);
  observation.requests.forEach((request, i) => checkRequest(request, { server, caller, extra, raw: encrypted?.raw(i) }));
  run.expect(observation, typeof expect === 'function' ? expect(observation) : expect);
  return { server, config: path, observation };
}

// ---- the remote commands: arguments, request, answer and output -------------

const entry = (key, name, extra = {}) => ({ kid: key.kid, public_key: key.public_key, name, admin: false, not_before: null, not_after: null, ...extra });
const ENTRY_ORDER = ['kid', 'public_key', 'name', 'admin', 'not_before', 'not_after'];
const INVITE_ORDER = ['invite_id', 'admin', 'created_by', 'created_at', 'expires_at'];
const USED_ORDER = [...INVITE_ORDER, 'used_by', 'used_at'];
const pick = (order, value) => Object.fromEntries(order.map((k) => [k, value[k]]));
// The answer has another member order and a member that must not be printed.
const shuffled = (value) => ({ unknown_member: 'x', ...Object.fromEntries(Object.entries(value).reverse()) });
const line = (value) => `${JSON.stringify(value)}\n`;

const invite = { invite_id: INVITE_ID, admin: true, created_by: KEYS.alice.kid, created_at: 1000, expires_at: 999999999999 };
const used = { ...invite, admin: false, created_by: 'bootstrap', used_by: BOB.kid, used_at: 2000 };

/** Fresh enrollment proof: verified against the invite key, then labelled. */
export function enrollExtra(name) {
  return (body, auth) => {
    const { invite_proof: proof } = JSON.parse(body).params.arguments;
    ensure(strictB64u(proof, 64), 'invite_proof is not a canonical signature');
    const text = enrollProofString({ aud: AUD, kid: auth.kid, name, ts: auth.ts });
    ensure(verifySig(inviteKeyOf(INVITE_CODE).invite_key, text, proof), 'enrollment proof does not verify');
    return body.replace(proof, '<proof>');
  };
}

export function enrollSetup(run, mode) {
  run.secret(INVITE_CODE);
  return run.file('invite', INVITE_CODE, mode);
}

export const NAMES = { enroll: 'carol' };

/** Every simple remote command: CLI tail, tool, wire arguments, answer and output. */
export function simpleCommands(run) {
  const kid = ['--kid', BOB.kid];
  const admin = { kid: KEYS.alice.kid, name: TEXT, admin: true, not_before: null, not_after: null };
  const bob = entry(BOB, 'bob', { admin: true, not_before: 0, not_after: 999999999999 });
  const list = [entry(KEYS.alice, TEXT), bob];
  return {
    whoami: { cli: ['whoami'], tool: 'jack.whoami', args: {}, answer: shuffled(admin), output: line(admin) },
    'user-list': {
      cli: ['user-list'], tool: 'jack.admin.user.list', args: {},
      answer: { users: list.map(shuffled) }, output: line(list.map((e) => pick(ENTRY_ORDER, e))),
    },
    'user-list-empty': { cli: ['user-list'], tool: 'jack.admin.user.list', args: {}, answer: { users: [] }, output: '[]\n' },
    'user-get': { cli: ['user-get', ...kid], tool: 'jack.admin.user.get', args: { kid: BOB.kid }, answer: shuffled(bob), output: line(bob) },
    'user-create': {
      cli: ['user-create', '--public', run.file('public', publicEnvelope(BOB)), '--name', 'bob', '--admin', 'true', '--not-before', '0', '--not-after', '999999999999'],
      tool: 'jack.admin.user.create',
      args: { admin: true, name: 'bob', not_after: 999999999999, not_before: 0, public_key: BOB.public_key },
      answer: { kid: BOB.kid }, output: line({ kid: BOB.kid }),
    },
    'user-create-no-times': {
      cli: ['user-create', '--public', run.path('public'), '--name', 'bob', '--admin', 'false'],
      tool: 'jack.admin.user.create', args: { admin: false, name: 'bob', public_key: BOB.public_key },
      answer: { kid: BOB.kid }, output: line({ kid: BOB.kid }),
    },
    'user-set-admin': {
      cli: ['user-set-admin', ...kid, '--admin', 'false'], tool: 'jack.admin.user.set_admin',
      args: { admin: false, kid: BOB.kid }, answer: entry(BOB, 'bob'), output: line({ kid: BOB.kid, admin: false }),
    },
    'user-revoke': { cli: ['user-revoke', ...kid], tool: 'jack.admin.user.revoke', args: { kid: BOB.kid }, answer: { kid: BOB.kid }, output: line({ kid: BOB.kid }) },
    'invite-list': {
      cli: ['invite-list'], tool: 'jack.admin.invite.list', args: {},
      answer: { invites: [shuffled(invite)], used_invites: [shuffled(used)] }, output: line([pick(INVITE_ORDER, invite)]),
    },
    'invite-list-used': {
      cli: ['invite-list-used'], tool: 'jack.admin.invite.list', args: {},
      answer: { invites: [shuffled(invite)], used_invites: [shuffled(used)] }, output: line([pick(USED_ORDER, used)]),
    },
    'invite-revoke': {
      cli: ['invite-revoke', '--invite-id', INVITE_ID], tool: 'jack.admin.invite.revoke',
      args: { invite_id: INVITE_ID }, answer: { invite_id: INVITE_ID }, output: line({ invite_id: INVITE_ID }),
    },
  };
}

const INVITE_CREATE_ARGS = { admin: false, ttl_seconds: 3600 };
export const inviteAnswer = (extra = {}) => ({ code: INVITE_CODE, expires_at: 4000, invite_id: INVITE_ID, ...extra });
const inviteCli = (run, more = []) => ['invite-create', '--invite-file', run.path('new-invite'), '--admin', 'false', ...more];

function checkNewKey(run, observation) {
  const file = observation.files['new-key'];
  ensure(file?.content?.length === 32, 'the new key file does not hold a 32-byte seed');
  const next = identityOf(Buffer.from(file.content));
  run.secret(next.seed);
  file.content = '<new seed>';
  return next;
}

/** key-rotate: the proof and the new key are fresh. */
export async function rotate(run, { reply, overrides = {}, expect, encrypted }) {
  const handler = (request) => reply(argumentsOf(request));
  const server = await run.server(encrypted ? encrypted.handler(handler) : handler);
  const config = client(run, server, { overrides });
  const observation = await run.exec(['key-rotate', '--config', config, '--new-key-file', run.path('new-key')], { server });
  const next = checkNewKey(run, observation);
  encrypted?.reveal(observation);
  observation.requests.forEach((request, i) => {
    checkRequest(request, {
      server, caller: KEYS.alice, raw: encrypted?.raw(i),
      extra: (body, auth) => {
        if (JSON.parse(body).params.name !== 'jack.key.rotate') return body;
        const { public_key: publicKey, proof } = JSON.parse(body).params.arguments;
        ensure(publicKey === next.public_key, 'public_key of the request is not the key of the new key file');
        const text = rotateProofString({ aud: AUD, oldKid: KEYS.alice.kid, newKid: next.kid, ts: auth.ts });
        ensure(strictB64u(proof, 64) && verifySig(publicKey, text, proof), 'rotation proof does not verify');
        return body.replace(proof, '<proof>').replace(publicKey, '<new public key>');
      },
    });
  });
  ensure(next.kid !== KEYS.alice.kid && next.kid !== KEYS.svc.kid, 'the new key is not new');
  observation.stdout = observation.stdout.replace(next.kid, '<new kid>');
  const modern = overrides.era === 'modern';
  const request = expectedRequest('jack.key.rotate', { proof: '<proof>', public_key: '<new public key>' }, { modern });
  run.expect(observation, {
    files: { 'new-key': created('<new seed>') },
    requests: encrypted ? encrypted.requests(request, { modern }) : [request],
    ...expect,
  });
  return { server, next, config };
}

// ---- scenarios ---------------------------------------------------------------

function successScenarios() {
  const scenarios = [];
  const names = ['whoami', 'user-list', 'user-list-empty', 'user-get', 'user-create', 'user-create-no-times', 'user-set-admin', 'user-revoke', 'invite-list', 'invite-list-used', 'invite-revoke'];
  for (const era of ['legacy', 'modern', 'auto']) {
    for (const name of names) {
      if (era === 'auto' && name !== 'whoami') continue;
      scenarios.push({
        id: `success/${name}/${era}`,
        async run(run) {
          const spec = simpleCommands(run)[name];
          if (name === 'user-create-no-times') run.file('public', publicEnvelope(BOB));
          const overrides = era === 'legacy' ? {} : { era };
          await exchange(run, spec.cli, {
            overrides,
            reply: () => signed(result(spec.answer)),
            expect: { stdout: spec.output, requests: [expectedRequest(spec.tool, spec.args, { modern: era === 'modern' })] },
          });
        },
      });
    }
    if (era === 'auto') continue;
    const overrides = era === 'legacy' ? {} : { era };
    const modern = era === 'modern';
    scenarios.push({
      id: `success/enroll/${era}`,
      async run(run) {
        const inviteFile = enrollSetup(run);
        await exchange(run, ['enroll', '--invite-file', inviteFile, '--name', NAMES.enroll], {
          overrides,
          reply: () => signed(result({ kid: KEYS.alice.kid, name: NAMES.enroll, admin: true })),
          extra: enrollExtra(NAMES.enroll),
          expect: {
            requests: [expectedRequest('jack.enroll', {
              invite_key: inviteKeyOf(INVITE_CODE).invite_key, invite_proof: '<proof>', name: NAMES.enroll, public_key: KEYS.alice.public_key,
            }, { modern })],
          },
        });
      },
    });
    scenarios.push({
      id: `success/key-rotate/${era}`,
      async run(run) {
        await rotate(run, {
          overrides,
          reply: (args) => signed(result({ kid: identityKid(args.public_key) })),
          expect: { stdout: line({ kid: '<new kid>' }) },
        });
      },
    });
  }
  for (const [id, more, args] of [
    ['default-ttl', [], INVITE_CREATE_ARGS],
    ['all-ttl', ['--ttl-seconds', '604800', '--key-ttl-seconds', '31536000'], { admin: false, key_ttl_seconds: 31536000, ttl_seconds: 604800 }],
  ]) {
    scenarios.push({
      id: `success/invite-create/${id}`,
      async run(run) {
        run.secret(INVITE_CODE);
        await exchange(run, inviteCli(run, more), {
          reply: () => signed(result(inviteAnswer())),
          expect: {
            stdout: line({ invite_id: INVITE_ID, expires_at: 4000 }),
            files: { 'new-invite': created(INVITE_CODE) },
            requests: [expectedRequest('jack.admin.invite.create', args)],
          },
        });
      },
    });
  }
  return scenarios;
}

const identityKid = (publicKey) => kidOf(Buffer.from(publicKey, 'base64url'));

/**
 * The remote commands as cases whose answer the scenario chooses: each leaves
 * the files of a sent request and nothing on the output.
 */
function commandCases() {
  const simple = ['whoami', 'user-list', 'user-get', 'user-create', 'user-set-admin', 'user-revoke', 'invite-list', 'invite-list-used', 'invite-revoke'];
  const cases = simple.map((name) => [name, async (run, reply, expect) => {
    const spec = simpleCommands(run)[name];
    await exchange(run, spec.cli, { reply, expect: { ...expect, requests: [expectedRequest(spec.tool, spec.args)] } });
  }]);
  cases.push(['invite-create', async (run, reply, expect) => {
    await exchange(run, inviteCli(run), {
      reply,
      expect: { ...expect, files: { 'new-invite': created('') }, requests: [expectedRequest('jack.admin.invite.create', INVITE_CREATE_ARGS)] },
    });
  }]);
  cases.push(['key-rotate', async (run, reply, expect) => {
    await rotate(run, { reply, expect });
  }]);
  cases.push(['enroll', async (run, reply, expect) => {
    const inviteFile = enrollSetup(run);
    await exchange(run, ['enroll', '--invite-file', inviteFile, '--name', NAMES.enroll], {
      reply, extra: enrollExtra(NAMES.enroll),
      expect: {
        ...expect,
        requests: [expectedRequest('jack.enroll', {
          invite_key: inviteKeyOf(INVITE_CODE).invite_key, invite_proof: '<proof>', name: NAMES.enroll, public_key: KEYS.alice.public_key,
        })],
      },
    });
  }]);
  return cases;
}

function refusalScenarios() {
  const scenarios = [];
  const cases = commandCases();
  const add = (id, name, reply, expect) => {
    const run = cases.find(([n]) => n === name)[1];
    scenarios.push({ id: `${id}/${name}`, run: (r) => run(r, () => reply, expect) });
  };
  for (const [name] of cases) {
    for (const [status, code] of [[403, 'admin_required'], [404, 'unknown_target'], [409, 'name_taken']]) {
      add(`signed-${status}`, name, signed(failureBody(code), { status }), refusal('status', status));
    }
  }
  const unsigned401 = { status: 401, body: failureBody('unknown_key'), sign: null };
  add('used-invite-unsigned-401', 'enroll', unsigned401, refusal('enroll-401'));
  add('used-invite-signed-401', 'enroll', signed(failureBody('unknown_key'), { status: 401 }), refusal('enroll-401'));
  add('used-invite-signed-403', 'enroll', signed(failureBody('invalid_invite'), { status: 403 }), refusal('status', 403));
  add('unsigned-401', 'whoami', unsigned401, refusal('remote'));
  add('signed-401', 'whoami', signed(failureBody('unknown_key'), { status: 401 }), refusal('status', 401));

  add('signed-redirect', 'enroll', signed('', { status: 307, headers: [['Location', '/elsewhere']] }), refusal('remote'));
  add('expires-at-zero', 'invite-create', signed(result(inviteAnswer({ expires_at: 0 }))), refusal('remote'));
  for (const name of ['invite-list', 'invite-list-used']) {
    add('no-invites', name, signed(result({ used_invites: [] })), refusal('remote'));
    add('no-used-invites', name, signed(result({ invites: [] })), refusal('remote'));
  }

  // A wrong echo of what the request named.
  const other = KEYS.carol.kid;
  add('wrong-echo', 'user-get', signed(result(entry(KEYS.carol, 'carol'))), refusal('remote'));
  add('wrong-echo', 'user-create', signed(result({ kid: other })), refusal('remote'));
  add('wrong-echo', 'user-set-admin', signed(result(entry(BOB, 'bob', { admin: true }))), refusal('remote'));
  add('wrong-echo', 'user-revoke', signed(result({ kid: other })), refusal('remote'));
  add('wrong-echo', 'invite-revoke', signed(result({ invite_id: other })), refusal('remote'));
  add('wrong-echo', 'invite-create', signed(result(inviteAnswer({ invite_id: other }))), refusal('remote'));
  add('wrong-echo', 'key-rotate', signed(result({ kid: other })), refusal('remote'));
  return scenarios;
}

/** `depth` nested arrays. */
const nested = (depth) => JSON.parse(`${'['.repeat(depth)}${']'.repeat(depth)}`);

/** Answers that must be refused, or accepted, shown with whoami. */
function answerScenarios() {
  const answer = () => simpleCommands({ file: () => '', path: () => '' }).whoami;
  const good = () => result(answer().answer);
  const json = ['Content-Type', 'application/json'];
  const bad = {
    'unsigned-200': () => ({ body: good(), sign: null }),
    'foreign-signature': () => ({ body: good(), sign: { seed: KEYS.erin.seed, kid: KEYS.erin.kid } }),
    'foreign-seed-pinned-kid': () => ({ body: good(), sign: { seed: KEYS.erin.seed, kid: KEYS.svc.kid } }),
    oversized: () => signed(result({ ...answer().answer, filler: 'a'.repeat(1048576) })),
    'duplicate-member': () => signed(good().replace('"admin":true', '"admin":true,"admin":true')),
    'duplicate-unknown-member': () => signed(good().replace('"isError":false', '"isError":false,"a":{"b":1,"b":1}')),
    'wrong-id': () => signed(good().replace('"id":1', '"id":2')),
    'string-id': () => signed(good().replace('"id":1', '"id":"1"')),
    'error-member': () => signed(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -1, message: 'server text' } })),
    'is-error': () => signed(good().replace('"isError":false', '"isError":true')),
    'no-structured-content': () => signed(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { content: [] } })),
    'missing-member': () => signed(result({ kid: KEYS.alice.kid })),
    'wrong-type': () => signed(good().replace('"admin":true', '"admin":"true"')),
    'not-json': () => signed('not json'),
    'invalid-utf8': () => {
      const [head, tail] = good().split('"unknown_member":"x"');
      return signed(Buffer.concat([Buffer.from(`${head}"unknown_member":"`), Buffer.from([0xff]), Buffer.from(`"${tail}`)]));
    },
    'unpaired-high-surrogate': () => signed(good().replace('"unknown_member":"x"', '"unknown_member":"\\ud800"')),
    'unpaired-low-surrogate-name': () => signed(good().replace('"unknown_member":"x"', '"unknown_member":{"\\udc00":1}')),
    'duplicate-in-array': () => signed(good().replace('"unknown_member":"x"', '"unknown_member":[{"b":1,"b":1}]')),
    'duplicate-escaped-member': () => signed(good().replace('"unknown_member":"x"', '"unknown_member":{"b":1,"\\u0062":1}')),
    'nesting-65': () => signed(result(answer().answer, { deep: nested(64) })),
    'nesting-65-inside': () => signed(result({ ...answer().answer, deep: nested(62) })),
  };
  const protocol = {
    'content-type-text': () => signed(good(), { headers: [['Content-Type', 'text/plain']] }),
    // A stream type is judged after the signature, like any other.
    'content-type-stream': () => signed(good(), { headers: [['Content-Type', 'text/event-stream']] }),
    'content-type-missing': () => signed(good(), { headers: [] }),
    'content-type-twice': () => signed(good(), { headers: [json, json] }),
    'content-encoding': () => signed(good(), { headers: [json, ['Content-Encoding', 'identity']] }),
    'wrong-protocol-version': () => signed(good(), { headers: [json, ['MCP-Protocol-Version', '2026-07-28']] }),
    'protocol-version-twice': () => signed(good(), { headers: [json, ['MCP-Protocol-Version', '2025-11-25'], ['MCP-Protocol-Version', '2025-11-25']] }),
  };
  const accepted = {
    'content-type-parameter': () => signed(good(), { headers: [['Content-Type', 'application/json; charset=utf-8']] }),
    'matching-protocol-version': () => signed(good(), { headers: [json, ['MCP-Protocol-Version', '2025-11-25']] }),
    'is-error-absent': () => signed(good().replace(',"isError":false', '')),
    'paired-surrogate': () => signed(good().replace('"unknown_member":"x"', '"unknown_member":"\\ud83d\\ude00"')),
    // The outer object is the first level; structuredContent is the third.
    'nesting-64': () => signed(result(answer().answer, { deep: nested(63) })),
    'nesting-64-inside': () => signed(result({ ...answer().answer, deep: nested(61) })),
  };
  const make = (id, reply, expect, overrides = {}) => ({
    id: `answer/${id}`,
    async run(run) {
      const spec = answer();
      const full = typeof expect === 'function' ? expect(spec) : expect;
      await exchange(run, spec.cli, {
        overrides, reply,
        expect: { ...full, requests: [expectedRequest(spec.tool, spec.args, { modern: overrides.era === 'modern' })] },
      });
    },
  });
  return [
    ...Object.entries(bad).map(([id, reply]) => make(id, reply, refusal('remote'))),
    ...[301, 302, 303, 307, 308].flatMap((status) => {
      const redirect = { status, headers: [['Location', '/elsewhere']] };
      return [
        make(`signed-redirect-${status}`, () => signed('', redirect), refusal('remote')),
        make(`unsigned-redirect-${status}`, () => ({ ...redirect, sign: null }), refusal('remote')),
      ];
    }),
    ...[202, 304, 500].map((status) => make(`signed-status-${status}`, () => signed('', { status }), refusal('status', status))),
    ...Object.entries(protocol).map(([id, reply]) => make(id, reply, refusal('protocol'))),
    ...Object.entries(accepted).map(([id, reply]) => make(id, reply, (spec) => ({ stdout: spec.output }))),
    make('modern-legacy-version', () => signed(good(), { headers: [json, ['MCP-Protocol-Version', '2025-11-25']] }), refusal('protocol'), { era: 'modern' }),
    make('wrong-pinned-key', () => signed(good()), refusal('remote'), { server_public_key: KEYS.erin.public_key, server_kid: KEYS.erin.kid }),
    make('dropped', () => ({ drop: true }), refusal('remote')),
    // Long enough for a loaded machine to deliver the request.
    make('timeout', () => ({ hang: true }), refusal('remote'), { call_timeout_ms: 3000 }),
  ];
}

/** A lost key-rotate answer: whoami with both keys shows which one is known. */
const lostRotation = {
  id: 'key-rotate/lost-answer',
  async run(run) {
    let known = null;
    const { next, server, config } = await rotate(run, {
      reply: (args) => {
        known = args.public_key;
        return { drop: true };
      },
      expect: refusal('remote'),
    });
    ensure(known === next.public_key, 'the server was told another key than the file holds');
    const spec = simpleCommands(run).whoami;
    // The same server, now knowing only the new key, answers the old one.
    server.handler = () => ({ status: 401, body: failureBody('unknown_key'), sign: null });
    const old = await run.exec(['whoami', '--config', config], { server });
    for (const request of old.requests) checkRequest(request, { server, caller: KEYS.alice });
    run.expect(old, { ...refusal('remote'), requests: [expectedRequest(spec.tool, spec.args)] });
    const second = await run.server(() => signed(result(spec.answer)));
    const path = run.file('client-new.json', JSON.stringify(clientConfig(run, second, { key_file: run.path('new-key') })));
    const observation = await run.exec(['whoami', '--config', path], { server: second });
    for (const request of observation.requests) {
      checkRequest(request, { server: second, caller: next });
      const auth = request.headers.find(([n]) => n === 'jack-auth');
      auth[1] = auth[1].replace(next.kid, '<new kid>');
    }
    run.expect(observation, { stdout: spec.output, requests: [expectedRequest(spec.tool, spec.args, { caller: { kid: '<new kid>' } })] });
  },
};

/** Every accepted key_format, and the refusals of a key. */
function keyScenarios() {
  const credential = (config, key, url = config.endpoint) => JSON.stringify({
    aud: AUD, client_key: privateEnvelope(key), server_kid: KEYS.svc.kid, server_public_key: KEYS.svc.public_key,
    type: 'user-key/credential/client', url, v: 1,
  });
  const make = (id, format, content, ok, key = KEYS.alice) => ({
    id: `key/${id}`,
    async run(run) {
      const spec = simpleCommands(run).whoami;
      const server = await run.server(() => signed(result(spec.answer)));
      const config = client(run, server, { overrides: { key_format: format } });
      run.secret(key.seed);
      run.file('key', content(clientConfig(run, server)));
      await exchange(run, spec.cli, {
        at: { server, config },
        reply: () => signed(result(spec.answer)),
        expect: ok ? { stdout: spec.output, requests: [expectedRequest(spec.tool, spec.args)] } : refusal('config'),
      });
    },
  });
  return [
    make('private-envelope', 'private-envelope', () => privateEnvelope(KEYS.alice), true),
    make('credential', 'credential', (c) => credential(c, KEYS.alice), true),
    make('credential-other-url', 'credential', (c) => credential(c, KEYS.alice, 'https://commands.test/other'), false),
    make('public-as-private', 'private-envelope', () => publicEnvelope(KEYS.alice), false),
    make('seed-31', 'raw-seed', () => KEYS.alice.seed.subarray(1), false),
    make('seed-33', 'raw-seed', () => Buffer.concat([KEYS.alice.seed, Buffer.from([0])]), false),
    make('oversized-key', 'private-envelope', () => `${privateEnvelope(KEYS.alice)}${' '.repeat(4096)}`, false),
    make('server-key', 'raw-seed', () => KEYS.svc.seed, false, KEYS.svc),
  ];
}

export function remoteScenarios() {
  return [...successScenarios(), ...refusalScenarios(), ...answerScenarios(), lostRotation, ...keyScenarios()];
}
