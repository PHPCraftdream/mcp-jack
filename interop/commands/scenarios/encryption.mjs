// Remote commands with `encryption` on (spec 07 section 6). The scripted server
// uses the reference model of spec/tools/enc1, not an SDK.
import { randomBytes } from 'node:crypto';
import {
  b64u, deriveSession, encodePlaintext, openRequest, sealResponse, transcript, unb64u, x25519, x25519Public,
} from '../../../spec/tools/enc1/reference.mjs';
import { inviteKeyOf, kidOf, parseAuth, strictB64u } from '../../../spec/tools/reference-verifier.mjs';
import { AUD, KEYS, created, ensure, refusal } from '../lib.mjs';
import { externalAddress } from '../server.mjs';
import {
  INVITE_CODE, enrollExtra, enrollSetup, exchange, expectedRequest, failureBody, inviteAnswer, result, rotate, signed, simpleCommands,
} from './remote.mjs';

const OPEN_TOOL = 'jack.session.open';
const ENVELOPE = Buffer.from('JKE1');
const isMcp = (name) => name.toLowerCase().startsWith('mcp-');

/** A request as it looks when `request` leaves in an envelope. */
const sealedOf = (request) => ({
  ...request,
  headers: request.headers.filter(([n]) => !isMcp(n))
    .map(([n, v]) => (n === 'content-type' ? [n, 'application/jack-encrypted'] : [n, v])),
  inner: request.headers.filter(([n]) => isMcp(n)),
});
export const openingRequest = (options) => expectedRequest(OPEN_TOOL, { public_key: '<x25519>', suite: 'enc1' }, options);
/** The two requests of an encrypted command. */
export const encryptedRequests = (request, options) => [openingRequest(options), sealedOf(request)];

/**
 * A server side of enc1 for one command. `open(answer)` replaces the answer to
 * the opening, where `answer` is the correct result; `seal(envelope)` changes a
 * sealed answer. A reply with `plain` is sent as it is.
 */
export function encryptedServer({ aud = AUD, open, seal = (e) => e } = {}) {
  const wire = [];
  let session = null;

  function opening(auth, args) {
    ensure(args.suite === 'enc1' && strictB64u(args.public_key, 32), 'the opening arguments are not those of enc1');
    const seed = randomBytes(32);
    const sid = randomBytes(16);
    const publicKey = x25519Public(seed);
    const text = transcript({
      aud, clientKid: auth.kid, requestSig: unb64u(auth.sig), clientPublic: unb64u(args.public_key), serverPublic: publicKey, sid,
    });
    session = { sid, ...deriveSession(x25519(seed, unb64u(args.public_key)), text) };
    const answer = { suite: 'enc1', sid: b64u(sid), public_key: b64u(publicKey), expires_in: 3600 };
    return open ? open(answer) : signed(result(answer));
  }

  function sealed(reply, auth) {
    if (reply.plain || reply.drop || reply.hang) return reply;
    const headers = reply.headers ?? [['Content-Type', 'application/json']];
    const inside = ([n]) => isMcp(n) || n.toLowerCase() === 'content-type';
    const block = headers.filter(inside).map(([n, v]) => [n.toLowerCase(), v]);
    const envelope = sealResponse({
      s2c: session.s2c, sid: session.sid, rid: randomBytes(16), requestSig: unb64u(auth.sig), status: reply.sealStatus ?? reply.status ?? 200,
      plaintext: encodePlaintext(block, Buffer.from(reply.body ?? '')),
    });
    return {
      ...reply, body: seal(envelope),
      headers: [...headers.filter((h) => !inside(h)), ['Content-Type', 'application/jack-encrypted'], ...(reply.outer ?? [])],
    };
  }

  return {
    /** Wraps `reply(request)`, which sees the decrypted request. */
    handler: (reply) => (request, raw) => {
      const record = { raw };
      wire.push(record);
      const auth = parseAuth([request.headers.find(([n]) => n === 'jack-auth')?.[1] ?? ''], ['kid', 'ts', 'nonce', 'sig']);
      if (raw.subarray(0, 4).equals(ENVELOPE)) {
        ensure(session, 'an envelope arrived without a session');
        const { headers, body } = openRequest({ c2s: session.c2s, sid: session.sid, method: request.method, target: request.target, envelope: raw });
        record.inner = headers.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
        record.body = body.toString('utf8');
        return sealed(reply({ ...request, body: record.body }), auth);
      }
      const { name, arguments: args } = JSON.parse(request.body).params;
      if (name !== OPEN_TOOL) return reply(request);
      record.body = request.body.replace(args.public_key, '<x25519>');
      return opening(auth, args);
    },
    raw: (index) => wire[index]?.raw,
    requests: encryptedRequests,
    /** Puts what the envelopes held in place of the received bytes. */
    reveal(observation) {
      observation.requests.forEach((request, i) => {
        const { inner, body } = wire[i];
        if (body !== undefined) request.body = body;
        if (!inner) return;
        for (const hidden of [body, JSON.parse(body).params.name]) {
          ensure(!wire[i].raw.includes(hidden), 'the envelope shows its content');
        }
        request.inner = inner;
      });
    },
  };
}

const MODES = ['optional', 'required'];
const ERAS = ['legacy', 'modern'];
const settings = (encryption, era = 'legacy') => ({ encryption, ...(era === 'legacy' ? {} : { era }) });
const line = (value) => `${JSON.stringify(value)}\n`;
const INVITE_ARGS = { admin: false, ttl_seconds: 3600 };
const inviteCli = (run) => ['invite-create', '--invite-file', run.path('new-invite'), '--admin', 'false'];

function successScenarios() {
  const names = Object.keys(simpleCommands({ file: () => '', path: () => '' })).filter((n) => n !== 'user-create-no-times');
  const scenarios = [];
  for (const mode of MODES) {
    for (const era of ERAS) {
      const modern = era === 'modern';
      const add = (name, run) => scenarios.push({ id: `encryption/${mode}/${name}/${era}`, run });
      const overrides = settings(mode, era);
      for (const name of names) {
        add(name, async (run) => {
          const spec = simpleCommands(run)[name];
          await exchange(run, spec.cli, {
            overrides, encrypted: encryptedServer(), reply: () => signed(result(spec.answer)),
            expect: { stdout: spec.output, requests: encryptedRequests(expectedRequest(spec.tool, spec.args, { modern }), { modern }) },
          });
        });
      }
      add('invite-create', async (run) => {
        run.secret(INVITE_CODE);
        await exchange(run, inviteCli(run), {
          overrides, encrypted: encryptedServer(), reply: () => signed(result(inviteAnswer())),
          expect: {
            stdout: line({ invite_id: inviteAnswer().invite_id, expires_at: 4000 }), files: { 'new-invite': created(INVITE_CODE) },
            requests: encryptedRequests(expectedRequest('jack.admin.invite.create', INVITE_ARGS, { modern }), { modern }),
          },
        });
      });
      add('key-rotate', async (run) => {
        await rotate(run, {
          overrides, encrypted: encryptedServer(), reply: (args) => signed(result({ kid: kidOf(unb64u(args.public_key)) })),
          expect: { stdout: line({ kid: '<new kid>' }) },
        });
      });
      // The key is not registered yet, so enrollment stays unencrypted.
      add('enroll', async (run) => {
        const inviteFile = enrollSetup(run);
        await exchange(run, ['enroll', '--invite-file', inviteFile, '--name', 'carol'], {
          overrides, encrypted: encryptedServer(), extra: enrollExtra('carol'),
          reply: () => signed(result({ kid: KEYS.alice.kid, name: 'carol', admin: true })),
          expect: {
            requests: [expectedRequest('jack.enroll', {
              invite_key: inviteKeyOf(INVITE_CODE).invite_key, invite_proof: '<proof>', name: 'carol', public_key: KEYS.alice.public_key,
            }, { modern })],
          },
        });
      });
    }
  }
  return scenarios;
}

/** whoami with an answer to the opening that is not the correct one. */
function openingScenarios() {
  const foreign = { seed: KEYS.erin.seed, kid: KEYS.erin.kid };
  const denied = failureBody('operation_denied');
  const edited = (change) => (answer) => signed(result({ ...answer, ...change }));
  const failures = {
    'unsigned-403': () => ({ status: 403, body: denied, sign: null }),
    'foreign-403': () => ({ status: 403, body: denied, sign: foreign }),
    'foreign-seed-403': () => ({ status: 403, body: denied, sign: { seed: KEYS.erin.seed, kid: KEYS.svc.kid } }),
    'other-403': () => signed(failureBody('admin_required'), { status: 403 }),
    'denied-as-404': () => signed(denied, { status: 404 }),
    'denied-as-200': () => signed(denied),
    'signed-401': () => signed(failureBody('unknown_key'), { status: 401 }),
    'signed-429': () => signed(failureBody('session_limit_exceeded'), { status: 429 }),
    'signed-500': () => signed('', { status: 500 }),
    redirect: () => signed('', { status: 307, headers: [['Location', '/elsewhere']] }),
    dropped: () => ({ drop: true }),
    'unsigned-200': (answer) => ({ body: result(answer), sign: null }),
    'foreign-200': (answer) => ({ body: result(answer), sign: foreign }),
    'other-suite': edited({ suite: 'enc2' }),
    'short-sid': edited({ sid: b64u(Buffer.alloc(15, 1)) }),
    'zero-public-key': edited({ public_key: b64u(Buffer.alloc(32)) }),
    'short-public-key': edited({ public_key: b64u(Buffer.alloc(31, 9)) }),
    'expires-in-zero': edited({ expires_in: 0 }),
    'expires-in-3601': edited({ expires_in: 3601 }),
  };
  const run = (mode, open, expected, overrides = {}) => async (r) => {
    const spec = simpleCommands(r).whoami;
    const wanted = expected(spec);
    await exchange(r, spec.cli, {
      overrides: { ...settings(mode), ...overrides }, encrypted: encryptedServer({ open }), reply: () => signed(result(spec.answer)), expect: wanted,
    });
  };
  const nothingSent = () => ({ ...refusal('remote'), requests: [openingRequest()] });
  const scenarios = MODES.flatMap((mode) => [
    ...Object.entries(failures).map(([id, open]) => ({ id: `encryption/opening/${mode}/${id}`, run: run(mode, open, nothingSent) })),
    { id: `encryption/opening/${mode}/timeout`, run: run(mode, () => ({ hang: true }), nothingSent, { call_timeout_ms: 3000 }) },
  ]);
  const refusedOpening = () => signed(denied, { status: 403 });
  scenarios.push(
    { id: 'encryption/opening/required/signed-403', run: run('required', refusedOpening, nothingSent) },
    {
      id: 'encryption/opening/optional/signed-403',
      run: run('optional', refusedOpening, (spec) => ({ stdout: spec.output, requests: [openingRequest(), expectedRequest(spec.tool, spec.args)] })),
    },
    {
      // The files of a command that writes before it sends.
      id: 'encryption/opening/required/signed-403-invite-create',
      run: async (r) => {
        await exchange(r, inviteCli(r), {
          overrides: settings('required'), encrypted: encryptedServer({ open: refusedOpening }), reply: () => signed(''),
          expect: { ...refusal('remote'), files: { 'new-invite': created('') }, requests: [openingRequest()] },
        });
      },
    },
  );
  return scenarios;
}

/** Answers to the encrypted request itself, shown with whoami. */
function answerScenarios() {
  const spec = () => simpleCommands({ file: () => '', path: () => '' }).whoami;
  const good = () => result(spec().answer);
  const json = ['Content-Type', 'application/json'];
  const flip = (at) => (envelope) => {
    const changed = Buffer.from(envelope);
    changed[at < 0 ? changed.length + at : at] ^= 1;
    return changed;
  };
  const refused = (status, code) => signed(failureBody(code), { status, plain: true });
  const make = (id, reply, expect, server) => ({
    id: `encryption/answer/${id}`,
    async run(run) {
      const { cli, tool, args } = spec();
      await exchange(run, cli, {
        overrides: settings('required'), encrypted: encryptedServer(server), reply,
        expect: { ...expect, requests: encryptedRequests(expectedRequest(tool, args)) },
      });
    },
  });
  const ok = { stdout: spec().output };
  return [
    make('sealed-403', () => signed(failureBody('admin_required'), { status: 403 }), refusal('status', 403)),
    // Refusals of the server before it has the session are plain, and never repeated.
    make('session-unknown', () => refused(409, 'encryption_session_unknown'), refusal('status', 409)),
    make('decryption-failed', () => refused(400, 'decryption_failed'), refusal('status', 400)),
    make('plain-200', () => signed(good(), { plain: true }), refusal('remote')),
    make('plain-403', () => refused(403, 'admin_required'), refusal('remote')),
    make('unsigned', () => ({ body: good(), sign: null }), refusal('remote')),
    make('other-status', () => signed(good(), { sealStatus: 201 }), refusal('remote')),
    make('changed-rid', () => signed(good()), refusal('remote'), { seal: flip(4) }),
    make('changed-ciphertext', () => signed(good()), refusal('remote'), { seal: flip(20) }),
    make('changed-tag', () => signed(good()), refusal('remote'), { seal: flip(-1) }),
    make('cut', () => signed(good()), refusal('remote'), { seal: (e) => e.subarray(0, 35) }),
    make('dropped', () => ({ drop: true }), refusal('remote')),
    make('content-type-text', () => signed(good(), { headers: [['Content-Type', 'text/plain']] }), refusal('protocol')),
    make('content-type-missing', () => signed(good(), { headers: [] }), refusal('protocol')),
    make('wrong-protocol-version', () => signed(good(), { headers: [json, ['MCP-Protocol-Version', '2026-07-28']] }), refusal('protocol')),
    make('matching-protocol-version', () => signed(good(), { headers: [json, ['MCP-Protocol-Version', '2025-11-25']] }), ok),
    // An outer MCP header is not signed, so it does not count.
    make('outer-protocol-version', () => signed(good(), { outer: [['MCP-Protocol-Version', '2026-07-28']] }), ok),
  ];
}

/** The opening and the request share one `call_timeout_ms`: a slow opening does not extend it. */
const sharedDeadline = {
  id: 'encryption/shared-timeout',
  async run(run) {
    const { cli, tool, args } = simpleCommands(run).whoami;
    const times = {};
    const closed = new Promise((done) => {
      times.done = () => { times.end = performance.now(); done(); };
    });
    const open = (answer) => {
      times.start = performance.now();
      return { ...signed(result(answer)), delayMs: 3500 };
    };
    await exchange(run, cli, {
      overrides: { ...settings('required'), call_timeout_ms: 6000 }, encrypted: encryptedServer({ open }), reply: () => ({ hang: true, onClose: times.done }),
      expect: { ...refusal('remote'), requests: encryptedRequests(expectedRequest(tool, args)) },
    });
    await closed;
    const elapsed = times.end - times.start;
    // Two separate limits would end after 9500 ms.
    ensure(elapsed < 8000, `the two requests took ${Math.round(elapsed)} ms with a limit of 6000 ms`);
  },
};

/** A server on a network address of this machine: plain HTTP, no certificate. */
function portScenarios() {
  const whoami = (id, overrides, expect) => ({
    id: `encryption/port/${id}`,
    async run(run) {
      const spec = simpleCommands(run).whoami;
      const encrypted = overrides.encryption === 'required' ? encryptedServer() : undefined;
      await exchange(run, spec.cli, {
        overrides, encrypted, host: externalAddress(), reply: () => signed(result(spec.answer)), expect: expect(spec),
      });
    },
  });
  const refused = () => refusal('config');
  return [
    whoami('required', settings('required'), (spec) => ({ stdout: spec.output, requests: encryptedRequests(expectedRequest(spec.tool, spec.args)) })),
    {
      // The first call of a new user: no session is possible yet.
      id: 'encryption/port/enroll',
      async run(run) {
        const inviteFile = enrollSetup(run);
        await exchange(run, ['enroll', '--invite-file', inviteFile, '--name', 'carol'], {
          overrides: settings('required'), encrypted: encryptedServer(), extra: enrollExtra('carol'), host: externalAddress(),
          reply: () => signed(result({ kid: KEYS.alice.kid, name: 'carol', admin: true })),
          expect: {
            requests: [expectedRequest('jack.enroll', {
              invite_key: inviteKeyOf(INVITE_CODE).invite_key, invite_proof: '<proof>', name: 'carol', public_key: KEYS.alice.public_key,
            })],
          },
        });
      },
    },
    whoami('optional', settings('optional'), refused),
    whoami('off', settings('off'), refused),
    whoami('absent', {}, refused),
  ];
}

export function encryptionScenarios() {
  return [...successScenarios(), ...openingScenarios(), ...answerScenarios(), ...portScenarios(), sharedDeadline];
}
