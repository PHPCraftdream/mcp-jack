#!/usr/bin/env node
// Encryption matrix (interop/encryption/contract.md): every client against
// every server in the nine mode pairs, plus downgrade, restart and session life.
// Node >= 20, node: builtins only.
import { spawn } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import { KEYS, REPO_ROOT, ensure, loadTargets, redact, resolveArgv } from '../commands/lib.mjs';
import { externalAddress } from '../commands/server.mjs';
import { foreignRefusal, startRecorder } from './recorder.mjs';

const LANGS = ['go', 'rust', 'typescript'];
const MODES = ['off', 'optional', 'required'];
const AUD = 'https://encryption.test/mcp';
const USAGE = 'usage: node interop/encryption/matrix.mjs [--servers <l,...>] [--clients <l,...>] [--scenario <prefix>] [--list]';
const WAIT_MS = 20000;
// The strict Linux profile of the durable store wants a real, private directory.
const temp = realpathSync.native(mkdtempSync(join(tmpdir(), 'jack-enc-')));
chmodSync(temp, 0o700);
const children = new Set();
process.on('exit', () => {
  for (const child of children) child.kill('SIGKILL');
  rmSync(temp, { recursive: true, force: true, maxRetries: 3 });
});

// ---- programs --------------------------------------------------------------

/** A child that prints JSON lines; `next` waits for the following one. */
function program(argv, args) {
  const child = spawn(argv[0], [...argv.slice(1), ...args], { cwd: REPO_ROOT, stdio: 'pipe', windowsHide: true });
  children.add(child);
  const lines = [];
  const waiters = [];
  let rest = '';
  let stderr = '';
  let ended = false;
  const wake = () => { for (const w of waiters.splice(0)) w(); };
  child.stdout.on('data', (d) => {
    const parts = (rest + d).split('\n');
    rest = parts.pop();
    lines.push(...parts.filter((l) => l.trim() !== ''));
    wake();
  });
  child.stderr.on('data', (d) => { stderr = (stderr + d).slice(-2000); });
  child.stdin.on('error', () => {});
  child.on('error', (e) => { stderr += e.message; ended = true; wake(); });
  const closed = new Promise((done) => child.on('close', () => { ended = true; children.delete(child); wake(); done(); }));
  let read = 0;
  return {
    lines,
    async next() {
      const deadline = Date.now() + WAIT_MS;
      while (lines.length <= read) {
        const left = deadline - Date.now();
        ensure(!ended && left > 0, `no output line from ${argv.at(-1)}; stderr: ${stderr}`);
        const timer = new AbortController();
        await Promise.race([new Promise((r) => waiters.push(r)), sleep(left, null, { signal: timer.signal }).catch(() => {})]);
        timer.abort();
      }
      return JSON.parse(lines[read++]);
    },
    send: (value) => child.stdin.write(`${JSON.stringify(value)}\n`),
    async stop() {
      child.stdin.end();
      const timer = new AbortController();
      await Promise.race([closed, sleep(5000, null, { signal: timer.signal }).catch(() => {})]);
      timer.abort();
      if (!ended) child.kill('SIGKILL');
      await closed;
    },
  };
}

let stateCount = 0;
function stateFile() {
  const { kid, public_key: publicKey } = KEYS.alice;
  const path = join(temp, `state-${stateCount++}.json`);
  writeFileSync(path, JSON.stringify({
    version: 1, keys: [{ kid, public_key: publicKey, name: 'alice', admin: false, not_before: null, not_after: null }], invites: [],
  }), { mode: 0o600 });
  return path;
}

/** One client, one server and the recorder between them. */
class World {
  constructor(pair) {
    this.pair = pair;
    this.programs = [];
    this.state = stateFile();
    // The address clients dial.
    this.host = '127.0.0.1';
  }

  async server(mode, extra = []) {
    const server = program(this.pair.server, ['--aud', AUD, '--state', this.state, '--server-seed-hex', KEYS.svc.seed_hex, '--encryption', mode, ...extra]);
    this.programs.push(server);
    const ready = await server.next();
    ensure(ready.ready === true && Number.isInteger(ready.port), 'malformed ready line');
    server.executed = () => server.lines.slice(1).map((l) => JSON.parse(l));
    if (this.recorder) this.recorder.upstream = ready.port;
    else this.recorder = await startRecorder(ready.port, this.host);
    return server;
  }

  client(mode, serverKey = KEYS.svc.public_key) {
    const client = program(this.pair.client, ['--url', `http://${this.host}:${this.recorder.port}/mcp`, '--aud', AUD,
      '--seed-hex', KEYS.alice.seed_hex, '--server-public-key', serverKey, '--encryption', mode]);
    this.programs.push(client);
    return (operation) => {
      client.send(operation);
      return client.next();
    };
  }

  async close() {
    for (const p of this.programs.reverse()) await p.stop();
    await this.recorder?.close();
  }
}

// ---- operations --------------------------------------------------------------

// Each marker is somewhere a capture could show it.
const MARK = {
  text: 'BODY-MARKER', tool: 'app.tool-marker', session: 'SESSION-MARKER', event: 'STREAM-MARKER', denied: 'DENIED-MARKER', note: 'NOTE-MARKER',
};
const LEGACY = '2025-11-25';
const MODERN = '2026-07-28';
const text = (value) => JSON.stringify(value);
const JSON_TYPE = ['Content-Type', 'application/json'];

function legacy(name, value) {
  return {
    op: 'post', headers: [JSON_TYPE, ['MCP-Protocol-Version', LEGACY], ['Mcp-Session-Id', MARK.session]],
    body: text({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: value === undefined ? {} : { text: value } } }),
  };
}

function modern(op, name, value) {
  const meta = { 'io.modelcontextprotocol/protocolVersion': MODERN, 'io.modelcontextprotocol/clientCapabilities': {} };
  return {
    op, headers: [JSON_TYPE, ['MCP-Protocol-Version', MODERN], ['Mcp-Method', 'tools/call'], ['Mcp-Name', name]],
    body: text({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name, arguments: { text: value }, _meta: meta } }),
  };
}

const NOTIFICATION = {
  op: 'post', headers: [JSON_TYPE, ['MCP-Protocol-Version', LEGACY]],
  body: text({ jsonrpc: '2.0', method: 'notifications/initialized', params: { note: MARK.note } }),
};

function same(actual, expected, what) {
  // Member order means nothing in JSON, and Go sorts it.
  ensure(isDeepStrictEqual(actual, expected), `${what}: expected ${text(expected)}, got ${text(actual)}`);
}

const structured = (answer) => JSON.parse(answer.body).result.structuredContent;
const ECHO = legacy(MARK.tool, MARK.text);

function checkEcho(answer, what = 'echo') {
  same([answer.status, answer.code, answer.session], [200, null, MARK.text], what);
  same(structured(answer), { text: MARK.text, version: LEGACY, session: MARK.session, method: null, name: null }, `${what}: headers seen by the handler`);
}

/** Every kind of exchange with the check of its answer and the handler's name for it. */
const OPERATIONS = [
  ['legacy call', ECHO, checkEcho, MARK.tool],
  ['modern call', modern('post', MARK.tool, MARK.text), (a) => {
    same([a.status, a.code, a.session], [200, null, MARK.text], 'modern call');
    same(structured(a), { text: MARK.text, version: MODERN, session: null, method: 'tools/call', name: MARK.tool }, 'modern call: headers seen by the handler');
  }, MARK.tool],
  ['notification', NOTIFICATION, (a) => same([a.status, a.code, a.body], [202, null, ''], 'notification'), 'notifications/initialized'],
  ['native tool', legacy('jack.whoami'), (a) => {
    same([a.status, a.code], [200, null], 'whoami');
    same(structured(a).kid, KEYS.alice.kid, 'whoami kid');
  }, null],
  ['native refusal', legacy('jack.admin.user.list'), (a) => same([a.status, a.code], [403, 'admin_required'], 'native refusal'), null],
  ['application refusal', legacy('app.fail', MARK.denied), (a) => {
    same([a.status, a.code], [403, 'application_denied'], 'application refusal');
    ensure(a.body.includes(MARK.denied), 'the refusal lost its message');
  }, 'app.fail'],
  ['stream', modern('stream', 'app.stream', MARK.event), (a) => {
    same([a.status, a.code], [200, null], 'stream');
    same(a.messages.map((m) => JSON.parse(m)), [
      { jsonrpc: '2.0', method: 'notifications/progress', params: { message: MARK.event } },
      { jsonrpc: '2.0', id: 7, result: { text: MARK.event } },
    ], 'stream messages');
  }, 'app.stream'],
];

/** What a component between client and server can see of the content. */
const visible = (recorder) => Object.values(MARK).filter((m) => recorder.shows(m));

const OPENING_HEADERS = { 'mcp-method': 'tools/call', 'mcp-name': 'jack.session.open' };

function checkHidden(recorder) {
  same(visible(recorder), [], 'markers readable between client and server');
  for (const r of recorder.exchanges) {
    const shown = [...r.headers, ...(r.answer?.headers ?? [])].map(([n, v]) => [n.toLowerCase(), v]).filter(([n]) => n.startsWith('mcp-'));
    // The opening shows its own headers and nothing of the call that caused it.
    const own = ([n, v]) => r.kind === 'open' && (n === 'mcp-protocol-version' || OPENING_HEADERS[n] === v);
    same(shown.filter((h) => !own(h)), [], `MCP headers outside the envelope (${r.kind})`);
  }
}

// ---- scenarios ---------------------------------------------------------------

const result = (client, server) => {
  if (client === 'off') return server === 'required' ? 'refused by server' : 'plain';
  if (server === 'off') return client === 'required' ? 'refused by client' : 'plain';
  return 'encrypted';
};

function modeScenario(clientMode, serverMode) {
  const outcome = result(clientMode, serverMode);
  return {
    id: `modes/${clientMode}-${serverMode}`,
    async run(world) {
      const server = await world.server(serverMode);
      const run = world.client(clientMode);
      const { recorder } = world;
      const executed = [];
      for (const [name, operation, check, handler] of OPERATIONS) {
        const answer = await run(operation);
        if (outcome === 'refused by server') same([answer.status, answer.code], [403, 'encryption_required'], name);
        else if (outcome === 'refused by client') same([answer.status, answer.code], [null, 'encryption_unavailable'], name);
        else {
          check(answer);
          if (handler) executed.push({ executed: handler, encrypted: outcome === 'encrypted' });
        }
      }
      // A GET cannot be encrypted, so it may not follow an opened session.
      const before = recorder.exchanges.length;
      const get = await run({ op: 'get' });
      if (outcome === 'refused by server') same([get.status, get.code], [403, 'encryption_required'], 'GET');
      else if (outcome === 'plain') {
        same([get.status, get.code, get.body], [200, null, '{}'], 'GET');
        executed.push({ executed: 'GET', encrypted: false });
      } else {
        same([get.status, get.code], [405, 'encryption_required'], 'GET');
        same(recorder.exchanges.length, before, 'requests after a refused GET');
      }
      same(server.executed(), executed, 'calls of the handler');

      const kinds = recorder.exchanges.map((r) => r.kind);
      const opened = clientMode === 'off' ? [] : ['open'];
      if (outcome === 'encrypted') {
        same(kinds, ['open', ...OPERATIONS.map(() => 'envelope')], 'requests on the wire');
        checkHidden(recorder);
      } else if (outcome === 'refused by client') {
        ensure(kinds.length > 0 && kinds.every((k) => k === 'open'), `requests on the wire: ${kinds}`);
        checkHidden(recorder);
      } else {
        same(kinds, [...opened, ...OPERATIONS.map(() => 'plain'), 'plain'], 'requests on the wire');
        // Positive control: the recorder does see content when it is there.
        same(visible(recorder).length, Object.keys(MARK).length, 'markers seen in plain traffic');
      }
    },
  };
}

const FAULTS = {
  'unsigned-403': () => ({ status: 403, headers: [JSON_TYPE], body: text({ error: { code: 'operation_denied', message: 'no' } }) }),
  'foreign-403': (request) => foreignRefusal(request),
  'signed-elsewhere': (request, relay) => relay.replayRefusal(request),
  dropped: () => ({ drop: true }),
  'answer-lost': () => ({ dropAnswer: true }),
};

function downgradeScenario(mode, name) {
  return {
    id: `downgrade/${mode}/${name}`,
    async run(world) {
      const server = await world.server('optional');
      const run = world.client(mode);
      const { recorder } = world;
      if (name === 'signed-elsewhere') await recorder.recordRefusal(AUD);
      recorder.fault = (request) => (request.kind === 'open' ? FAULTS[name](request, recorder) : undefined);
      const answer = await run(ECHO);
      ensure(answer.status === null && typeof answer.code === 'string', `the client went on after a false refusal: ${text(answer)}`);
      ensure(recorder.exchanges.length > 0 && recorder.exchanges.every((r) => r.kind === 'open'), 'something other than an opening was sent');
      checkHidden(recorder);
      same(server.executed(), [], 'calls of the handler');
      // The failure is not remembered as "not supported".
      recorder.fault = null;
      checkEcho(await run(ECHO), 'echo after the fault');
      same(recorder.exchanges.at(-1).kind, 'envelope', 'request after the fault');
      checkHidden(recorder);
    },
  };
}

const kindsFrom = (recorder, start) => recorder.exchanges.slice(start).map((r) => r.kind);

const RESEND = ['envelope', 'open', 'envelope'];

function restartScenario(mode) {
  return {
    id: `restart/${mode}`,
    async run(world) {
      const first = await world.server(mode);
      const run = world.client(mode);
      const { recorder } = world;
      checkEcho(await run(ECHO));
      for (const [name, operation, check, handler] of [OPERATIONS[0], OPERATIONS[6]]) {
        const before = recorder.exchanges.length;
        const server = await world.server(mode);
        check(await run(operation));
        same(kindsFrom(recorder, before), RESEND, `${name}: requests after a restart`);
        const [lost, , again] = recorder.exchanges.slice(before);
        same(lost.answer.status, 409, `${name}: answer to the lost session`);
        ensure(!lost.body.equals(again.body), `${name}: the same envelope was sent twice`);
        same(server.executed(), [{ executed: handler, encrypted: true }], `${name}: calls of the handler`);
      }
      same(first.executed().length, 1, 'calls of the first server');
      checkHidden(recorder);
    },
  };
}

/** The newest session of a key pushes the oldest out; its client recovers. */
const evictionScenario = {
  id: 'sessions/evicted',
  async run(world) {
    const server = await world.server('required', ['--sessions-per-key', '1']);
    const [one, two] = [world.client('required'), world.client('required')];
    checkEcho(await one(ECHO));
    checkEcho(await two(ECHO));
    const before = world.recorder.exchanges.length;
    checkEcho(await one(ECHO));
    same(kindsFrom(world.recorder, before), RESEND, 'requests after the eviction');
    same(server.executed().length, 3, 'calls of the handler');
  },
};

const expiryScenario = {
  id: 'sessions/expired',
  async run(world) {
    const server = await world.server('required', ['--session-seconds', '3']);
    const run = world.client('required');
    checkEcho(await run(ECHO));
    await sleep(4500);
    const before = world.recorder.exchanges.length;
    checkEcho(await run(ECHO));
    ensure(kindsFrom(world.recorder, before).filter((k) => k === 'open').length === 1, 'the expired session was not replaced');
    same(server.executed().length, 2, 'calls of the handler');
    checkHidden(world.recorder);
  },
};

const replayScenario = {
  id: 'replay',
  async run(world) {
    const server = await world.server('required');
    checkEcho(await world.client('required')(ECHO));
    const sent = world.recorder.exchanges.at(-1);
    const again = await world.recorder.resend(sent);
    same(again.status, 401, 'answer to a replayed envelope');
    same(server.executed().length, 1, 'calls of the handler');
  },
};

/** An application answer that looks like the server's own refusal is not one. */
const applicationConflictScenario = {
  id: 'sessions/application-conflict',
  async run(world) {
    const server = await world.server('required');
    const answer = await world.client('required')(legacy('app.unknown-session', MARK.text));
    same([answer.status, answer.code], [409, 'encryption_session_unknown'], 'application conflict');
    same(server.executed().length, 1, 'calls of the handler');
    same(kindsFrom(world.recorder, 0), ['open', 'envelope'], 'requests');
  },
};

const requirementScenario = {
  id: 'downgrade/optional/server-starts-to-require',
  async run(world) {
    await world.server('off');
    const run = world.client('optional');
    checkEcho(await run(ECHO));
    const server = await world.server('required');
    const refused = await run(ECHO);
    same([refused.status, refused.code], [403, 'encryption_required'], 'first call after the change');
    checkEcho(await run(ECHO), 'second call after the change');
    same(kindsFrom(world.recorder, 0), ['open', 'plain', 'plain', 'open', 'envelope'], 'requests');
    same(server.executed().length, 1, 'calls of the handler');
  },
};

/** The name of an exempt call does not let other content out. */
const enrollScenario = {
  id: 'enroll-with-other-content',
  async run(world) {
    await world.server('required');
    const answer = await world.client('required')(legacy('jack.enroll', MARK.text));
    ensure(answer.status >= 400, `unexpected answer ${text(answer)}`);
    same(kindsFrom(world.recorder, 0), ['open', 'envelope'], 'requests');
    checkHidden(world.recorder);
  },
};

/** Encryption on top of durable nonces: a restart loses the session but not the nonces. */
const durableScenario = {
  id: 'durable/replay-after-restart',
  async run(world) {
    const directory = `${world.state}.nonces`;
    mkdirSync(directory, { mode: 0o700 });
    const durable = ['--durable-file', join(directory, 'nonces')];
    const first = await world.server('required', durable);
    const run = world.client('required');
    checkEcho(await run(ECHO));
    const sent = world.recorder.exchanges.at(-1);
    await first.stop();
    const second = await world.server('required', durable);
    const again = await world.recorder.resend(sent);
    same(again.status, 401, 'answer to the replay');
    ensure(again.body.includes('replayed_nonce'), 'the replay was refused for another reason');
    same(second.executed(), [], 'calls of the handler after the replay');
    const before = world.recorder.exchanges.length;
    checkEcho(await run(ECHO));
    same(kindsFrom(world.recorder, before), RESEND, 'requests after the restart');
    same(second.executed().length, 1, 'calls of the handler');
  },
};

/** Section 5.5: plain HTTP to a network address of this machine, no certificate. */
function portScenario(id, run) {
  return { id: `port/${id}`, run: (world) => { world.host = externalAddress(); return run(world); } };
}

const withHeader = (operation, name) => ({ ...operation, headers: [...operation.headers, [name, MARK.note]] });

const portScenarios = [
  portScenario('required', async (world) => {
    const server = await world.server('required');
    const run = world.client('required');
    for (const [, operation, check] of OPERATIONS) check(await run(operation));
    same(world.recorder.exchanges.map((r) => r.kind), ['open', ...OPERATIONS.map(() => 'envelope')], 'requests on the wire');
    ensure(server.executed().length > 0 && server.executed().every((e) => e.encrypted), 'a call was not encrypted');
    checkHidden(world.recorder);
  }),
  ...['off', 'optional'].map((mode) => portScenario(mode, async (world) => {
    await world.server('optional');
    const run = world.client(mode);
    for (const operation of [ECHO, modern('stream', 'app.stream', MARK.event), { op: 'get' }]) {
      same((await run(operation)).status, null, `${operation.op} without required encryption`);
    }
    same(world.recorder.exchanges.length, 0, 'requests on the wire');
  })),
  portScenario('credential-headers', async (world) => {
    await world.server('required');
    const run = world.client('required');
    for (const name of ['Authorization', 'Proxy-Authorization', 'Cookie']) {
      for (const operation of [ECHO, modern('stream', 'app.stream', MARK.event)]) {
        const answer = await run(withHeader(operation, name));
        same([answer.status, answer.code], [null, 'encryption_required'], `${operation.op} with ${name}`);
      }
    }
    same(world.recorder.exchanges.length, 0, 'requests on the wire');
    checkEcho(await run(ECHO), 'echo without the header');
  }),
  portScenario('wrong-server-key', async (world) => {
    const server = await world.server('required');
    const answer = await world.client('required', KEYS.erin.public_key)(ECHO);
    same([answer.status, answer.code], [null, 'unknown_server_key'], 'answer under another key');
    same(kindsFrom(world.recorder, 0), ['open'], 'requests');
    same(server.executed(), [], 'calls of the handler');
    checkHidden(world.recorder);
  }),
];

function scenarios() {
  return [
    ...MODES.flatMap((client) => MODES.map((server) => modeScenario(client, server))),
    ...['optional', 'required'].flatMap((mode) => Object.keys(FAULTS).map((fault) => downgradeScenario(mode, fault))),
    restartScenario('optional'), restartScenario('required'), evictionScenario, expiryScenario, replayScenario,
    applicationConflictScenario, requirementScenario, enrollScenario, durableScenario, ...portScenarios,
  ];
}

// ---- runner ------------------------------------------------------------------

async function main(argv) {
  const chosen = { servers: LANGS, clients: LANGS };
  let prefix = '';
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === '--servers' || flag === '--clients') chosen[flag.slice(2)] = (argv[++i] ?? '').split(',').filter(Boolean);
    else if (flag === '--scenario') prefix = argv[++i] ?? '';
    else if (flag === '--list') {
      for (const s of scenarios()) console.log(s.id);
      return 0;
    } else {
      console.error(USAGE);
      return 2;
    }
  }
  const targets = loadTargets();
  const wanted = scenarios().filter((s) => s.id.startsWith(prefix));
  const argvOf = (lang, role) => {
    const found = targets[lang] && resolveArgv(targets[lang][role]);
    if (!found) throw new Error(`${role} of '${lang}' is not built (see interop/README.md)`);
    return found;
  };
  const pairs = chosen.servers.flatMap((server) => chosen.clients.map((client) => ({
    name: `client=${client} server=${server}`, server: argvOf(server, 'encryption_server'), client: argvOf(client, 'encryption_client'),
  })));
  if (wanted.length === 0 || pairs.length === 0) {
    console.error('nothing to run');
    return 2;
  }
  let failed = 0;
  for (const pair of pairs) {
    for (const scenario of wanted) {
      const world = new World(pair);
      try {
        await scenario.run(world);
      } catch (error) {
        failed++;
        console.log(`FAIL ${pair.name} scenario=${scenario.id}: ${redact(error.message)}`);
      } finally {
        await world.close();
      }
    }
  }
  console.log(`encryption matrix: ${pairs.length} pairs x ${wanted.length} scenarios, ${failed} failures`);
  return failed === 0 ? 0 : 1;
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (error) => {
  console.error(error.message);
  process.exitCode = 2;
});
