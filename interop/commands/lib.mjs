// Shared parts of the management command tests (spec 07 section 9): subjects,
// sandboxes, observations and their comparison. node: builtins only.
import { spawn } from 'node:child_process';
import { createPrivateKey, createPublicKey, sign } from 'node:crypto';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync,
  realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { b64u, kidOf, sha256 } from '../../spec/tools/reference-verifier.mjs';
import { startServer } from './server.mjs';

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const POSIX = process.platform !== 'win32';
export const AUD = 'https://commands.test/mcp';
export const SDK_OF = { go: 'go', jack: 'go', rust: 'rust', ts: 'typescript' };

export const fixtures = JSON.parse(readFileSync(join(REPO_ROOT, 'spec', 'fixtures', 'commands.json'), 'utf8'));
const keyList = JSON.parse(readFileSync(join(REPO_ROOT, 'spec', 'fixtures', 'keys.json'), 'utf8')).keys;
export const KEYS = Object.fromEntries(keyList.map((k) => [k.name, { ...k, seed: Buffer.from(k.seed_hex, 'hex') }]));

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const privateKeyOf = (seed) => createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });
export const publicKeyOf = (seed) =>
  Buffer.from(createPublicKey(privateKeyOf(seed)).export({ format: 'der', type: 'spki' }).subarray(-32));
export const signText = (seed, text) => b64u(sign(null, Buffer.from(text, 'utf8'), privateKeyOf(seed)));
export function identityOf(seed) {
  const pub = publicKeyOf(seed);
  return { seed, public_key: b64u(pub), kid: kidOf(pub) };
}
export const fixedSecret = (label) => sha256(`commands test: ${label}`);

export class Mismatch extends Error {}
export function ensure(condition, what) {
  if (!condition) throw new Mismatch(what);
}
export const near = (seconds, slack = 120) => Math.abs(seconds - Date.now() / 1000) <= slack;

// Long tokens cover every code, seed and private key in any encoding.
export const redact = (text) => String(text).replace(/[A-Za-z0-9+/_=-]{32,}/g, '<redacted>');

export function textOf(buffer) {
  const text = buffer.toString('utf8');
  return Buffer.from(text, 'utf8').equals(buffer) ? text : `b64:${buffer.toString('base64')}`;
}

function show(value) {
  if (value === undefined) return 'nothing';
  return JSON.stringify(Buffer.isBuffer(value) ? textOf(value) : value) ?? String(value);
}

/** Returns a description of the first difference, or null. */
export function firstDifference(expected, actual, path = '') {
  const where = path || 'observation';
  if (typeof expected === 'string' && typeof actual === 'string') {
    if (expected === actual) return null;
    let at = 0;
    while (at < expected.length && expected[at] === actual[at]) at++;
    // Redact before cutting, so that no part of a long token survives.
    const cut = (s) => JSON.stringify(redact(s).slice(Math.max(0, at - 40), at + 60));
    return `${where}: differs at character ${at}: expected ${cut(expected)}, got ${cut(actual)}`;
  }
  if (expected && typeof expected === 'object' && actual && typeof actual === 'object'
    && Array.isArray(expected) === Array.isArray(actual)) {
    const names = new Set([...Object.keys(expected), ...Object.keys(actual)]);
    for (const name of names) {
      const at = path ? `${path}.${name}` : name;
      if (!(name in actual)) return `${at}: missing`;
      if (!(name in expected)) return `${at}: unexpected ${redact(show(actual[name])).slice(0, 80)}`;
      const found = firstDifference(expected[name], actual[name], at);
      if (found) return found;
    }
    return null;
  }
  return Object.is(expected, actual) ? null
    : `${where}: expected ${redact(show(expected)).slice(0, 80)}, got ${redact(show(actual)).slice(0, 80)}`;
}

function exists(path) {
  if (existsSync(path)) return path;
  if (process.platform === 'win32' && existsSync(`${path}.exe`)) return `${path}.exe`;
  return null;
}

/** Turns a targets.json argv into a runnable one; null when it is not built. */
export function resolveArgv(argv) {
  const [command, ...rest] = argv;
  const args = rest.map((a) => (a.includes('/') ? resolve(REPO_ROOT, a) : a));
  if (command === 'node') return args.every((a) => exists(a)) ? [process.execPath, ...args] : null;
  const found = exists(resolve(REPO_ROOT, command));
  return found ? [found, ...args] : null;
}

export function loadTargets() {
  return JSON.parse(readFileSync(join(REPO_ROOT, 'interop', 'targets.json'), 'utf8'));
}

export function runProcess(argv, args, cwd, timeoutMs = 60000) {
  return new Promise((done, failed) => {
    // stdin stays open: a command that reads it runs into the timeout.
    const child = spawn(argv[0], [...argv.slice(1), ...args], { cwd, stdio: 'pipe', windowsHide: true });
    const out = [];
    const err = [];
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      failed(new Mismatch(`the command did not exit within ${timeoutMs} ms`));
    }, timeoutMs);
    child.stdout.on('data', (d) => out.push(d));
    child.stderr.on('data', (d) => err.push(d));
    child.stdin.on('error', () => {});
    child.on('error', (e) => { clearTimeout(timer); failed(e); });
    child.on('close', (status, signal) => {
      clearTimeout(timer);
      done({ status: status ?? signal, stdout: Buffer.concat(out), stderr: Buffer.concat(err) });
    });
  });
}

function snapshot(root) {
  const found = new Map();
  const walk = (dir, prefix) => {
    for (const name of readdirSync(dir).sort()) {
      const path = join(dir, name);
      const info = lstatSync(path);
      const relative = prefix + name;
      const mode = POSIX ? (info.mode & 0o777).toString(8) : '-';
      if (info.isSymbolicLink()) found.set(relative, { type: 'link', mode: '-', content: Buffer.from(readlinkSync(path)) });
      else if (info.isDirectory()) {
        found.set(relative, { type: 'dir', mode, content: Buffer.alloc(0) });
        walk(path, `${relative}/`);
      } else found.set(relative, { type: 'file', mode, content: readFileSync(path) });
    }
  };
  walk(root, '');
  return found;
}

function changes(before, after) {
  const out = {};
  for (const name of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    const a = before.get(name);
    const b = after.get(name);
    if (!a) out[name] = { change: 'created', ...b };
    else if (!b) out[name] = { change: 'deleted' };
    else if (a.type !== b.type || a.mode !== b.mode || !a.content.equals(b.content)) out[name] = { change: 'modified', ...b };
  }
  return out;
}

export const MODE_600 = POSIX ? '600' : '-';
export const created = (content) => ({ change: 'created', type: 'file', mode: MODE_600, content });

/** One scenario run of one subject: a private directory and a transcript. */
export class Run {
  constructor(subject, all) {
    this.subject = subject;
    this.subjects = all;
    this.base = realpathSync.native(mkdtempSync(join(tmpdir(), 'jc-')));
    chmodSync(this.base, 0o700);
    this.dir = join(this.base, 'w');
    mkdirSync(this.dir, { mode: 0o700 });
    chmodSync(this.dir, 0o700);
    this.secrets = [];
    this.transcript = [];
    this.cleanups = [];
    this.servers = [];
  }

  path(relative) {
    return join(this.dir, ...relative.split('/'));
  }

  mkdir(relative, mode = 0o700) {
    mkdirSync(this.path(relative), { mode });
    chmodSync(this.path(relative), mode);
    return this.path(relative);
  }

  file(relative, content, mode = 0o600) {
    const path = this.path(relative);
    writeFileSync(path, content, { mode });
    chmodSync(path, mode);
    return path;
  }

  secret(value) {
    const raw = Buffer.from(value);
    this.secrets.push(raw, ...['hex', 'base64', 'base64url'].map((e) => Buffer.from(raw.toString(e).replace(/=+$/, ''))));
  }

  async server(handler) {
    const server = await startServer(handler, { signText });
    this.servers.push(server);
    return server;
  }

  /** Runs the subject once and records what can be seen from outside. */
  async exec(args, { server = null, argv = this.subject.argv } = {}) {
    if (server) server.requests.length = 0;
    const before = snapshot(this.dir);
    const result = await runProcess(argv, args, this.dir);
    if (server) await server.settle();
    return {
      status: result.status,
      stdout: textOf(result.stdout),
      stderr: textOf(result.stderr),
      files: changes(before, snapshot(this.dir)),
      requests: server ? server.requests.map((r) => ({ ...r })) : [],
    };
  }

  /** Refuses a registered secret in any output or request. */
  scan(observation) {
    const places = [['stdout', observation.stdout], ['stderr', observation.stderr]];
    for (const r of observation.requests) places.push(['request', `${JSON.stringify(r.headers)}${r.body}${r.target}`]);
    for (const [place, text] of places) {
      const hay = Buffer.from(text, 'utf8');
      ensure(!this.secrets.some((s) => s.length >= 16 && hay.includes(s)), `secret leaked into ${place}`);
    }
  }

  /**
   * Compares the observation with the expectation and keeps it for the
   * comparison between subjects. `connection` and `user-agent` belong to the
   * HTTP library, not the contract: they are only compared between subjects.
   */
  expect(observation, expected) {
    this.scan(observation);
    const contract = {
      ...observation,
      requests: observation.requests.map((r) => ({
        ...r, headers: r.headers.filter(([n]) => n !== 'connection' && n !== 'user-agent'),
      })),
    };
    const want = { status: 0, stdout: '', stderr: '', files: {}, requests: [], ...expected };
    const difference = firstDifference(want, plain(contract));
    ensure(!difference, difference);
    this.transcript.push(plain(observation));
  }

  async close() {
    for (const cleanup of this.cleanups) await cleanup();
    for (const server of this.servers) await server.close();
    rmSync(this.base, { recursive: true, force: true, maxRetries: 3 });
  }
}

// File contents become text so that both comparisons read them.
function plain(observation) {
  const files = {};
  for (const [name, f] of Object.entries(observation.files)) {
    const key = name.split(sep).join('/');
    files[key] = f.content === undefined ? f : { ...f, content: Buffer.isBuffer(f.content) ? textOf(f.content) : f.content };
  }
  return { ...observation, files };
}

/**
 * Runs one scenario through every subject. Returns failures; a subject is
 * compared with the first one that met the expectation.
 */
export async function runScenario(scenario, subjects, all = subjects) {
  const failures = [];
  let reference = null;
  for (const subject of subjects) {
    if (scenario.skip?.(subject, all)) continue;
    const run = new Run(subject, all);
    try {
      await scenario.run(run);
      if (!reference) reference = { subject, transcript: run.transcript };
      else {
        const difference = firstDifference(reference.transcript, run.transcript);
        ensure(!difference, `differs from ${reference.subject.name}: ${difference}`);
      }
    } catch (error) {
      const message = error instanceof Mismatch ? error.message : `harness error: ${error.stack ?? error.message}`;
      failures.push({ subject: subject.name, scenario: scenario.id, message: redact(message) });
    } finally {
      await run.close();
    }
  }
  return failures;
}

export function diagnostic(id, status) {
  return `jack: ${fixtures.messages[id].replace('{status}', String(status))}\n`;
}
export const refusal = (id, status, extra = {}) => ({ status: 1, stderr: diagnostic(id, status), ...extra });
