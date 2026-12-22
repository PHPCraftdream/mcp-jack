// Local store commands (spec 07 section 7). A dirty store is made by killing
// the durable interop server of the subject's own SDK after one request.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { rmSync } from 'node:fs';
import { b64u, requestSigningString, sha256, strictB64u, verifySig } from '../../../spec/tools/reference-verifier.mjs';
import {
  AUD, KEYS, POSIX, REPO_ROOT, SDK_OF, ensure, loadTargets, near, redact, refusal, resolveArgv, signText,
} from '../lib.mjs';
import { collapseStore } from './local.mjs';

const ENDPOINT = 'https://commands.test/mcp';
const ANCHOR = KEYS.svc;
const NEXT = KEYS.erin;

function nonceConfig(run) {
  run.mkdir('store');
  return run.file('nonce.json', JSON.stringify({ version: 1, path: run.path('store/nonces'), deployment_id: AUD, window: 30 }));
}

async function step(run, args, expected, options) {
  const observation = await run.exec(args, options);
  run.expect(observation, expected);
}

async function initNonce(run, config, argv) {
  const observation = await run.exec(['nonce-init-unused', '--config', config, '--confirm-unused-deployment', AUD], { argv });
  ensure(observation.status === 0, `nonce-init-unused failed: ${observation.stderr}`);
  collapseStore(observation, 'store/nonces');
  run.expect(observation, { files: { '<store>': '<store>' } });
}

/** The output must be the one line of the contract; returns the parsed value. */
function parseLine(observation, members) {
  ensure(observation.status === 0, `expected exit status 0, got ${observation.status}: ${observation.stderr}`);
  let value;
  try {
    value = JSON.parse(observation.stdout);
  } catch {
    ensure(false, 'the output is not JSON');
  }
  ensure(observation.stdout === `${JSON.stringify(value)}\n`, 'the output is not one line of compact JSON');
  ensure(Object.keys(value).join() === members.join(), `members are ${Object.keys(value).join()}`);
  return value;
}

const SNAPSHOT = ['version', 'deployment_id', 'store_id', 'store_generation', 'owner_generation', 'window', 'high_water', 'dirty', 'unsafe', 'hash', 'live', 'intents', 'tombstones'];
const RECEIPT = ['version', 'deployment_id', 'store_generation', 'owner_generation', 'intent_id', 'operation_id', 'kid', 'nonce', 'signature', 'request_hash', 'timestamp', 'retain_until', 'high_water'];

/**
 * Runs nonce-inspect, checks and labels the fresh values and compares the rest.
 * Returns the unlabelled snapshot.
 */
async function inspect(run, config, { dirty, sent = null, live = 0, tombstones = 0 }) {
  const observation = await run.exec(['nonce-inspect', '--config', config]);
  const snapshot = parseLine(observation, SNAPSHOT);
  const real = structuredClone(snapshot);
  ensure(typeof snapshot.store_id === 'string' && snapshot.store_id !== '', 'store_id is empty');
  ensure(strictB64u(snapshot.hash, 32), 'hash is not 32 bytes of base64url');
  ensure(snapshot.high_water === 0 || near(snapshot.high_water), 'high_water is not a current time');
  snapshot.store_id = '<store id>';
  snapshot.hash = '<hash>';
  if (snapshot.high_water) snapshot.high_water = '<time>';
  ensure(snapshot.live.length === live && snapshot.tombstones.length === tombstones && snapshot.intents.length === 0,
    `receipts: live ${snapshot.live.length}, intents ${snapshot.intents.length}, tombstones ${snapshot.tombstones.length}`);
  for (const receipt of [...snapshot.live, ...snapshot.tombstones]) {
    ensure(Object.keys(receipt).join() === RECEIPT.join(), `receipt members are ${Object.keys(receipt).join()}`);
    ensure(receipt.nonce === sent.nonce && receipt.signature === sent.sig && receipt.timestamp === sent.ts, 'receipt is not of the sent request');
    ensure(receipt.kid === KEYS.alice.kid && receipt.retain_until === sent.ts + 30, 'receipt kid or retention is wrong');
    ensure(strictB64u(receipt.operation_id, 16), 'operation_id is not 16 bytes of base64url');
    ensure(typeof receipt.intent_id === 'string' && receipt.intent_id !== '', 'intent_id is empty');
    ensure(strictB64u(receipt.request_hash, 32) && near(receipt.high_water), 'request_hash or high_water is wrong');
    Object.assign(receipt, {
      intent_id: '<intent>', operation_id: '<operation>', nonce: '<nonce>', signature: '<sig>',
      request_hash: '<request hash>', timestamp: '<ts>', retain_until: '<ts+30>', high_water: '<time>',
    });
  }
  observation.stdout = `${JSON.stringify(snapshot)}\n`;
  run.expect(observation, { stdout: observation.stdout });
  ensure(snapshot.version === 1 && snapshot.deployment_id === AUD && snapshot.window === 30, 'version, deployment or window differs');
  ensure(snapshot.dirty === dirty && snapshot.unsafe === false, `dirty is ${snapshot.dirty}, unsafe is ${snapshot.unsafe}`);
  ensure(Number.isSafeInteger(snapshot.store_generation) && Number.isSafeInteger(snapshot.owner_generation), 'generations are not integers');
  return real;
}

/** Serves one request from the store and kills the server, leaving it dirty. */
async function makeDirty(run, sdk) {
  const argv = resolveArgv(loadTargets()[sdk].server);
  ensure(argv, `the ${sdk} interop server is not built`);
  run.mkdir('server');
  const state = run.file('server/state.json', JSON.stringify({
    version: 1,
    keys: [{ kid: KEYS.alice.kid, public_key: KEYS.alice.public_key, name: 'alice', admin: false, not_before: null, not_after: null }],
    invites: [],
  }));
  const child = spawn(argv[0], [...argv.slice(1), '--aud', AUD, '--state', state,
    '--server-seed-hex', ANCHOR.seed_hex, '--durable-dir', run.path('store')], { cwd: REPO_ROOT, stdio: 'pipe' });
  const closed = new Promise((r) => child.once('close', r));
  const kill = async () => {
    child.kill('SIGKILL');
    await closed;
  };
  run.cleanups.push(kill);
  const port = await readyPort(child);
  const sent = { ts: Math.floor(Date.now() / 1000), nonce: b64u(randomBytes(16)) };
  const signing = requestSigningString({
    method: 'GET', target: '/mcp', aud: AUD, kid: KEYS.alice.kid, ts: sent.ts, nonce: sent.nonce, body: Buffer.alloc(0),
  });
  sent.sig = signText(KEYS.alice.seed, signing);
  const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
    headers: { 'Jack-Auth': `v1 kid=${KEYS.alice.kid},ts=${sent.ts},nonce=${sent.nonce},sig=${sent.sig}` },
    signal: AbortSignal.timeout(20000),
  });
  await response.arrayBuffer();
  ensure(response.status === 200, `the interop server answered ${response.status}`);
  await kill();
  // The killed owner's marker of the Rust and TypeScript stores.
  rmSync(run.path('store/nonces.owner'), { force: true });
  return sent;
}

function readyPort(child) {
  return new Promise((done, failed) => {
    let out = '';
    let err = '';
    const timer = setTimeout(() => failed(new Error('the interop server did not become ready')), 20000);
    child.stderr.on('data', (d) => { err = (err + d).slice(-500); });
    child.stdout.on('data', (d) => {
      out += d;
      if (!out.includes('\n')) return;
      clearTimeout(timer);
      done(JSON.parse(out.slice(0, out.indexOf('\n'))).port);
    });
    child.on('error', failed);
    child.on('close', (code) => failed(new Error(`the interop server exited ${code}: ${redact(err)}`)));
  });
}

function nonceScenarios() {
  const fresh = {
    id: 'nonce/init-inspect',
    async run(run) {
      const config = nonceConfig(run);
      await initNonce(run, config);
      await inspect(run, config, { dirty: false });
      await step(run, ['nonce-init-unused', '--config', config, '--confirm-unused-deployment', AUD], refusal('config'));
    },
  };
  const confirm = {
    id: 'nonce/wrong-confirmation',
    async run(run) {
      const config = nonceConfig(run);
      await step(run, ['nonce-init-unused', '--config', config, '--confirm-unused-deployment', `${AUD}x`], refusal('config'));
      await step(run, ['nonce-inspect', '--config', config], refusal('config'));
    },
  };
  const reconcile = {
    id: 'nonce/reconcile-dirty',
    skip: () => !POSIX,
    async run(run) {
      const config = nonceConfig(run);
      await initNonce(run, config);
      const sent = await makeDirty(run, SDK_OF[run.subject.name]);
      const dirty = await inspect(run, config, { dirty: true, sent, live: 1 });
      const [receipt] = dirty.live;
      const file = run.file('receipt.json', JSON.stringify(receipt));
      const args = (hash, path, intent) => ['nonce-reconcile-terminal', '--config', config,
        '--expected-hash', hash, '--receipt-file', path, '--confirm-no-redelivery', intent];
      const { high_water: _, ...partial } = receipt;
      const short = run.file('short.json', JSON.stringify(partial));
      const other = run.file('other.json', JSON.stringify({ ...receipt, timestamp: receipt.timestamp + 1 }));
      await step(run, args(b64u(sha256('other')), file, receipt.intent_id), refusal('config'));
      await step(run, args(dirty.hash, file, `${receipt.intent_id}x`), refusal('config'));
      await step(run, args(dirty.hash, short, receipt.intent_id), refusal('config'));
      await step(run, args(dirty.hash, other, receipt.intent_id), refusal('config'));
      const observation = await run.exec(args(dirty.hash, file, receipt.intent_id));
      ensure(observation.status === 0, `reconcile failed: ${observation.stderr}`);
      collapseStore(observation, 'store/nonces', 'modified');
      run.expect(observation, { files: { '<store>': '<store>' } });
      await inspect(run, config, { dirty: true, sent, tombstones: 1 });
    },
  };
  return [fresh, confirm, reconcile];
}

// ---- server key rotation store -----------------------------------------------

function serverKeyConfig(run, signers = [['first', ANCHOR], ['next', NEXT]], name = 'server-key.json') {
  const list = signers.map(([reference, key, seed = key.seed], i) => {
    run.secret(seed);
    return { reference, kid: key.kid, seed_file: run.file(`${name}.seed${i}`, seed) };
  });
  return run.file(name, JSON.stringify({
    version: 1, store_file: run.path('ring'), endpoint: ENDPOINT, aud: AUD, window: 30,
    anchor_kid: ANCHOR.kid, anchor_public_key: ANCHOR.public_key, anchor_reference: 'first',
    ...(signers.length ? { signers: list } : {}),
  }));
}

const initArgs = (config) => ['server-key-init-unused', '--config', config, '--confirm-unused-endpoint', ENDPOINT, '--confirm-unused-aud', AUD];

async function initRing(run, config, argv) {
  const observation = await run.exec(initArgs(config), { argv });
  ensure(observation.status === 0, `server-key-init-unused failed: ${observation.stderr}`);
  collapseStore(observation, 'ring');
  run.expect(observation, { files: { '<store>': '<store>' } });
}

const STATUS = ['store_id', 'owner_generation', 'window', 'high_water', 'clock_revision', 'unsafe', 'dirty', 'fenced', 'state_revision', 'head_ordinal', 'head_hash', 'retained_keys', 'publication_present'];

async function status(run, config, { announced = null } = {}) {
  const observation = await run.exec(['server-key-status', '--config', config]);
  const value = parseLine(observation, STATUS);
  ensure(typeof value.store_id === 'string' && value.store_id !== '', 'store_id is empty');
  ensure(value.high_water === 0 || near(value.high_water), 'high_water is not a current time');
  value.store_id = '<store id>';
  if (value.high_water) value.high_water = '<time>';
  // The clock revision also moves whenever a command finds that a second has passed.
  ensure(Number.isSafeInteger(value.clock_revision) && value.clock_revision >= 1, 'clock_revision is not a count');
  if (!announced) ensure(value.clock_revision === 1, `clock_revision is ${value.clock_revision} before the clock was used`);
  value.clock_revision = '<clock revision>';
  if (announced) {
    ensure(value.head_hash === announced, 'head_hash is not the hash of the announced record');
    value.head_hash = '<hash>';
  }
  observation.stdout = `${JSON.stringify(value)}\n`;
  // Numbers that only the store format fixes are compared between subjects.
  run.expect(observation, { stdout: observation.stdout });
  ensure(value.window === 30 && !value.unsafe && !value.dirty && !value.fenced, 'window or flags differ');
  ensure(value.head_ordinal === (announced ? 1 : 0), `head_ordinal is ${value.head_ordinal}`);
  ensure(value.publication_present === Boolean(announced), 'publication_present is wrong');
  ensure(Number.isSafeInteger(value.owner_generation) && Number.isSafeInteger(value.state_revision), 'revisions are not integers');
}

/** Status, the first publication and status again. */
async function announceRing(run, config) {
  await status(run, config);
  const observation = await run.exec(announceArgs(config));
  const value = parseLine(observation, ['ordinal', 'hash', 'published_at', 'activates_at', 'state_revision', 'record']);
  checkPublication(value);
  const { hash } = value;
  Object.assign(value, { hash: '<hash>', published_at: '<time>', activates_at: '<time+172800>', record: '<record>' });
  observation.stdout = `${JSON.stringify(value)}\n`;
  collapseStore(observation, 'ring', 'modified');
  run.expect(observation, { stdout: observation.stdout, files: { '<store>': '<store>' } });
  ensure(value.ordinal === 1, `ordinal is ${value.ordinal}`);
  await status(run, config, { announced: hash });
}

/** Verifies the published record (candidate/server-key-rotation.md section 2). */
function checkPublication(value) {
  const lines = String(value.record).split('\n');
  ensure(lines.length === 12, 'the record does not have twelve lines');
  const b64 = (s) => Buffer.from(s, 'utf8').toString('base64url');
  const fixed = ['mcp-jack/server-key-rotation/min1', b64(ENDPOINT), b64(AUD), '1', '-', ANCHOR.kid, NEXT.kid, NEXT.public_key,
    String(value.published_at), String(value.published_at + 172800)];
  ensure(fixed.every((v, i) => lines[i] === v), 'the record does not describe this announcement');
  const statement = lines.slice(0, 10).join('\n');
  const domain = fixed[0];
  ensure(verifySig(NEXT.public_key, `${domain}/next-proof\n${statement}`, lines[10]), 'the next-key proof does not verify');
  ensure(verifySig(ANCHOR.public_key, `${domain}/authorize\n${statement}\n${lines[10]}`, lines[11]), 'the authorization does not verify');
  ensure(value.hash === b64u(sha256(value.record)), 'hash is not the hash of the record');
  ensure(near(value.published_at) && value.activates_at === value.published_at + 172800, 'publication times are wrong');
}

const announceArgs = (config, reference = 'next', kid = NEXT.kid) => ['server-key-announce', '--config', config, '--reference', reference, '--kid', kid];

function serverKeyScenarios() {
  const announce = {
    id: 'server-key/init-announce-status',
    async run(run) {
      const config = serverKeyConfig(run);
      await initRing(run, config);
      await announceRing(run, config);
      await step(run, initArgs(config), refusal('config'));
    },
  };
  const refused = (id, signers, args) => ({
    id: `server-key/${id}`,
    async run(run) {
      const config = serverKeyConfig(run, signers);
      await initRing(run, config);
      await step(run, args(config), refusal('config'));
    },
  });
  const confirm = {
    id: 'server-key/wrong-confirmation',
    async run(run) {
      const config = serverKeyConfig(run);
      const args = initArgs(config);
      await step(run, args.with(4, `${ENDPOINT}x`), refusal('config'));
      await step(run, args.with(6, `${AUD}x`), refusal('config'));
      await step(run, ['server-key-status', '--config', config], refusal('config'));
    },
  };
  // Init and status read no seed file.
  const noSeeds = {
    id: 'server-key/status-without-seeds',
    async run(run) {
      const config = serverKeyConfig(run);
      rmSync(run.path('server-key.json.seed0'));
      rmSync(run.path('server-key.json.seed1'));
      await initRing(run, config);
      await status(run, config);
      await step(run, announceArgs(config), refusal('config'));
    },
  };
  return [
    announce, confirm, noSeeds,
    refused('announce-no-signers', [], (c) => announceArgs(c)),
    refused('announce-unknown-reference', undefined, (c) => announceArgs(c, 'other')),
    refused('announce-unknown-kid', undefined, (c) => announceArgs(c, 'next', KEYS.carol.kid)),
    refused('announce-wrong-seed', [['first', ANCHOR], ['next', NEXT, KEYS.carol.seed]], (c) => announceArgs(c)),
  ];
}

/** A store made by another SDK is refused and left as it is. */
function foreignScenarios() {
  const makers = { go: 'go', rust: 'rust', typescript: 'ts' };
  const scenarios = [];
  // `turn` picks one of the two other SDKs, so that every pair is covered.
  for (const turn of [0, 1]) {
    const other = (subject) => makers[Object.keys(makers).filter((sdk) => sdk !== SDK_OF[subject.name])[turn]];
    const maker = (run) => run.subjects.find((s) => s.name === other(run.subject));
    const skip = (subject, all) => !all.some((s) => s.name === other(subject));
    // Rust and TypeScript share the ring format (spec 07 section 5): that pair is
    // `shared/server-key`.
    const sharedRing = (subject) => SDK_OF[subject.name] !== 'go' && other(subject) !== 'go';
    scenarios.push({
      id: `foreign/nonce/${turn}`,
      skip,
      async run(run) {
        const config = nonceConfig(run);
        await initNonce(run, config, maker(run).argv);
        await step(run, ['nonce-inspect', '--config', config], refusal('config'));
      },
    }, {
      id: `foreign/server-key/${turn}`,
      skip: (subject, all) => skip(subject, all) || sharedRing(subject),
      async run(run) {
        const config = serverKeyConfig(run);
        await initRing(run, config, maker(run).argv);
        await step(run, ['server-key-status', '--config', config], refusal('config'));
        await step(run, announceArgs(config), refusal('config'));
      },
    });
  }
  const partner = { rust: 'ts', ts: 'rust' };
  scenarios.push({
    id: 'shared/server-key',
    skip: (subject, all) => !all.some((s) => s.name === partner[subject.name]),
    async run(run) {
      const config = serverKeyConfig(run);
      await initRing(run, config, run.subjects.find((s) => s.name === partner[run.subject.name]).argv);
      await announceRing(run, config);
    },
  });
  return scenarios;
}

export function storeScenarios() {
  return [...nonceScenarios(), ...serverKeyScenarios(), ...foreignScenarios()];
}
