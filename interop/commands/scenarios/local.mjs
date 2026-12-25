// Command list, help, argument grammar, configuration rules, key and bootstrap
// files (spec 07 sections 1-5).
import { inviteKeyOf, strictB64u } from '../../../spec/tools/reference-verifier.mjs';
import { chmodSync, symlinkSync } from 'node:fs';
import { sep } from 'node:path';
import { KEYS, POSIX, created, ensure, fixtures, identityOf, near, refusal, textOf } from '../lib.mjs';
import { externalAddress } from '../server.mjs';
import { encryptedRequests, encryptedServer } from './encryption.mjs';
import { client, clientConfig, expectedRequest, publicEnvelope, result, signed, simpleCommands, INVITE_CODE } from './remote.mjs';

export const HELP = `${fixtures.help.join('\n').replaceAll('{program}', 'jack')}\n`;
export const NAMES = fixtures.commands.map((c) => c.name);

const commandNames = {
  id: 'command-names',
  skip: (subject) => subject.name === 'jack',
  async run(run) {
    const observation = await run.exec(['--host-names']);
    let names;
    try {
      names = JSON.parse(observation.stdout);
    } catch {
      names = observation.stdout;
    }
    observation.stdout = JSON.stringify(names);
    run.expect(observation, { stdout: JSON.stringify(NAMES) });
  },
};

const help = (word) => ({
  id: `help/${word}`,
  async run(run) {
    const observation = await run.exec([word]);
    // The jack binary appends its services; the shared text must come first.
    if (run.subject.name === 'jack' && observation.stdout.startsWith(HELP)) observation.stdout = HELP;
    run.expect(observation, { stdout: HELP });
  },
});

// The `jack` binary takes no label, so only the SDK hosts run these.
function labelScenarios() {
  const make = (id, label, args, expected) => ({
    id: `label/${id}`,
    skip: (subject) => subject.name === 'jack',
    async run(run) {
      const given = args.map((a) => a.replaceAll('{D}', run.dir).replaceAll('{S}', sep));
      run.expect(await run.exec(['--host-program', label, ...given]), expected);
    },
  });
  const helpUnder = (label) => ({ stdout: `${fixtures.help.join('\n').replaceAll('{program}', () => label)}\n` });
  const usageUnder = (label) => ({ status: 1, stderr: `${label}: ${fixtures.messages.usage}\n` });
  const keygenArgs = ['keygen', 'user', '--secret', '{D}{S}secret', '--public', '{D}{S}public'];
  const valid = { custom: 'my tool $&', 'one-character': 'x', 'length-64': 'a'.repeat(64) };
  const invalid = {
    'length-65': 'a'.repeat(65), 'leading-space': ' a', 'trailing-space': 'a ', 'only-space': ' ',
    tab: 'a\tb', newline: 'a\n', delete: 'a\u007f', 'not-ascii': '\u00e9',
  };
  return [
    make('empty-help', '', ['help'], helpUnder('jack')),
    make('empty-diagnostic', '', [], usageUnder('jack')),
    ...Object.entries(valid).flatMap(([id, label]) => [
      make(`${id}-help`, label, ['help'], helpUnder(label)),
      make(`${id}-diagnostic`, label, [], usageUnder(label)),
    ]),
    // A refused label stops the call before the command does anything.
    ...Object.entries(invalid).flatMap(([id, label]) => [
      make(`${id}-help`, label, ['help'], usageUnder('jack')),
      make(`${id}-keygen`, label, keygenArgs, usageUnder('jack')),
    ]),
  ];
}

/** Every argument case. An accepted one names files in a missing directory. */
function argumentScenarios() {
  return fixtures.argument_cases.flatMap((c) => {
    const given = (run) => c.args.map((a) => a.replaceAll('{P}', run.path('absent/file')).replaceAll('{S}', sep));
    const scenario = {
      id: `arguments/${c.id}`,
      async run(run) {
        run.expect(await run.exec(given(run)), refusal(c.accepted ? 'config' : 'usage'));
      },
    };
    if (c.id !== 'service-is-not-a-command') return [scenario];
    // `gateway` is a service of the jack binary, so there it gets as far as its
    // config and is not compared with the SDK hosts.
    return [{ ...scenario, skip: (subject) => subject.name === 'jack' }, {
      id: `${scenario.id}/jack`,
      skip: (subject) => subject.name !== 'jack',
      async run(run) {
        run.expect(await run.exec(given(run)), refusal('config'));
      },
    }];
  });
}

// ---- configurations --------------------------------------------------------

function parsedDocument(text) {
  try {
    return JSON.parse(text.replace(/^\uFEFF/, '')) ?? {};
  } catch {
    return {};
  }
}

/** A refusal is visible because everything except the tested rule works. */
function configScenario(c) {
  return {
    id: `config/${c.id}`,
    async run(run) {
      const escaped = (path) => JSON.stringify(path).slice(1, -1);
      if (c.type === 'client') return clientCase(run, c, escaped);
      // A lenient reader of a relative path would find this place.
      const store = run.path('file');
      const document = c.document.replaceAll('{P}', escaped(store)).replaceAll('{S}', escaped(sep));
      const value = parsedDocument(document);
      const text = (v, fallback) => (typeof v === 'string' && v !== '' ? v : fallback);
      const config = run.file('config.json', document);
      const args = c.type === 'nonce'
        ? ['nonce-init-unused', '--config', config, '--confirm-unused-deployment', text(value.deployment_id, 'prod')]
        : ['server-key-init-unused', '--config', config, '--confirm-unused-endpoint', text(value.endpoint, 'https://mcp.test/mcp'),
          '--confirm-unused-aud', text(value.aud, 'https://mcp.test/mcp')];
      const observation = await run.exec(args);
      if (c.accepted) collapseStore(observation, 'file');
      run.expect(observation, c.accepted ? { files: { '<store>': '<store>' } } : refusal('config'));
      return undefined;
    },
  };
}

async function clientCase(run, c, escaped) {
  const spec = simpleCommands(run).whoami;
  const encrypted = encryptedServer({ aud: parsedDocument(c.document).aud });
  // An accepted endpoint on another host is really dialled there.
  const remote = c.accepted && /"endpoint"\s*:\s*"http:\/\/mcp\.test/.test(c.document);
  const server = await run.server(encrypted.handler(() => signed(result(spec.answer))), remote ? { host: externalAddress() } : {});
  client(run, server);
  run.file('file', KEYS.alice.seed);
  // Where a reader that normalizes `key/../x` would end up.
  run.file('x', KEYS.alice.seed);
  let document = c.document.replaceAll('{P}', escaped(run.path('key'))).replaceAll('{S}', escaped(sep))
    .replaceAll('PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw', KEYS.svc.public_key)
    .replaceAll('OfcT0KZEJT8EUpQhufUbmwiXnQgpWVnE85kO5hf1E58', KEYS.svc.kid);
  const endpoint = c.accepted ? /("endpoint"\s*:\s*)"[^"]*"/ : /("endpoint"\s*:\s*)"https:\/\/mcp\.test\/mcp"/;
  document = document.replace(endpoint, (_, name) => `${name}${JSON.stringify(server.url)}`);
  const config = run.file('config.json', document);
  const observation = await run.exec(['whoami', '--config', config], { server });
  if (!c.accepted) return run.expect(observation, refusal('config'));
  const value = parsedDocument(document);
  // A very short time limit may end the call; only the acceptance is fixed then.
  if (value.call_timeout_ms < 1000) {
    ensure(observation.stderr !== refusal('config').stderr, 'an accepted configuration was refused');
    return run.expect({ status: 0, stdout: '', stderr: '', files: observation.files, requests: [] }, {});
  }
  const modern = value.era === 'modern';
  const request = expectedRequest(spec.tool, {}, { modern });
  const wanted = ['optional', 'required'].includes(value.encryption) ? encryptedRequests(request, { modern }) : [request];
  const got = observation.requests.length;
  ensure(got === wanted.length, `expected ${wanted.length} request(s), got ${got}; stderr ${observation.stderr}`);
  encrypted.reveal(observation);
  observation.requests.forEach((r, i) => ensure(r.body === wanted[i].body && !r.inner === !wanted[i].inner, 'request body differs from the contract'));
  // Headers and signature are fixed by the success scenarios.
  observation.requests = [];
  return run.expect(observation, { stdout: spec.output });
}

/** A store is one or more files of an SDK's own format. */
export function collapseStore(observation, name, change = 'created') {
  const mine = Object.keys(observation.files).filter((f) => f === name || f.startsWith(`${name}.`) || f.startsWith(`${name}/`));
  const main = observation.files[name];
  ensure(main?.change === change, `the store was not ${change}`);
  ensure(main.mode === (POSIX ? '600' : '-') || main.type === 'dir', `store mode is ${main.mode}`);
  for (const f of mine) delete observation.files[f];
  observation.files['<store>'] = '<store>';
}

// ---- keygen and bootstrap ----------------------------------------------------

const out = (run, ...names) => names.map((n) => run.path(n));

function keygen(role) {
  return {
    id: `keygen/${role}`,
    async run(run) {
      const [secret, pub] = out(run, 'secret', 'public');
      const observation = await run.exec(['keygen', role, '--secret', secret, '--public', pub]);
      const file = observation.files.secret;
      ensure(file?.content?.length === 32, 'the secret is not a 32-byte seed');
      const key = identityOf(Buffer.from(file.content));
      run.secret(key.seed);
      file.content = '<seed>';
      const wanted = role === 'user' ? publicEnvelope(key) : JSON.stringify({ server_public_key: key.public_key, server_kid: key.kid });
      ensure(observation.files.public && textOf(observation.files.public.content) === wanted, 'the public file does not match the seed');
      observation.files.public.content = '<public>';
      run.expect(observation, { files: { public: created('<public>'), secret: created('<seed>') } });
    },
  };
}

const bootstrap = {
  id: 'bootstrap',
  async run(run) {
    const [state, inviteFile] = out(run, 'state', 'invite');
    const observation = await run.exec(['bootstrap', '--state', state, '--invite-file', inviteFile]);
    const invite = observation.files.invite;
    const code = textOf(invite?.content ?? Buffer.alloc(0));
    ensure(strictB64u(code, 32), 'the invite file is not a 43-character code');
    run.secret(code);
    invite.content = '<code>';
    const file = observation.files.state;
    ensure(file, 'no state file');
    const text = textOf(file.content);
    const at = Number(/"created_at":(\d+)/.exec(text)?.[1]);
    ensure(near(at), 'created_at is not the current time');
    const id = inviteKeyOf(code).invite_id;
    ensure(text === JSON.stringify({
      version: 1, keys: [], invites: [{ invite_id: id, admin: true, created_by: 'bootstrap', created_at: at, expires_at: at + 900 }],
    }), 'the state file differs from the contract');
    file.content = '<state>';
    run.expect(observation, { files: { invite: created('<code>'), state: created('<state>') } });
  },
};

/** No command overwrites a file, and a failed reservation leaves nothing new. */
function existingOutputScenarios() {
  const refused = (id, existing, args) => ({
    id: `existing/${id}`,
    async run(run) {
      for (const name of existing) run.file(name, 'keep');
      run.expect(await run.exec(args(run)), refusal('config'));
    },
  });
  const keys = (a, b) => (run) => ['keygen', 'user', '--secret', run.path(a), '--public', run.path(b)];
  const boot = (run) => ['bootstrap', '--state', run.path('state'), '--invite-file', run.path('invite')];
  const remote = (id, existing, args) => ({
    id: `existing/${id}`,
    async run(run) {
      const server = await run.server(() => ({ status: 500, sign: null }));
      const config = client(run, server);
      run.file(existing, 'keep');
      run.expect(await run.exec(args(run, config), { server }), refusal('config'));
    },
  });
  return [
    refused('keygen-secret', ['secret'], keys('secret', 'public')),
    refused('keygen-public', ['public'], keys('secret', 'public')),
    refused('keygen-same-path', [], keys('secret', 'secret')),
    refused('bootstrap-state', ['state'], boot),
    refused('bootstrap-invite', ['invite'], boot),
    refused('bootstrap-locked', ['state.owner'], boot),
    refused('bootstrap-same-path', [], (run) => ['bootstrap', '--state', run.path('state'), '--invite-file', run.path('state')]),
    remote('invite-create', 'new-invite', (run, config) => ['invite-create', '--config', config, '--invite-file', run.path('new-invite'), '--admin', 'false']),
    remote('key-rotate', 'new-key', (run, config) => ['key-rotate', '--config', config, '--new-key-file', run.path('new-key')]),
  ];
}

/** Files that cannot be read as they are, on every platform. */
function inputScenarios() {
  const make = (id, prepare) => ({
    id: `input/${id}`,
    async run(run) {
      const server = await run.server(() => ({ status: 500, sign: null }));
      const args = prepare(run, server);
      run.expect(await run.exec(args, { server }), refusal('config'));
    },
  });
  const whoami = (path) => ['whoami', '--config', path];
  const enroll = (run, server, code) => ['enroll', '--config', client(run, server), '--invite-file', run.file('invite', code), '--name', 'carol'];
  return [
    make('missing-config', (run) => whoami(run.path('client.json'))),
    make('config-is-directory', (run) => whoami(run.mkdir('client.json'))),
    make('oversized-config', (run, server) => {
      client(run, server);
      return whoami(run.file('big.json', `${JSON.stringify(clientConfig(run, server))}${' '.repeat(16384)}`));
    }),
    make('missing-key', (run, server) => whoami(run.file('client.json', JSON.stringify(clientConfig(run, server))))),
    make('invite-42', (run, server) => enroll(run, server, INVITE_CODE.slice(1))),
    make('invite-44', (run, server) => enroll(run, server, `${INVITE_CODE}\n`)),
    make('public-envelope-invalid', (run, server) => ['user-create', '--config', client(run, server), '--public', run.file('public', `${publicEnvelope(KEYS.bob)}\n`), '--name', 'bob', '--admin', 'false']),
    make('public-envelope-private', (run, server) => ['user-create', '--config', client(run, server), '--public', run.file('public', KEYS.bob.seed), '--name', 'bob', '--admin', 'false']),
  ];
}

/** Modes, symbolic links and parents (POSIX only). */
function posixScenarios() {
  const make = (id, prepare) => ({
    id: `posix/${id}`,
    skip: () => !POSIX,
    async run(run) {
      const server = await run.server(() => ({ status: 500, sign: null }));
      const args = prepare(run, server);
      run.expect(await run.exec(args, { server }), refusal('config'));
    },
  });
  // A private directory inside the sandbox, or one made wrong on purpose.
  const inside = (run, dir, mode, server) => {
    run.mkdir(dir);
    run.file(`${dir}/key`, KEYS.alice.seed);
    const path = run.file(`${dir}/client.json`, JSON.stringify(clientConfig(run, server, { key_file: run.path(`${dir}/key`) })));
    chmodSync(run.path(dir), mode);
    return path;
  };
  const whoami = (path) => ['whoami', '--config', path];
  const withMode = (name, mode) => (run, server) => {
    const config = client(run, server);
    chmodSync(run.path(name), mode);
    return whoami(config);
  };
  const keygenIn = (dir) => (run) => ['keygen', 'user', '--secret', run.path(`${dir}/secret`), '--public', run.path(`${dir}/public`)];
  return [
    make('config-0644', withMode('client.json', 0o644)),
    make('config-0400', withMode('client.json', 0o400)),
    make('key-0640', withMode('key', 0o640)),
    make('key-0700', withMode('key', 0o700)),
    make('invite-0644', (run, server) => ['enroll', '--config', client(run, server), '--invite-file', run.file('invite', INVITE_CODE, 0o644), '--name', 'carol']),
    make('public-0644', (run, server) => ['user-create', '--config', client(run, server), '--public', run.file('public', publicEnvelope(KEYS.bob), 0o644), '--name', 'bob', '--admin', 'false']),
    make('config-symlink', (run, server) => {
      symlinkSync(client(run, server), run.path('link.json'));
      return whoami(run.path('link.json'));
    }),
    make('key-symlink', (run, server) => {
      client(run, server);
      symlinkSync(run.path('key'), run.path('key-link'));
      return whoami(run.file('linked.json', JSON.stringify(clientConfig(run, server, { key_file: run.path('key-link') }))));
    }),
    make('parent-0755', (run, server) => whoami(inside(run, 'open', 0o755, server))),
    make('parent-symlink', (run, server) => {
      inside(run, 'real', 0o700, server);
      symlinkSync(run.path('real'), run.path('alias'));
      return whoami(run.path('alias/client.json'));
    }),
    make('ancestor-group-writable', (run, server) => {
      run.mkdir('shared');
      const config = inside(run, 'shared/private', 0o700, server);
      chmodSync(run.path('shared'), 0o770);
      return whoami(config);
    }),
    make('output-parent-0755', (run) => {
      run.mkdir('open', 0o755);
      return keygenIn('open')(run);
    }),
    make('output-parent-0750', (run) => {
      run.mkdir('open', 0o750);
      return keygenIn('open')(run);
    }),
    make('output-is-symlink', (run) => {
      symlinkSync(run.path('elsewhere'), run.path('secret'));
      return ['keygen', 'user', '--secret', run.path('secret'), '--public', run.path('public')];
    }),
  ];
}

export function localScenarios() {
  return [
    commandNames, help('help'), help('--help'),
    ...labelScenarios(),
    ...argumentScenarios(),
    ...fixtures.config_cases.map(configScenario),
    keygen('server'), keygen('user'), bootstrap,
    ...existingOutputScenarios(), ...inputScenarios(), ...posixScenarios(),
  ];
}
