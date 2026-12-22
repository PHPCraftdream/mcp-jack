// Cross test of the management commands (spec 07 section 9): the commands of
// each SDK against the interop server of each SDK, one full life per cell.
//   node interop/commands/matrix.mjs [--clients go,rust,ts] [--servers go,rust,ts]
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { AUD, KEYS, REPO_ROOT, Run, SDK_OF, ensure, loadTargets, redact, resolveArgv } from './lib.mjs';

const LANGS = ['go', 'rust', 'ts'];

function startServer(run, sdk, state) {
  const argv = resolveArgv(loadTargets()[SDK_OF[sdk]].server);
  ensure(argv, `the ${sdk} interop server is not built`);
  const child = spawn(argv[0], [...argv.slice(1), '--aud', AUD, '--state', state, '--server-seed-hex', KEYS.svc.seed_hex],
    { cwd: REPO_ROOT, stdio: 'pipe', windowsHide: true });
  const closed = new Promise((r) => child.once('close', r));
  run.cleanups.push(async () => {
    child.kill('SIGKILL');
    await closed;
  });
  return new Promise((done, failed) => {
    let out = '';
    let err = '';
    const timer = setTimeout(() => failed(new Error('the server did not become ready')), 20000);
    child.stderr.on('data', (d) => { err = (err + d).slice(-500); });
    child.stdout.on('data', (d) => {
      out += d;
      if (!out.includes('\n')) return;
      clearTimeout(timer);
      done(JSON.parse(out.slice(0, out.indexOf('\n'))).port);
    });
    child.on('error', failed);
    child.on('close', (code) => failed(new Error(`the server exited ${code}: ${redact(err)}`)));
  });
}

async function life(run, serverSdk) {
  let step = '';
  const command = async (name, ...args) => {
    step = [name, ...args.filter((a) => !a.startsWith(run.dir))].slice(0, 2).join(' ');
    const observation = await run.exec([name, ...args]);
    ensure(observation.status === 0, `${step}: exit status ${observation.status}: ${observation.stderr}`);
    ensure(observation.stderr === '', `${step}: wrote a diagnostic`);
    run.scan({ ...observation, requests: [] });
    return observation.stdout === '' ? null : JSON.parse(observation.stdout);
  };
  const secretFile = (name) => run.secret(readFileSync(run.path(name)));
  const keygen = async (name) => {
    await command('keygen', 'user', '--secret', run.path(name), '--public', run.path(`${name}.pub`));
    secretFile(name);
    return JSON.parse(readFileSync(run.path(`${name}.pub`), 'utf8')).kid;
  };

  run.secret(KEYS.svc.seed);
  const state = run.path('state.json');
  await command('bootstrap', '--state', state, '--invite-file', run.path('invite1'));
  secretFile('invite1');
  const port = await startServer(run, serverSdk, state);
  const config = (name, key) => {
    const path = run.path(name);
    writeFileSync(path, JSON.stringify({
      version: 1, endpoint: `http://127.0.0.1:${port}/mcp`, aud: AUD, server_public_key: KEYS.svc.public_key,
      server_kid: KEYS.svc.kid, key_file: run.path(key), key_format: 'raw-seed', call_timeout_ms: 30000,
    }), { mode: 0o600 });
    return path;
  };

  const adminKid = await keygen('admin');
  const admin = config('admin.json', 'admin');
  await command('enroll', '--config', admin, '--invite-file', run.path('invite1'), '--name', 'admin1');
  const me = await command('whoami', '--config', admin);
  ensure(me.kid === adminKid && me.name === 'admin1' && me.admin === true, 'whoami does not show the enrolled administrator');

  const bobKid = await keygen('bob');
  const bob = await command('user-create', '--config', admin, '--public', run.path('bob.pub'), '--name', 'bob', '--admin', 'false');
  ensure(bob.kid === bobKid, 'user-create returned another kid');
  const users = await command('user-list', '--config', admin);
  ensure(users.map((u) => u.name).join() === 'admin1,bob', 'user-list does not list admin1 and bob');
  const got = await command('user-get', '--config', admin, '--kid', bobKid);
  ensure(got.name === 'bob' && got.admin === false, 'user-get does not show bob');
  const set = await command('user-set-admin', '--config', admin, '--kid', bobKid, '--admin', 'true');
  ensure(set.admin === true, 'user-set-admin did not set admin');

  const invite = async (file) => {
    const made = await command('invite-create', '--config', admin, '--invite-file', run.path(file), '--admin', 'false');
    secretFile(file);
    return made.invite_id;
  };
  const ids = (list) => list.map((i) => i.invite_id);
  const second = await invite('invite2');
  ensure(ids(await command('invite-list', '--config', admin)).includes(second), 'invite-list lacks the new invite');
  const carolKid = await keygen('carol');
  await command('enroll', '--config', config('carol.json', 'carol'), '--invite-file', run.path('invite2'), '--name', 'carol');
  const used = await command('invite-list-used', '--config', admin);
  ensure(used.some((i) => i.invite_id === second && i.used_by === carolKid), 'invite-list-used lacks the second enrollment');

  // A used invite cannot be revoked, so a third one is.
  const third = await invite('invite3');
  const revoked = await command('invite-revoke', '--config', admin, '--invite-id', third);
  ensure(revoked.invite_id === third, 'invite-revoke returned another id');
  ensure(!ids(await command('invite-list', '--config', admin)).includes(third), 'the revoked invite is still listed');

  const rotated = await command('key-rotate', '--config', admin, '--new-key-file', run.path('admin-new'));
  secretFile('admin-new');
  const after = await command('whoami', '--config', config('admin-new.json', 'admin-new'));
  ensure(after.kid === rotated.kid && after.kid !== adminKid && after.name === 'admin1', 'whoami with the new key does not match key-rotate');
  const gone = await command('user-revoke', '--config', run.path('admin-new.json'), '--kid', bobKid);
  ensure(gone.kid === bobKid, 'user-revoke returned another kid');
}

async function main(argv) {
  const lists = { '--clients': LANGS, '--servers': LANGS };
  for (let i = 0; i < argv.length; i += 2) {
    const values = argv[i + 1]?.split(',').filter(Boolean);
    if (!(argv[i] in lists) || !values?.length || values.some((v) => !LANGS.includes(v))) {
      console.error('usage: node interop/commands/matrix.mjs [--clients go,rust,ts] [--servers go,rust,ts]');
      return 2;
    }
    lists[argv[i]] = values;
  }
  const targets = loadTargets();
  let failed = 0;
  let total = 0;
  for (const client of lists['--clients']) {
    const host = resolveArgv(targets[SDK_OF[client]].command_host);
    for (const server of lists['--servers']) {
      total++;
      const run = new Run({ name: client, argv: host }, []);
      try {
        ensure(host, `the ${client} command host is not built`);
        await life(run, server);
        console.log(`ok   client=${client} server=${server}`);
      } catch (error) {
        failed++;
        console.log(`FAIL subject=${client} scenario=life server=${server}: ${redact(error.message)}`);
      } finally {
        await run.close();
      }
    }
  }
  console.log(`command cross test: ${total - failed}/${total} cells passed`);
  return failed === 0 ? 0 : 1;
}

process.exitCode = await main(process.argv.slice(2));
