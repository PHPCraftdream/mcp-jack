// Identity test of the management commands (spec 07 section 9).
//   node interop/commands/identity.mjs [--subjects go,rust,ts,jack]
//        [--scenario <prefix>] [--list] [--self-test]
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { REPO_ROOT, loadTargets, resolveArgv, runScenario, SDK_OF } from './lib.mjs';
import { encryptionScenarios } from './scenarios/encryption.mjs';
import { groupScenarios } from './scenarios/groups.mjs';
import { localScenarios } from './scenarios/local.mjs';
import { remoteScenarios } from './scenarios/remote.mjs';
import { storeScenarios } from './scenarios/stores.mjs';
import { selfTest } from './selftest/index.mjs';

const USAGE = 'usage: node interop/commands/identity.mjs [--subjects <s,s,...>] [--scenario <prefix>] [--list] [--self-test]';

export const allScenarios = () => [...localScenarios(), ...groupScenarios(), ...remoteScenarios(), ...encryptionScenarios(), ...storeScenarios()];

export function loadSubjects(names) {
  const targets = loadTargets();
  return names.map((name) => {
    if (!(name in SDK_OF)) throw new Error(`unknown subject '${name}'`);
    const argv = resolveArgv(name === 'jack' ? [join('interop', 'bin', 'jack')] : targets[SDK_OF[name]].command_host);
    if (!argv) throw new Error(`subject '${name}' is not built (see interop/README.md)`);
    return { name, argv };
  });
}

async function main(argv) {
  let names = ['go', 'rust', 'ts', 'jack'];
  let prefix = '';
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--subjects') names = (argv[++i] ?? '').split(',').filter(Boolean);
    else if (argv[i] === '--scenario') prefix = argv[++i] ?? '';
    else if (argv[i] === '--list') {
      for (const s of allScenarios()) console.log(s.id);
      return 0;
    } else if (argv[i] === '--self-test') return selfTest();
    else {
      console.error(USAGE);
      return 2;
    }
  }
  const subjects = loadSubjects(names);
  const scenarios = allScenarios().filter((s) => s.id.startsWith(prefix));
  if (subjects.length === 0 || scenarios.length === 0) {
    console.error('nothing to run');
    return 2;
  }
  let failed = 0;
  for (const scenario of scenarios) {
    for (const f of await runScenario(scenario, subjects)) {
      failed++;
      console.log(`FAIL subject=${f.subject} scenario=${f.scenario}: ${f.message}`);
    }
  }
  console.log(`command identity: ${scenarios.length} scenarios, subjects ${names.join(', ')}, ${failed} failures`);
  return failed === 0 ? 0 : 1;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.chdir(REPO_ROOT);
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (error) => {
    console.error(error.message);
    process.exitCode = 2;
  });
}
