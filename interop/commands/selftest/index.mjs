// Proves without any SDK that the identity comparison fails for each kind of
// difference: the subjects are the fake host of fake.mjs.
import { fileURLToPath } from 'node:url';
import { KEYS, POSIX, runScenario } from '../lib.mjs';
import { encryptionScenarios } from '../scenarios/encryption.mjs';
import { groupScenarios } from '../scenarios/groups.mjs';
import { localScenarios } from '../scenarios/local.mjs';
import { remoteScenarios } from '../scenarios/remote.mjs';

const FAKE = fileURLToPath(new URL('./fake.mjs', import.meta.url));
const fake = (name, mutation = 'none') => ({ name, argv: [process.execPath, FAKE, mutation] });

// [mutation, scenario, a word the failure message must hold]
const CASES = [
  ['missing-command', 'command-names', 'stdout'],
  ['extra-option', 'arguments/unknown-option', 'stderr'],
  ['changed-help', 'help/help', 'stdout'],
  ['stdout-byte', 'success/whoami/legacy', 'stdout'],
  ['stderr-byte', 'arguments/no-arguments', 'stderr'],
  ['exit-status', 'arguments/no-arguments', 'status'],
  ['file-mode', 'keygen/user', 'mode'],
  ['extra-file', 'keygen/user', 'files'],
  ['extra-request', 'success/whoami/legacy', 'requests'],
  ['header', 'success/whoami/legacy', 'headers'],
  ['library-header', 'success/whoami/legacy', 'headers'],
  ['between-subjects', 'unpinned-help', 'differs from'],
  ['body-byte', 'success/whoami/legacy', 'body'],
  ['secret', 'success/whoami/legacy', 'secret leaked'],
  ['outer-mcp-header', 'encryption/required/whoami/legacy', 'headers'],
  ['plain-after-opening', 'encryption/required/whoami/legacy', 'requests'],
  ['trusts-unsigned', 'encryption/opening/optional/unsigned-403', 'status'],
  ['body-byte', 'encryption/required/whoami/legacy', 'body'],
  ['selection-names', 'groups/client/names', 'stdout'],
  ['selection-help', 'groups/client/help', 'stdout'],
  ['selection-accepts', 'group-cases/client-bootstrap', 'stderr'],
];

// An expectation that accepts any text, so only the comparison between subjects can fail.
const unpinnedHelp = {
  id: 'unpinned-help',
  async run(run) {
    const observation = await run.exec(['help']);
    run.expect(observation, { stdout: observation.stdout });
  },
};

export async function selfTest() {
  const scenarios = new Map([...localScenarios(), ...groupScenarios(), ...remoteScenarios(), ...encryptionScenarios(), unpinnedHelp].map((s) => [s.id, s]));
  let failed = 0;
  let checked = 0;
  for (const [mutation, id, word] of CASES) {
    // Windows has no file modes to compare.
    if (mutation === 'file-mode' && !POSIX) continue;
    checked++;
    const failures = await runScenario(scenarios.get(id), [fake('reference'), fake('mutant', mutation)]);
    const [only] = failures;
    const { seed } = KEYS.alice;
    const caught = failures.length === 1 && only.subject === 'mutant' && only.message.includes(word);
    const clean = !failures.some((f) => [seed.toString('base64url'), seed.toString('hex')].some((s) => f.message.includes(s)));
    if (!caught || !clean) {
      failed++;
      console.log(`FAIL self-test ${mutation}: ${failures.map((f) => `${f.subject}: ${f.message}`).join('; ') || 'not detected'}`);
    }
  }
  console.log(`command identity self-test: ${checked} mutations, ${failed} failures`);
  return failed === 0 ? 0 : 1;
}
