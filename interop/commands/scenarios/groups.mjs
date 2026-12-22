// The choice of command groups (spec 07 section 3.1). The `jack` binary has no
// choice, so only the SDK hosts run these.
import { sep } from 'node:path';
import { ensure, fixtures, refusal } from '../lib.mjs';

// The Rust call takes an enum, so its host cannot pass an unknown name on.
const CLOSED_GROUPS = ['rust'];
const KNOWN = new Set(['client', 'admin', 'server']);

const selectionOf = (groups) => fixtures.selections.find((s) => s.groups.length === new Set(groups).size
  && groups.every((g) => s.groups.includes(g)));
const helpOf = (selection, label) => `${selection.help.join('\n').replaceAll('{program}', () => label)}\n`;

const scenario = (id, run, skip = () => false) => ({ id, skip: (subject) => subject.name === 'jack' || skip(subject), run });

async function expectNames(run, groups, names) {
  const observation = await run.exec(['--host-groups', groups.join(','), '--host-names']);
  try {
    observation.stdout = JSON.stringify(JSON.parse(observation.stdout));
  } catch {
    // Not JSON: the comparison shows it.
  }
  run.expect(observation, { stdout: JSON.stringify(names) });
}

function selectionScenarios() {
  return fixtures.selections.flatMap((selection) => {
    const id = `groups/${selection.groups.join('+')}`;
    const chosen = ['--host-groups', selection.groups.join(',')];
    return [
      scenario(`${id}/names`, (run) => expectNames(run, selection.groups, selection.names)),
      scenario(`${id}/help`, async (run) => {
        run.expect(await run.exec([...chosen, 'help']), { stdout: helpOf(selection, 'jack') });
      }),
    ];
  });
}

/** An accepted command names files in a missing directory, a refused one in the sandbox. */
function caseScenarios() {
  return fixtures.group_cases.flatMap((c) => {
    const args = (run) => ['--host-groups', c.groups.join(','),
      ...c.args.map((a) => a.replaceAll('{P}', run.path(c.accepted ? 'absent/file' : 'file')).replaceAll('{S}', sep))];
    const unknown = c.groups.some((g) => !KNOWN.has(g));
    const exact = scenario(`group-cases/${c.id}`, async (run) => {
      const observation = await run.exec(args(run));
      const help = c.accepted && (c.args[0] === 'help' || c.args[0] === '--help');
      run.expect(observation, help ? { stdout: helpOf(selectionOf(c.groups), 'jack') } : refusal(c.accepted ? 'config' : 'usage'));
    }, (subject) => unknown && CLOSED_GROUPS.includes(subject.name));
    if (!unknown) return [exact];
    const closed = scenario(`group-cases/${c.id}/inexpressible`, async (run) => {
      const observation = await run.exec(args(run));
      ensure(observation.status !== 0 && observation.stdout === '', `the host accepted an unknown group (status ${observation.status})`);
      ensure(Object.keys(observation.files).length === 0, 'the refused call changed files');
    }, (subject) => !CLOSED_GROUPS.includes(subject.name));
    return [exact, closed];
  });
}

/** The two leading options of a host work in either order. */
function labelScenarios() {
  const selection = selectionOf(['admin']);
  const label = ['--host-program', 'my tool'];
  const groups = ['--host-groups', 'admin'];
  return Object.entries({ 'label-first': [...label, ...groups], 'groups-first': [...groups, ...label] })
    .map(([id, host]) => scenario(`groups/${id}`, async (run) => {
      run.expect(await run.exec([...host, 'help']), { stdout: helpOf(selection, 'my tool') });
    }));
}

export function groupScenarios() {
  return [
    ...selectionScenarios(), ...caseScenarios(), ...labelScenarios(),
    scenario('groups/unknown/names', (run) => expectNames(run, ['client', 'operator'], []),
      (subject) => CLOSED_GROUPS.includes(subject.name)),
  ];
}
