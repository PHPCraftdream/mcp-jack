// Runs the SDK management commands for the identity and cross tests (spec 07
// section 9). Leading `--host-program LABEL` and `--host-groups a,b` set the
// program label and the groups of commands; `--host-names` lists them. The
// entry point is taken from the package's own export map.
import { readFileSync } from 'node:fs';

const tsRoot = new URL('../../ts/', import.meta.url);
const manifest = JSON.parse(readFileSync(new URL('package.json', tsRoot), 'utf8'));
const entry = manifest.exports['./commands'].import;
const { runCommand, commandNamesFor } = await import(new URL(entry, tsRoot));

let args = process.argv.slice(2);
let program = 'jack';
let groups;
while (args.length >= 2 && (args[0] === '--host-program' || args[0] === '--host-groups')) {
  if (args[0] === '--host-program') program = args[1];
  else groups = args[1].split(',');
  args = args.slice(2);
}
if (args.length === 1 && args[0] === '--host-names') {
  process.stdout.write(`${JSON.stringify(commandNamesFor(groups))}\n`);
} else {
  // Not process.exit: whatever the call leaves running must show as a timeout.
  process.exitCode = await runCommand(args, { program, groups, stdout: process.stdout, stderr: process.stderr });
}
