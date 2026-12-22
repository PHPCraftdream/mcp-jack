// Runs the SDK management commands for the identity and cross tests (spec 07
// section 9). The entry point is taken from the package's own export map.
import { readFileSync } from 'node:fs';

const tsRoot = new URL('../../ts/', import.meta.url);
const manifest = JSON.parse(readFileSync(new URL('package.json', tsRoot), 'utf8'));
const entry = manifest.exports['./commands'].import;
const { runCommand, commandNames } = await import(new URL(entry, tsRoot));

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === '--host-names') {
  process.stdout.write(`${JSON.stringify(commandNames)}\n`);
} else {
  // Not process.exit: whatever the call leaves running must show as a timeout.
  process.exitCode = await runCommand(args, { program: 'jack', stdout: process.stdout, stderr: process.stderr });
}
