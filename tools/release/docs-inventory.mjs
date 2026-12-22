// The release documents list exactly the jobs of each workflow, and release
// artifact names carry no hard-coded version.
// node tools/release/docs-inventory.mjs --check | --self-test
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, jobNames, readWorkflow, workflowFiles } from './workflow-jobs.mjs';

const DOCS = ['docs/release-settings.md', 'docs/release-notes-template.md'];
const LISTED = ['ci.yml', 'coverage.yml', 'fuzz.yml', 'license.yml', 'vulnerabilities.yml', 'spec-fixtures.yml'];
// Manual workflows: not pre-release checks of a commit.
const UNLISTED = ['mcp-e2e-locks.yml', 'publish.yml', 'publish-placeholder.yml', 'release-candidate.yml'];

export function compare(doc, text, file, names) {
  const row = text.split(/\r?\n/).find((line) => line.startsWith(`| \`.github/workflows/${file}\` |`));
  if (!row) return [`${doc}: no row for ${file}`];
  const listed = [...row.split('|')[2].matchAll(/`([^`]+)`/g)].map((m) => m[1]);
  return [
    ...names.filter((n) => !listed.includes(n)).map((n) => `${doc}: ${file} job "${n}" is not listed`),
    ...listed.filter((n) => !names.includes(n)).map((n) => `${doc}: ${file} lists unknown job "${n}"`),
  ];
}

export const hardCoded = (text) => /mcp-jack-\d+\.\d+\.\d+\.(?:tgz|crate)/.test(text);

function check() {
  const problems = workflowFiles()
    .filter((file) => !LISTED.includes(file) && !UNLISTED.includes(file))
    .map((file) => `${file}: add it to the release documents or to the unlisted set`);
  for (const doc of DOCS) {
    const text = readFileSync(join(ROOT, doc), 'utf8');
    for (const file of LISTED) problems.push(...compare(doc, text, file, jobNames(file)));
  }
  for (const file of workflowFiles()) if (hardCoded(readWorkflow(file))) problems.push(`${file}: hard-coded artifact version`);
  if (hardCoded(readFileSync(join(ROOT, 'tools/release/rc-checksums.sh'), 'utf8'))) problems.push('rc-checksums.sh: hard-coded artifact version');
  return problems;
}

function selfTest() {
  const text = '| `.github/workflows/ci.yml` | `a`, `b` | `note` |';
  assert.deepEqual(compare('d', text, 'ci.yml', ['a', 'b']), []);
  assert.match(compare('d', text, 'ci.yml', ['a', 'b', 'c'])[0], /"c" is not listed/);
  assert.match(compare('d', text, 'ci.yml', ['a'])[0], /unknown job "b"/);
  assert.match(compare('d', text, 'fuzz.yml', ['a'])[0], /no row/);
  assert.equal(hardCoded('path: x/mcp-jack-0.1.0.tgz'), true);
  assert.equal(hardCoded('path: x/mcp-jack-$VERSION.tgz'), false);
  console.log('docs-inventory self-test passed');
}

if (process.argv[2] === '--self-test') selfTest();
else if (process.argv[2] === '--check') {
  const problems = check();
  for (const problem of problems) console.error(problem);
  if (problems.length) process.exitCode = 1;
  else console.log('release documents match the workflows');
} else { console.error('usage: node tools/release/docs-inventory.mjs --check | --self-test'); process.exitCode = 2; }
