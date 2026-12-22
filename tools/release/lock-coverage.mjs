// Every committed dependency graph has a scan in vulnerabilities.yml.
// node tools/release/lock-coverage.mjs --check | --self-test
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { dirname } from 'node:path/posix';
import { ROOT, parseJobs, readWorkflow } from './workflow-jobs.mjs';

// Lock file name -> scanning job. The `go` job scans the root module.
const SCANNERS = { 'go.sum': 'go-nested', 'Cargo.lock': 'rust', 'package-lock.json': 'npm' };
// Synthetic manifests that exercise the licence checker; never built or shipped.
const IGNORED = 'tools/license/testdata/';

export function uncovered(files, jobs) {
  const problems = [];
  for (const file of files) {
    const id = SCANNERS[file.split('/').at(-1)];
    if (!id || file.startsWith(IGNORED) || file === 'go.sum') continue;
    const directory = dirname(file);
    if (!jobs.find((job) => job.id === id)?.matrix.directory?.includes(directory)) {
      problems.push(`${file}: add ${directory} to the "${id}" job of vulnerabilities.yml`);
    }
  }
  return problems;
}

function selfTest() {
  const jobs = [{ id: 'npm', matrix: { directory: ['ts'] } }];
  assert.deepEqual(uncovered(['ts/package-lock.json', 'go.sum', `${IGNORED}x/Cargo.lock`, 'a.txt'], jobs), []);
  assert.match(uncovered(['new/package-lock.json'], jobs)[0], /add new/);
  assert.match(uncovered(['new/Cargo.lock'], jobs)[0], /"rust" job/);
  assert.match(uncovered(['new/go.sum'], jobs)[0], /"go-nested" job/);
  console.log('lock-coverage self-test passed');
}

if (process.argv[2] === '--self-test') selfTest();
else if (process.argv[2] === '--check') {
  const files = execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8' }).split('\0');
  const problems = uncovered(files, parseJobs(readWorkflow('vulnerabilities.yml')));
  for (const problem of problems) console.error(problem);
  if (problems.length) process.exitCode = 1;
  else console.log('every committed dependency graph is scanned');
} else { console.error('usage: node tools/release/lock-coverage.mjs --check | --self-test'); process.exitCode = 2; }
