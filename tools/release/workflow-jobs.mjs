// Job names of a workflow file, matrix legs expanded as GitHub shows them.
// Reads only the YAML shapes these workflows use and throws on anything else.
// node tools/release/workflow-jobs.mjs --self-test
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const WORKFLOWS = join(ROOT, '.github', 'workflows');
// Workflows that must have succeeded for a commit before it may be published.
export const GATED = ['ci.yml', 'coverage.yml', 'fuzz.yml', 'license.yml', 'vulnerabilities.yml'];

export const readWorkflow = (file) => readFileSync(join(WORKFLOWS, file), 'utf8');
export const workflowFiles = () => readdirSync(WORKFLOWS).filter((name) => /\.ya?ml$/.test(name)).sort();

const scalar = (text) => text.trim().replace(/^(['"])(.*)\1$/, '$2');
const inlineList = (text) => {
  const match = /^\[(.*)\]$/.exec(text.trim());
  if (!match) throw new Error(`unsupported matrix value: ${text}`);
  return match[1].split(',').map(scalar);
};

function matrixLegs(id, body) {
  const start = body.findIndex((line) => /^ {6}matrix:\s*$/.test(line));
  if (start === -1) {
    if (body.some((line) => /^ {6}matrix:/.test(line))) throw new Error(`${id}: unsupported matrix`);
    return { legs: [{}], matrix: {} };
  }
  const axes = {};
  const include = [];
  let inInclude = false;
  for (const line of body.slice(start + 1)) {
    if (/^\s*(#.*)?$/.test(line)) continue;
    if (!/^ {8}/.test(line)) break;
    let match;
    if (/^ {8}include:\s*$/.test(line)) inInclude = true;
    else if ((match = /^ {8}([\w-]+):(.*)$/.exec(line))) {
      if (match[1] === 'exclude' || match[1] === 'include') throw new Error(`${id}: unsupported matrix ${match[1]}`);
      axes[match[1]] = inlineList(match[2]);
      inInclude = false;
    } else if (inInclude && (match = /^ {10}- ([\w-]+):(.*)$/.exec(line))) include.push({ [match[1]]: scalar(match[2]) });
    else if (inInclude && include.length && (match = /^ {12}([\w-]+):(.*)$/.exec(line))) include.at(-1)[match[1]] = scalar(match[2]);
    else throw new Error(`${id}: unsupported matrix line: ${line.trim()}`);
  }
  const keys = Object.keys(axes);
  if (keys.length && include.length) throw new Error(`${id}: matrix axes with include are unsupported`);
  if (!keys.length && !include.length) throw new Error(`${id}: empty matrix`);
  let legs = keys.length ? [{}] : include;
  for (const key of keys) legs = legs.flatMap((leg) => axes[key].map((value) => ({ ...leg, [key]: value })));
  return { legs, matrix: axes };
}

export function parseJobs(text) {
  const lines = text.split(/\r?\n/);
  const start = lines.indexOf('jobs:');
  if (start === -1) throw new Error('workflow has no jobs');
  const blocks = [];
  for (const line of lines.slice(start + 1)) {
    const head = /^ {2}([\w-]+):\s*$/.exec(line);
    if (head) blocks.push({ id: head[1], body: [] });
    else if (/^\S/.test(line) && !line.startsWith('#')) break;
    else if (blocks.length) blocks.at(-1).body.push(line);
    else if (!/^\s*(#.*)?$/.test(line)) throw new Error(`unsupported line before the first job: ${line.trim()}`);
  }
  if (!blocks.length) throw new Error('workflow has no jobs');
  return blocks.map(({ id, body }) => {
    const value = (key) => body.map((line) => new RegExp(`^ {4}${key}:\\s+(.*)$`).exec(line)?.[1]).find(Boolean);
    if (value('uses')) throw new Error(`${id}: reusable workflow jobs are unsupported`);
    const template = scalar(value('name') ?? id);
    const { legs, matrix } = matrixLegs(id, body);
    const names = legs.map((leg) => {
      const used = new Set();
      const name = template.replace(/\$\{\{\s*matrix\.([\w-]+)\s*\}\}/g, (_, key) => {
        if (!(key in leg)) throw new Error(`${id}: unknown matrix key ${key}`);
        used.add(key);
        return leg[key];
      });
      if (name.includes('${{')) throw new Error(`${id}: unsupported expression in name`);
      if (Object.keys(matrix).some((key) => !used.has(key)) || (legs.length > 1 && !used.size)) {
        throw new Error(`${id}: name does not tell the matrix legs apart`);
      }
      return name;
    });
    const needs = value('needs');
    return {
      id,
      names,
      matrix,
      needs: needs ? (needs.startsWith('[') ? inlineList(needs) : [scalar(needs)]) : [],
      idToken: body.some((line) => /^\s+id-token:\s*write\b/.test(line)),
    };
  });
}

export const jobNames = (file) => parseJobs(readWorkflow(file)).flatMap((job) => job.names);

function selfTest() {
  const sample = [
    'name: x', 'jobs:', '  # comment', '  one:', '    runs-on: x',
    '  two:', '    name: t (${{ matrix.os }}, ${{ matrix.n }})', '    needs: [one]',
    '    strategy:', '      matrix:', '        os: [a, b]', "        n: [20]", '    steps:', '      - run: |', '          x:',
    '  three:', '    name: s (${{ matrix.scan }})', '    strategy:', '      matrix:', '        include:',
    '          - scan: m', '            arguments: -a', '          - scan: p', '            arguments: -b',
    '    permissions:', '      id-token: write', '',
  ].join('\n');
  const jobs = parseJobs(sample);
  assert.deepEqual(jobs.flatMap((job) => job.names), ['one', 't (a, 20)', 't (b, 20)', 's (m)', 's (p)']);
  assert.deepEqual(jobs[1].needs, ['one']);
  assert.equal(jobs[2].idToken, true);
  const bad = (body) => () => parseJobs(`jobs:\n  j:\n${body}\n`);
  assert.throws(bad('    uses: ./x.yml'), /reusable/);
  assert.throws(bad('    strategy:\n      matrix:\n        exclude:\n          - a: b'), /unsupported matrix/);
  assert.throws(bad('    strategy:\n      matrix:\n        os: [a, b]'), /tell the matrix legs apart/);
  assert.throws(bad('    strategy:\n      matrix: ${{ fromJSON(x) }}'), /unsupported matrix/);
  assert.throws(bad('    name: ${{ github.sha }}'), /unsupported expression/);
  for (const file of workflowFiles()) assert.ok(jobNames(file).length, file);
  console.log('workflow-jobs self-test passed');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv[2] !== '--self-test') { console.error('usage: node tools/release/workflow-jobs.mjs --self-test'); process.exit(2); }
  selfTest();
}
