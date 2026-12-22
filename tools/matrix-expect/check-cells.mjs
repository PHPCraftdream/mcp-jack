// A green matrix is not enough: the cells that ran and the cells that were
// skipped must be exactly the pinned ones (<matrix>.json next to this file).
// node tools/matrix-expect/check-cells.mjs compat|modern|webhook <matrix-log>
// node tools/matrix-expect/check-cells.mjs --self-test
import assert from 'node:assert/strict';
import { appendFileSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const MATRICES = ['compat', 'modern', 'webhook'];
const expected = (matrix) => JSON.parse(readFileSync(fileURLToPath(new URL(`${matrix}.json`, import.meta.url)), 'utf8'));
const expectedCells = (pins) => pins.cells ?? pins.senders.flatMap((s) => pins.receivers.flatMap((r) => pins.scenarios.map((id) => `${s}>${r}/${id}`)));

// [cell id, PASS|FAIL|SKIP] pairs of a driver log.
export function results(matrix, log) {
  const found = [];
  let current = null;
  for (const line of log.split(/\r?\n/)) {
    let match;
    if (matrix === 'webhook') {
      if ((match = /^== pair sender=(\S+) receiver=(\S+) ==$/.exec(line))) current = `${match[1]}>${match[2]}`;
      else if (current && (match = /^(PASS|FAIL|SKIP) ([a-z0-9-]+)(?: \(|$)/.exec(line))) found.push([`${current}/${match[2]}`, match[1]]);
    } else if ((match = /^CELL (.+)$/.exec(line))) current = match[1];
    else if (current && (match = /^RESULT (PASS|FAIL|SKIP)$/.exec(line))) {
      found.push([current, match[1]]);
      current = null;
    }
  }
  return found;
}

export function problems(matrix, log, pins) {
  const found = results(matrix, log);
  const cells = new Set(expectedCells(pins));
  const skips = new Set(pins.skips);
  const seen = new Set();
  const out = [];
  for (const [id, result] of found) {
    if (seen.has(id)) out.push(`cell reported twice: ${id}`);
    seen.add(id);
    if (!cells.has(id)) out.push(`cell is not pinned: ${id}`);
    if (result === 'FAIL') out.push(`cell failed: ${id}`);
    if (result === 'SKIP' && !skips.has(id)) out.push(`new skip: ${id}`);
    if (result === 'PASS' && skips.has(id)) out.push(`pinned skip now passes, remove it from ${matrix}.json: ${id}`);
  }
  for (const id of cells) if (!seen.has(id)) out.push(`cell did not run: ${id}`);
  for (const id of skips) if (!cells.has(id)) out.push(`pinned skip is not a pinned cell: ${id}`);
  if (matrix === 'webhook') {
    const summary = /^INTEROP-SUMMARY matrix=webhook .*\bskipped=(\d+) result=pass$/m.exec(log);
    const count = found.filter(([, result]) => result === 'SKIP').length;
    if (!summary || Number(summary[1]) !== count) out.push(`summary line does not report skipped=${count} with result=pass`);
  }
  return out;
}

function selfTest() {
  const pins = { cells: ['a', 'b'], skips: ['b'] };
  const log = (a, b) => `CELL a\nRESULT ${a}\nINFO x\nCELL b\nRESULT ${b}\n`;
  assert.deepEqual(problems('modern', log('PASS', 'SKIP'), pins), []);
  assert.match(problems('modern', log('SKIP', 'SKIP'), pins)[0], /new skip: a/);
  assert.match(problems('modern', log('FAIL', 'SKIP'), pins)[0], /failed: a/);
  assert.match(problems('modern', log('PASS', 'PASS'), pins)[0], /now passes/);
  assert.match(problems('modern', 'CELL b\nRESULT SKIP\n', pins)[0], /did not run: a/);
  assert.match(problems('modern', `${log('PASS', 'SKIP')}CELL c\nRESULT PASS\n`, pins)[0], /not pinned: c/);
  const web = { senders: ['s'], receivers: ['r'], scenarios: ['x', 'y'], skips: ['s>r/y'] };
  const webLog = (y, n) => `== pair sender=s receiver=r ==\nPASS x\n${y}\nINTEROP-SUMMARY matrix=webhook pairs=1 checks=2 passed=1 failed=0 skipped=${n} result=pass\n`;
  assert.deepEqual(problems('webhook', webLog('SKIP y (gap)', 1), web), []);
  assert.match(problems('webhook', webLog('SKIP y (gap)', 0), web)[0], /skipped=1/);
  assert.match(problems('webhook', webLog('', 0), web)[0], /did not run/);
  for (const matrix of MATRICES) {
    const real = expected(matrix);
    const cells = expectedCells(real);
    assert.equal(new Set(cells).size, cells.length, matrix);
    for (const id of real.skips) assert.ok(cells.includes(id), id);
  }
  // The only allowed webhook exclusion is the TypeScript rebinding check.
  assert.deepEqual(expected('webhook').skips, ['go', 'rust', 'typescript'].map((r) => `typescript>${r}/ssrf-dns-rebinding`));
  assert.deepEqual(expected('webhook').scenarios, JSON.parse(readFileSync(new URL('../../interop/webhook-scenarios.json', import.meta.url), 'utf8')).scenario_order);
  console.log('check-cells self-test passed');
}

const [matrix, file] = process.argv.slice(2);
if (matrix === '--self-test') selfTest();
else if (MATRICES.includes(matrix) && file) {
  const pins = expected(matrix);
  const out = problems(matrix, readFileSync(file, 'utf8'), pins);
  const text = out.length ? out.join('\n') : `${matrix} cells match the pins: ${expectedCells(pins).length} cells, ${pins.skips.length} pinned skips`;
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
  if (out.length) process.exitCode = 1;
} else { console.error('usage: node tools/matrix-expect/check-cells.mjs compat|modern|webhook <log> | --self-test'); process.exitCode = 2; }
