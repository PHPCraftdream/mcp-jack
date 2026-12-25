// Publication gate: every job of the gated workflows succeeded for exactly this
// commit of main. Anything missing, unfinished, skipped, cancelled or failed
// fails the gate. Prints the evidence ledger (also to the step summary).
// Env: GITHUB_REPOSITORY, RC_SHA, GH_TOKEN (actions: read).
// node tools/release/required-checks.mjs [--self-test]
import assert from 'node:assert/strict';
import { appendFileSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { GATED, ROOT, jobNames, parseJobs, readWorkflow } from './workflow-jobs.mjs';

// A pull_request run tests the merge of a PR head, not the commit of main.
const EVENTS = { 'vulnerabilities.yml': ['push', 'schedule', 'workflow_dispatch'] };
const SKIP_PINS = ['compat', 'modern', 'webhook'];

async function pages(get, path, key) {
  const items = [];
  for (let page = 1; ; page += 1) {
    const body = await get(`${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    if (!Array.isArray(body?.[key]) || !Number.isInteger(body.total_count)) throw new Error(`unexpected API answer for ${path}`);
    items.push(...body[key]);
    if (items.length >= body.total_count) return items;
    if (!body[key].length) throw new Error(`incomplete API listing for ${path}`);
  }
}

export async function evaluate({ get, repo, sha, required }) {
  const problems = [];
  const rows = [];
  for (const [file, names] of Object.entries(required)) {
    const events = EVENTS[file] ?? ['push'];
    const all = await pages(get, `repos/${repo}/actions/workflows/${file}/runs?head_sha=${sha}`, 'workflow_runs');
    // Only the newest run counts: a later red recheck overrides an earlier green one.
    const run = all
      .filter((r) => r.head_sha === sha && r.head_branch === 'main' && events.includes(r.event))
      .sort((a, b) => b.run_number - a.run_number)[0];
    if (!run) {
      problems.push(`${file}: no ${events.join('/')} run on main for this commit`);
      rows.push({ file, conclusion: 'missing' });
      continue;
    }
    const conclusion = run.status === 'completed' ? run.conclusion : run.status;
    const jobs = await pages(get, `repos/${repo}/actions/runs/${run.id}/jobs?filter=latest`, 'jobs');
    const state = (job) => (job.status === 'completed' ? job.conclusion : job.status);
    let ok = 0;
    for (const name of names) {
      const found = jobs.filter((job) => job.name === name);
      if (!found.length) problems.push(`${file}: job "${name}" did not run`);
      else if (found.every((job) => state(job) === 'success')) ok += 1;
    }
    for (const job of jobs) if (state(job) !== 'success') problems.push(`${file}: job "${job.name}" is ${state(job)}`);
    if (conclusion !== 'success') problems.push(`${file}: run ${run.id} is ${conclusion}`);
    rows.push({ file, id: run.id, attempt: run.run_attempt, event: run.event, conclusion, jobs: `${ok}/${names.length}`, url: run.html_url });
  }
  return { problems, rows };
}

export function ledger({ sha, rows, problems, skips }) {
  return [
    `### Check ledger for ${sha}`,
    '',
    '| Workflow | Run | Attempt | Event | Conclusion | Required jobs green |',
    '| --- | --- | --- | --- | --- | --- |',
    ...rows.map((r) => `| ${r.file} | ${r.url ? `[${r.id}](${r.url})` : '-'} | ${r.attempt ?? '-'} | ${r.event ?? '-'} | ${r.conclusion} | ${r.jobs ?? '-'} |`),
    '',
    'Skips the matrix guards allow (any other skip fails the job):',
    '',
    ...skips.map((s) => `- ${s}`),
    '',
    problems.length ? `REFUSED: ${problems.length} problem(s)` : 'All required checks succeeded.',
    ...problems.map((p) => `- ${p}`),
  ].join('\n');
}

const pinnedSkips = () => SKIP_PINS.flatMap((name) =>
  JSON.parse(readFileSync(join(ROOT, 'tools', 'matrix-expect', `${name}.json`), 'utf8')).skips.map((id) => `${name}: ${id}`));

async function selfTest() {
  const sha = 'a'.repeat(40);
  const required = { 'ci.yml': ['one', 'two'], 'vulnerabilities.yml': ['scan'] };
  const run = (id, extra = {}) => ({ id, run_number: id, run_attempt: 1, head_sha: sha, head_branch: 'main', event: 'push', status: 'completed', conclusion: 'success', ...extra });
  const job = (name, extra = {}) => ({ name, status: 'completed', conclusion: 'success', ...extra });
  const check = async (runs, jobs) => (await evaluate({
    repo: 'o/r', sha, required,
    get: async (path) => {
      const workflow = /workflows\/([^/]+)\/runs/.exec(path)?.[1];
      if (workflow) return { total_count: (runs[workflow] ?? []).length, workflow_runs: runs[workflow] ?? [] };
      const list = jobs[/runs\/(\d+)\/jobs/.exec(path)[1]] ?? [];
      return { total_count: list.length, jobs: list };
    },
  })).problems;
  const good = () => ({
    runs: { 'ci.yml': [run(1)], 'vulnerabilities.yml': [run(2, { event: 'schedule' })] },
    jobs: { 1: [job('one'), job('two')], 2: [job('scan')] },
  });
  const fails = async (change, pattern) => {
    const data = good();
    change(data);
    const problems = await check(data.runs, data.jobs);
    assert.ok(problems.some((p) => pattern.test(p)), `${pattern}: ${problems.join('; ')}`);
  };
  assert.deepEqual(await check(good().runs, good().jobs), []);
  await fails((d) => delete d.runs['ci.yml'], /no push run/);
  await fails((d) => { d.runs['ci.yml'][0].event = 'pull_request'; }, /no push run/);
  await fails((d) => { d.runs['ci.yml'][0].head_branch = 'topic'; }, /no push run/);
  await fails((d) => { d.runs['ci.yml'][0].head_sha = 'b'.repeat(40); }, /no push run/);
  await fails((d) => { d.runs['ci.yml'][0].status = 'in_progress'; }, /is in_progress/);
  for (const conclusion of ['skipped', 'cancelled', 'failure']) {
    await fails((d) => { d.jobs[1][1].conclusion = conclusion; }, new RegExp(`"two" is ${conclusion}`));
    await fails((d) => { d.runs['ci.yml'][0].conclusion = conclusion; }, new RegExp(`run 1 is ${conclusion}`));
  }
  await fails((d) => { d.jobs[1].pop(); }, /"two" did not run/);
  await fails((d) => { d.runs['vulnerabilities.yml'].push(run(3, { event: 'schedule', conclusion: 'failure' })); }, /run 3 is failure/);
  await assert.rejects(evaluate({ get: async () => ({ message: 'no' }), repo: 'o/r', sha, required }), /unexpected API answer/);

  // Publishing credentials must stay behind the gate.
  const jobs = parseJobs(readWorkflow('publish.yml'));
  const publishing = jobs.filter((j) => j.idToken);
  assert.ok(publishing.length, 'publish.yml has publishing jobs');
  for (const j of publishing) assert.ok(j.needs.includes('gate'), `${j.id} does not need the gate`);
  assert.match(readWorkflow('publish.yml'), /run: node tools\/release\/required-checks\.mjs\n/);
  // Without ./ npm reads "dir/file" as a GitHub repository.
  assert.match(readWorkflow('publish.yml'), /run: npm publish "\.\/rc\/mcp-jack-\$VERSION\.tgz" --provenance\n/);
  for (const file of GATED) assert.match(readWorkflow(file), /push:\n\s+branches: \[main\]/, `${file} runs on pushes to main`);
  assert.ok(pinnedSkips().length);
  console.log('required-checks self-test passed');
}

async function main() {
  const { GITHUB_REPOSITORY: repo, RC_SHA: sha, GH_TOKEN: token, GITHUB_API_URL: api = 'https://api.github.com' } = process.env;
  if (!repo || !token || !/^[0-9a-f]{40}$/.test(sha ?? '')) throw new Error('GITHUB_REPOSITORY, GH_TOKEN and a full RC_SHA are required');
  const get = async (path) => {
    const response = await fetch(`${api}/${path}`, {
      headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'user-agent': 'release-gate' },
      signal: AbortSignal.timeout(30000),
    });
    if (!response.ok) throw new Error(`GitHub API ${response.status} for ${path}`);
    return response.json();
  };
  const required = Object.fromEntries(GATED.map((file) => [file, jobNames(file)]));
  const result = await evaluate({ get, repo, sha, required });
  const text = ledger({ sha, ...result, skips: pinnedSkips() });
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
  if (result.problems.length) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await (process.argv[2] === '--self-test' ? selfTest() : main());
}
