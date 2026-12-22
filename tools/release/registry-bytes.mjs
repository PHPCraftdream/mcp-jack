// After upload: download the published package and compare it with the
// certified one. npm serves the uploaded tarball, so bytes must be equal;
// crates.io gets a repackage, so member names and member bytes must be equal.
// node tools/release/registry-bytes.mjs npm|crates <version> <certified-file>
// node tools/release/registry-bytes.mjs --self-test
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { gunzipSync, gzipSync } from 'node:zlib';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

export function tarMembers(archive) {
  const tar = gunzipSync(archive);
  const text = (from, length) => tar.subarray(from, from + length).toString('utf8').split('\0')[0];
  const members = new Map();
  let longName = null;
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0;) {
    const size = Number.parseInt(text(at + 124, 12).trim(), 8);
    if (!Number.isInteger(size) || at + 512 + size > tar.length) throw new Error('malformed tar archive');
    const type = text(at + 156, 1);
    const data = tar.subarray(at + 512, at + 512 + size);
    const prefix = text(at + 257, 6) === 'ustar' ? text(at + 345, 155) : '';
    const name = longName ?? (prefix ? `${prefix}/${text(at, 100)}` : text(at, 100));
    longName = null;
    if (type === 'L') longName = data.toString('utf8').split('\0')[0];
    else if (type === '' || type === '0') {
      if (members.has(name)) throw new Error(`duplicate tar member: ${name}`);
      members.set(name, sha256(data));
    } else if (type !== '5') throw new Error(`unsupported tar member type ${type}: ${name}`);
    at += 512 + Math.ceil(size / 512) * 512;
  }
  if (!members.size) throw new Error('empty tar archive');
  return members;
}

export function difference(registry, certified, published) {
  if (registry === 'npm') return certified.equals(published) ? [] : [`bytes differ: ${sha256(certified)} != ${sha256(published)}`];
  const a = tarMembers(certified);
  const b = tarMembers(published);
  return [...new Set([...a.keys(), ...b.keys()])].filter((name) => a.get(name) !== b.get(name)).map((name) => `member differs: ${name}`);
}

export async function download(registry, version, { get = fetch, attempts = 8, wait = 15000 } = {}) {
  const request = async (url) => {
    for (let attempt = 1; ; attempt += 1) {
      const response = await get(url, { headers: { 'user-agent': 'release-verify' }, signal: AbortSignal.timeout(60000) });
      if (response.ok) return response;
      if (attempt >= attempts) throw new Error(`${url} answered ${response.status}`);
      await new Promise((done) => setTimeout(done, wait));
    }
  };
  const url = registry === 'npm'
    ? (await (await request(`https://registry.npmjs.org/mcp-jack/${version}`)).json()).dist.tarball
    : `https://static.crates.io/crates/mcp-jack/mcp-jack-${version}.crate`;
  if (!url.startsWith('https://')) throw new Error('registry returned a non-HTTPS download URL');
  return Buffer.from(await (await request(url)).arrayBuffer());
}

function tarball(files) {
  const blocks = Object.entries(files).flatMap(([name, body]) => {
    const header = Buffer.alloc(512);
    header.write(name, 0);
    header.write(body.length.toString(8).padStart(11, '0'), 124);
    header.write('0', 156);
    const data = Buffer.alloc(Math.ceil(body.length / 512) * 512);
    data.write(body);
    return [header, data];
  });
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

async function selfTest() {
  const good = tarball({ 'p/a': 'one', 'p/b': 'two' });
  assert.deepEqual(difference('npm', good, Buffer.from(good)), []);
  assert.match(difference('npm', good, tarball({ 'p/a': 'one' }))[0], /bytes differ/);
  assert.deepEqual(difference('crates', good, tarball({ 'p/b': 'two', 'p/a': 'one' })), []);
  assert.deepEqual(difference('crates', good, tarball({ 'p/a': 'one', 'p/b': 'tw0' })), ['member differs: p/b']);
  assert.deepEqual(difference('crates', good, tarball({ 'p/a': 'one' })), ['member differs: p/b']);
  assert.deepEqual(difference('crates', good, tarball({ 'p/a': 'one', 'p/b': 'two', 'p/c': '' })), ['member differs: p/c']);
  const answers = [{ ok: false, status: 404 }, { ok: true, json: async () => ({ dist: { tarball: 'https://x/t' } }) }, { ok: true, arrayBuffer: async () => good }];
  assert.deepEqual(await download('npm', '1.0.0', { get: async () => answers.shift(), wait: 0 }), good);
  await assert.rejects(download('crates', '1.0.0', { get: async () => ({ ok: false, status: 404 }), attempts: 2, wait: 0 }), /answered 404/);
  console.log('registry-bytes self-test passed');
}

const [registry, version, certified] = process.argv.slice(2);
if (registry === '--self-test') await selfTest();
else if (['npm', 'crates'].includes(registry) && /^[0-9A-Za-z.+-]+$/.test(version ?? '') && certified) {
  const problems = difference(registry, readFileSync(certified), await download(registry, version));
  for (const problem of problems) console.error(problem);
  if (problems.length) process.exitCode = 1;
  else console.log(`${registry} serves the certified content of mcp-jack ${version}`);
} else { console.error('usage: node tools/release/registry-bytes.mjs npm|crates <version> <file> | --self-test'); process.exitCode = 2; }
