// What the Go module archive must hold: exactly the inventory under module/,
// byte-equal to the tree. node tools/consumer/go-archive.mjs --self-test
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Relative path -> bytes of every file under root; other kinds are refused.
export async function readTree(root, relative = '') {
  const files = new Map();
  for (const entry of await readdir(path.join(root, relative), { withFileTypes: true })) {
    const name = relative ? `${relative}/${entry.name}` : entry.name;
    if (entry.isDirectory()) for (const item of await readTree(root, name)) files.set(...item);
    else if (entry.isFile()) files.set(name, await readFile(path.join(root, name)));
    else throw new Error(`module archive holds a non-regular file: ${name}`);
  }
  return files;
}

export async function readRepo(root, names) {
  return new Map(await Promise.all(names.map(async (name) => [name, await readFile(path.join(root, name))])));
}

export function archiveProblems(inventory, extracted, repo) {
  const expected = new Set(inventory.map((name) => `module/${name}`));
  return [
    ...[...extracted.keys()].filter((name) => !expected.has(name)).map((name) => `unexpected file ${name}`),
    ...inventory.filter((name) => !extracted.has(`module/${name}`)).map((name) => `missing file ${name}`),
    ...inventory.filter((name) => extracted.has(`module/${name}`) && !extracted.get(`module/${name}`).equals(repo.get(name)))
      .map((name) => `bytes differ from the tree: ${name}`),
  ];
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url) && process.argv[2] === '--self-test') {
  const repo = new Map([['a.go', Buffer.from('a')], ['b.go', Buffer.from('b')]]);
  const names = [...repo.keys()];
  const good = () => new Map(names.map((name) => [`module/${name}`, repo.get(name)]));
  assert.deepEqual(archiveProblems(names, good(), repo), []);
  assert.match(archiveProblems(names, good().set('module/c.go', Buffer.from('c')), repo)[0], /unexpected file/);
  assert.match(archiveProblems(names, good().set('module/a.go', Buffer.from('x')), repo)[0], /bytes differ/);
  const short = good();
  short.delete('module/b.go');
  assert.match(archiveProblems(names, short, repo)[0], /missing file b\.go/);
  const self = await readTree(path.dirname(fileURLToPath(import.meta.url)), 'go');
  assert.ok(self.has('go/main.go'));
  console.log('go-archive self-test passed');
}
