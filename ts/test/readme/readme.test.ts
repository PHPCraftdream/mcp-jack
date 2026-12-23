import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

test("README TypeScript blocks are the type-checked example files", async () => {
  // Runs compiled from dist-test/test/readme.
  const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");
  const text = async (path: string) => (await readFile(join(root, path), "utf8")).replaceAll("\r\n", "\n");
  const blocks = [...(await text("README.md")).matchAll(/^```ts\n(.*?)^```$/gms)].map((match) => match[1]);
  const names = ["server", "client", "streams", "webhooks", "commands"];
  assert.deepEqual(blocks, await Promise.all(names.map((name) => text(`test/readme/${name}.ts`))));
});
