// Writes (default) or checks (--check) the enc1 vectors.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildVectors } from "./vectors.mjs";

const path = fileURLToPath(new URL("../../fixtures/candidate/session-encryption-vectors.json", import.meta.url));
const text = `${JSON.stringify(buildVectors(), null, 2)}\n`;
if (process.argv.includes("--check")) {
  if (readFileSync(path, "utf8") !== text) {
    console.error("session-encryption-vectors.json is stale: run node spec/tools/enc1/gen.mjs");
    process.exit(1);
  }
  console.log("enc1 vectors are up to date");
} else {
  writeFileSync(path, text);
  console.log("wrote session-encryption-vectors.json");
}
