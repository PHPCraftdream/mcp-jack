import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { ClientUserKey, client } from "mcp-jack";

export async function enrollAndCall(keyFile: string, serverPublicKey: string, inviteCode: string) {
  const seed = randomBytes(32);
  writeFileSync(keyFile, seed, { mode: 0o600, flag: "wx" }); // store the key before enrolling it
  const signer = new ClientUserKey(seed);

  // A profile holds public data only; `loadProfile` and `saveProfile` read and write it as JSON.
  const profile: client.Profile = {
    url: "http://127.0.0.1:8080/mcp", // http only for 127.x.y.z and [::1] or with encryption "required", otherwise https
    aud: "https://svc.example.test",
    serverPublicKey,
  };
  const jack = client.clientFromProfile(profile, signer);
  await jack.enroll(inviteCode, "alice", signer);
  console.log(await jack.whoAmI());

  // MCP tools/call in the legacy era: resolves to `structuredContent`.
  console.log(await jack.callTool("echo", { text: "hi" }));

  // Modern profile (MCP 2026-07-28): `_meta` and mirror headers are added for you.
  const modern = new client.ModernClient(jack, { era: "modern" });
  console.log(await modern.call("tools/call", { name: "echo", arguments: { text: "hi" } }));
}
