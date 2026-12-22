/** `keygen` and `bootstrap`. */
import { randomBytes } from "node:crypto";
import { unlinkSync } from "node:fs";
import { encodeBase64URL } from "../../core/encoding.js";
import { bootstrapAdmin } from "../../server/native.js";
import { MemoryState, serializeInviteRecord } from "../../server/registry/state.js";
import { ClientUserKey } from "../../user-key/key.js";
import { exportUserKeyPublicEnvelope } from "../../user-key/transfer.js";
import { checkParent, createFiles } from "../files/private.js";
import type { Invocation } from "../grammar.js";

export function keygen(invocation: Invocation): void {
  const seed = randomBytes(32);
  try {
    const key = new ClientUserKey(seed);
    const publicFile = invocation.role === "user"
      ? exportUserKeyPublicEnvelope(key)
      : Buffer.from(JSON.stringify({ server_public_key: encodeBase64URL(key.publicKey()), server_kid: key.kid() }), "utf8");
    createFiles([[invocation.text("public"), publicFile], [invocation.text("secret"), seed]]);
  } finally {
    seed.fill(0);
  }
}

export function bootstrap(invocation: Invocation): void {
  const statePath = invocation.text("state");
  const invitePath = invocation.text("invite-file");
  checkParent(statePath);
  checkParent(invitePath);
  const lock = `${statePath}.owner`;
  createFiles([[lock, Buffer.from("jack owner\n", "ascii")]]);
  try {
    const state = new MemoryState();
    const code = Buffer.from(bootstrapAdmin(state, Math.floor(Date.now() / 1000), 900), "ascii");
    try {
      const document = JSON.stringify({ version: 1, keys: [], invites: state.view().invites.map(serializeInviteRecord) });
      createFiles([[statePath, Buffer.from(document, "utf8")], [invitePath, code]]);
    } finally {
      code.fill(0);
    }
  } finally {
    try {
      unlinkSync(lock);
    } catch {
      // The files are complete; a left marker only refuses another bootstrap.
    }
  }
}
