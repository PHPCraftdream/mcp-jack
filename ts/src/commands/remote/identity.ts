/** `enroll`, `whoami` and `key-rotate`: the commands about the caller's own key. */
import { randomBytes } from "node:crypto";
import { encodeBase64URL } from "../../core/encoding.js";
import { enrollProof, rotateProofString } from "../../core/signing.js";
import { TOOL_ENROLL, TOOL_ROTATE_KEY, TOOL_WHOAMI } from "../../server/verify.js";
import { ClientUserKey } from "../../user-key/key.js";
import { loadConnection } from "../files/connection.js";
import { createFiles, readPrivate } from "../files/private.js";
import type { Invocation } from "../grammar.js";
import { CommandError } from "../messages.js";
import type { Json } from "../output.js";
import { call, send, structuredContent, unixNow } from "./call.js";
import { identity, refuseAnswer, text } from "./results.js";

export async function enroll(invocation: Invocation): Promise<void> {
  const name = invocation.text("name");
  const connection = loadConnection(invocation.text("config"));
  const file = readPrivate(invocation.text("invite-file"), 43);
  // The proof and the request carry the same ts.
  const now = unixNow();
  let proof;
  try {
    proof = enrollProof(file.toString("latin1"), connection.aud, connection.signer.kid(), name, now);
  } finally {
    file.fill(0);
  }
  const sent = await send(connection, TOOL_ENROLL, { invite_key: proof.inviteKey, invite_proof: proof.inviteProof, name,
    public_key: encodeBase64URL(connection.signer.publicKey()) }, now);
  // Signed or not: a server refuses an enrollment without a live invite unsigned.
  if (sent.reply.status === 401) throw new CommandError("enroll-401");
  const answer = structuredContent(connection, sent);
  if (text(answer, "kid") !== connection.signer.kid() || text(answer, "name") !== name) refuseAnswer();
}

export async function whoami(invocation: Invocation): Promise<Json> {
  return identity(await call(loadConnection(invocation.text("config")), TOOL_WHOAMI, {}));
}

export async function keyRotate(invocation: Invocation): Promise<Json> {
  const connection = loadConnection(invocation.text("config"));
  const seed = randomBytes(32);
  let next: ClientUserKey;
  try {
    next = new ClientUserKey(seed);
    if (next.kid() === connection.signer.kid() || next.kid() === connection.serverKid) throw new CommandError("config");
    // Stored before the request, so that a lost answer cannot lose the key.
    createFiles([[invocation.text("new-key-file"), seed]]);
  } finally {
    seed.fill(0);
  }
  const now = unixNow();
  const proof = next.sign(Buffer.from(rotateProofString(connection.aud, connection.signer.kid(), next.kid(), now), "utf8"));
  const answer = structuredContent(connection, await send(connection, TOOL_ROTATE_KEY,
    { proof: encodeBase64URL(proof), public_key: encodeBase64URL(next.publicKey()) }, now));
  return text(answer, "kid") === next.kid() ? { kid: next.kid() } : refuseAnswer();
}
