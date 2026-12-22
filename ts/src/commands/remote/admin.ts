/** `user-*` and `invite-*`. */
import { closeSync } from "node:fs";
import { encodeBase64URL } from "../../core/encoding.js";
import { inviteIdOf } from "../../core/signing.js";
import { TOOL_ADMIN_INVITE_CREATE, TOOL_ADMIN_INVITE_LIST, TOOL_ADMIN_INVITE_REVOKE, TOOL_ADMIN_USER_CREATE, TOOL_ADMIN_USER_GET,
  TOOL_ADMIN_USER_LIST, TOOL_ADMIN_USER_REVOKE, TOOL_ADMIN_USER_SET_ADMIN } from "../../server/verify.js";
import { importServerUserKeyPublicEnvelope } from "../../user-key/transfer.js";
import { loadConnection } from "../files/connection.js";
import { readPrivate, reserveFiles, writeReserved } from "../files/private.js";
import type { Reservation } from "../files/private.js";
import type { Invocation } from "../grammar.js";
import type { Json } from "../output.js";
import { call } from "./call.js";
import { flag, integer, invite, list, refuseAnswer, text, usedInvite, user } from "./results.js";

export async function userList(invocation: Invocation): Promise<Json> {
  return list(await call(loadConnection(invocation.text("config")), TOOL_ADMIN_USER_LIST, {}), "users", user);
}

export async function userGet(invocation: Invocation): Promise<Json> {
  const kid = invocation.text("kid");
  const entry = user(await call(loadConnection(invocation.text("config")), TOOL_ADMIN_USER_GET, { kid }));
  return entry["kid"] === kid ? entry : refuseAnswer();
}

export async function userCreate(invocation: Invocation): Promise<Json> {
  const identity = importServerUserKeyPublicEnvelope(readPrivate(invocation.text("public"), 4096));
  const connection = loadConnection(invocation.text("config"));
  const args: { [name: string]: Json } = { admin: invocation.text("admin") === "true", name: invocation.text("name"),
    public_key: encodeBase64URL(identity.publicKey()) };
  const notBefore = invocation.integer("not-before");
  const notAfter = invocation.integer("not-after");
  if (notBefore !== undefined) args["not_before"] = notBefore;
  if (notAfter !== undefined) args["not_after"] = notAfter;
  const kid = text(await call(connection, TOOL_ADMIN_USER_CREATE, args), "kid");
  return kid === identity.kid() ? { kid } : refuseAnswer();
}

export async function userSetAdmin(invocation: Invocation): Promise<Json> {
  const kid = invocation.text("kid");
  const admin = invocation.text("admin") === "true";
  const answer = await call(loadConnection(invocation.text("config")), TOOL_ADMIN_USER_SET_ADMIN, { admin, kid });
  return text(answer, "kid") === kid && flag(answer, "admin") === admin ? { kid, admin } : refuseAnswer();
}

export async function userRevoke(invocation: Invocation): Promise<Json> {
  const kid = invocation.text("kid");
  const answer = await call(loadConnection(invocation.text("config")), TOOL_ADMIN_USER_REVOKE, { kid });
  return text(answer, "kid") === kid ? { kid } : refuseAnswer();
}

export async function inviteCreate(invocation: Invocation): Promise<Json> {
  const connection = loadConnection(invocation.text("config"));
  const args: { [name: string]: Json } = { admin: invocation.text("admin") === "true",
    ttl_seconds: invocation.integer("ttl-seconds") ?? 3600 };
  const keyTtl = invocation.integer("key-ttl-seconds");
  if (keyTtl !== undefined) args["key_ttl_seconds"] = keyTtl;
  // The empty reservation stays when the call fails: the result is then unknown.
  const [file] = reserveFiles([invocation.text("invite-file")]) as [Reservation];
  let written = false;
  try {
    const answer = await call(connection, TOOL_ADMIN_INVITE_CREATE, args);
    const inviteId = text(answer, "invite_id");
    const expiresAt = integer(answer, "expires_at");
    const code = text(answer, "code");
    let expected: string;
    try {
      expected = inviteIdOf(code);
    } catch {
      return refuseAnswer();
    }
    if (expected !== inviteId || expiresAt <= 0n) refuseAnswer();
    const bytes = Buffer.from(code, "ascii");
    written = true;
    try {
      writeReserved(file, bytes);
    } finally {
      bytes.fill(0);
    }
    return { invite_id: inviteId, expires_at: expiresAt };
  } finally {
    if (!written) closeSync(file.fd);
  }
}

export async function inviteList(invocation: Invocation): Promise<Json> {
  const answer = await call(loadConnection(invocation.text("config")), TOOL_ADMIN_INVITE_LIST, {});
  const live = list(answer, "invites", invite);
  const used = list(answer, "used_invites", usedInvite);
  return invocation.command === "invite-list-used" ? used : live;
}

export async function inviteRevoke(invocation: Invocation): Promise<Json> {
  const inviteId = invocation.text("invite-id");
  const answer = await call(loadConnection(invocation.text("config")), TOOL_ADMIN_INVITE_REVOKE, { invite_id: inviteId });
  return text(answer, "invite_id") === inviteId ? { invite_id: inviteId } : refuseAnswer();
}
