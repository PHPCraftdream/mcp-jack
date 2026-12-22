/** The handler of every command; the record type refuses a missing or unknown name. */
import type { CommandName, Invocation } from "./grammar.js";
import type { Json } from "./output.js";
import { bootstrap, keygen } from "./local/keys.js";
import { nonceInitialize, nonceInspect, nonceReconcile } from "./local/nonce.js";
import { serverKeyAnnounce, serverKeyInitialize, serverKeyStatus } from "./local/server-key.js";
import { inviteCreate, inviteList, inviteRevoke, userCreate, userGet, userList, userRevoke, userSetAdmin } from "./remote/admin.js";
import { enroll, keyRotate, whoami } from "./remote/identity.js";

type Handler = (call: Invocation) => Json | void | Promise<Json | void>;

export const HANDLERS: Readonly<Record<CommandName, Handler>> = {
  "keygen": keygen,
  "bootstrap": bootstrap,
  "enroll": enroll,
  "whoami": whoami,
  "key-rotate": keyRotate,
  "user-list": userList,
  "user-get": userGet,
  "user-create": userCreate,
  "user-set-admin": userSetAdmin,
  "user-revoke": userRevoke,
  "invite-create": inviteCreate,
  "invite-list": inviteList,
  "invite-list-used": inviteList,
  "invite-revoke": inviteRevoke,
  "nonce-init-unused": nonceInitialize,
  "nonce-inspect": nonceInspect,
  "nonce-reconcile-terminal": nonceReconcile,
  "server-key-init-unused": serverKeyInitialize,
  "server-key-status": serverKeyStatus,
  "server-key-announce": serverKeyAnnounce,
};
