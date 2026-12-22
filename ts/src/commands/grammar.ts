/** Argument grammar of spec/07-commands.md sections 2 and 3. */
import { decodeBase64URLFixed } from "../core/encoding.js";
import { validName } from "../core/syntax.js";
import { pathAllowed, wellFormed } from "./files/paths.js";
import { CommandError } from "./messages.js";

export type Kind = "path" | "text" | "name" | "boolean" | "integer" | "id";

export interface OptionSpec {
  readonly name: string;
  readonly kind: Kind;
  readonly required: boolean;
  readonly min?: number;
  readonly max?: number;
}

export interface CommandSpec {
  readonly name: string;
  readonly roles?: readonly string[];
  readonly options: readonly OptionSpec[];
}

const req = (name: string, kind: Kind): OptionSpec => ({ name, kind, required: true });
const opt = (name: string, min: number, max: number): OptionSpec => ({ name, kind: "integer", required: false, min, max });
const config = req("config", "path");
const MAX_TIME = 999999999999;

export const COMMANDS: readonly CommandSpec[] = [
  { name: "keygen", roles: ["server", "user"], options: [req("secret", "path"), req("public", "path")] },
  { name: "bootstrap", options: [req("state", "path"), req("invite-file", "path")] },
  { name: "enroll", options: [config, req("invite-file", "path"), req("name", "name")] },
  { name: "whoami", options: [config] },
  { name: "key-rotate", options: [config, req("new-key-file", "path")] },
  { name: "user-list", options: [config] },
  { name: "user-get", options: [config, req("kid", "id")] },
  { name: "user-create", options: [config, req("public", "path"), req("name", "name"), req("admin", "boolean"),
    opt("not-before", 0, MAX_TIME), opt("not-after", 0, MAX_TIME)] },
  { name: "user-set-admin", options: [config, req("kid", "id"), req("admin", "boolean")] },
  { name: "user-revoke", options: [config, req("kid", "id")] },
  { name: "invite-create", options: [config, req("invite-file", "path"), req("admin", "boolean"),
    opt("ttl-seconds", 1, 604800), opt("key-ttl-seconds", 1, 31536000)] },
  { name: "invite-list", options: [config] },
  { name: "invite-list-used", options: [config] },
  { name: "invite-revoke", options: [config, req("invite-id", "id")] },
  { name: "nonce-init-unused", options: [config, req("confirm-unused-deployment", "text")] },
  { name: "nonce-inspect", options: [config] },
  { name: "nonce-reconcile-terminal", options: [config, req("expected-hash", "id"), req("receipt-file", "path"),
    req("confirm-no-redelivery", "text")] },
  { name: "server-key-init-unused", options: [config, req("confirm-unused-endpoint", "text"), req("confirm-unused-aud", "text")] },
  { name: "server-key-status", options: [config] },
  { name: "server-key-announce", options: [config, req("reference", "text"), req("kid", "id")] },
];

export interface Invocation {
  readonly command: string;
  readonly role: string;
  /** Value of a required option. */
  text(name: string): string;
  /** Value of an optional integer option. */
  integer(name: string): number | undefined;
}

function refuse(): never {
  throw new CommandError("usage");
}

function accepts(spec: OptionSpec, value: string): boolean {
  if (value === "" || !wellFormed(value)) return false;
  switch (spec.kind) {
    case "path":
      return pathAllowed(value);
    case "name":
      return validName(value);
    case "boolean":
      return value === "true" || value === "false";
    case "integer":
      return value.length <= 16 && /^(0|[1-9][0-9]*)$/.test(value) &&
        Number(value) >= (spec.min ?? 0) && Number(value) <= (spec.max ?? Number.MAX_SAFE_INTEGER);
    case "id":
      try {
        decodeBase64URLFixed(value, 32);
        return true;
      } catch {
        return false;
      }
    default:
      return true;
  }
}

export function parseArguments(args: readonly string[]): Invocation {
  if (!Array.isArray(args) || !args.every((arg) => typeof arg === "string")) refuse();
  const command = COMMANDS.find((entry) => entry.name === args[0]) ?? refuse();
  let index = 1;
  let role = "";
  if (command.roles !== undefined) {
    role = args[index++] ?? refuse();
    if (!command.roles.includes(role)) refuse();
  }
  const values = new Map<string, string>();
  for (; index < args.length; index += 2) {
    const argument = args[index] as string;
    const spec = command.options.find((option) => argument === `--${option.name}`) ?? refuse();
    const value = args[index + 1] ?? refuse();
    if (values.has(spec.name) || !accepts(spec, value)) refuse();
    values.set(spec.name, value);
  }
  if (command.options.some((option) => option.required && !values.has(option.name))) refuse();
  const before = values.get("not-before");
  const after = values.get("not-after");
  if (before !== undefined && after !== undefined && Number(before) >= Number(after)) refuse();
  return {
    command: command.name,
    role,
    text: (name) => values.get(name) ?? refuse(),
    integer: (name) => {
      const value = values.get(name);
      return value === undefined ? undefined : Number(value);
    },
  };
}
