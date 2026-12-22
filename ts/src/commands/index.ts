/**
 * Management commands (`mcp-jack/commands`, spec/07-commands.md): one call that runs a command for a
 * host program. It never exits the process, reads stdin or the environment, or rejects.
 */
import { COMMANDS, commandsFor, parseArguments } from "./grammar.js";
import type { CommandGroup, Invocation } from "./grammar.js";
import { CommandError, diagnostic, helpText } from "./messages.js";
import { compactJson } from "./output.js";
import type { Json } from "./output.js";
import { bootstrap, keygen } from "./local/keys.js";
import { nonceInitialize, nonceInspect, nonceReconcile } from "./local/nonce.js";
import { serverKeyAnnounce, serverKeyInitialize, serverKeyStatus } from "./local/server-key.js";
import { inviteCreate, inviteList, inviteRevoke, userCreate, userGet, userList, userRevoke, userSetAdmin } from "./remote/admin.js";
import { enroll, keyRotate, whoami } from "./remote/identity.js";

export type { CommandGroup } from "./grammar.js";

/** An output of the host; `write` is called once and nothing is awaited. */
export interface CommandStream {
  write(text: string): unknown;
}

export interface CommandOptions {
  /** 1-64 characters of printable ASCII without surrounding spaces; absent or empty means `jack`. */
  readonly program?: string;
  /** Groups of commands to offer; absent or empty means all. Any other value fails every call with `usage`. */
  readonly groups?: readonly CommandGroup[];
  readonly stdout: CommandStream;
  readonly stderr: CommandStream;
}

/** The command names in contract order, for collision checks of a host. */
export const commandNames: readonly string[] = Object.freeze(COMMANDS.map((command) => command.name));

/** The command names of a choice of groups, in contract order; empty for an invalid choice. */
export function commandNamesFor(groups?: readonly CommandGroup[]): readonly string[] {
  return Object.freeze((commandsFor(groups) ?? []).map((command) => command.name));
}

const LABEL = /^[!-~]([ -~]{0,62}[!-~])?$/;

type Handler = (call: Invocation) => Json | void | Promise<Json | void>;

const HANDLERS: ReadonlyMap<string, Handler> = new Map<string, Handler>([
  ["keygen", keygen],
  ["bootstrap", bootstrap],
  ["enroll", enroll],
  ["whoami", whoami],
  ["key-rotate", keyRotate],
  ["user-list", userList],
  ["user-get", userGet],
  ["user-create", userCreate],
  ["user-set-admin", userSetAdmin],
  ["user-revoke", userRevoke],
  ["invite-create", inviteCreate],
  ["invite-list", inviteList],
  ["invite-list-used", inviteList],
  ["invite-revoke", inviteRevoke],
  ["nonce-init-unused", nonceInitialize],
  ["nonce-inspect", nonceInspect],
  ["nonce-reconcile-terminal", nonceReconcile],
  ["server-key-init-unused", serverKeyInitialize],
  ["server-key-status", serverKeyStatus],
  ["server-key-announce", serverKeyAnnounce],
]);

/** Runs one command; `args` follow the host's program name and prefix. Resolves to the exit status 0 or 1. */
export async function runCommand(args: readonly string[], options: CommandOptions): Promise<number> {
  let program = "jack";
  try {
    const label = options.program === undefined || options.program === "" ? "jack" : options.program;
    if (typeof label !== "string" || !LABEL.test(label)) throw new CommandError("usage");
    program = label;
    const commands = commandsFor(options.groups);
    if (commands === undefined) throw new CommandError("usage");
    if (Array.isArray(args) && args.length === 1 && (args[0] === "help" || args[0] === "--help")) {
      options.stdout.write(helpText(program, commands));
      return 0;
    }
    const call = parseArguments(args, commands);
    const result = await (HANDLERS.get(call.command) as Handler)(call);
    if (result !== undefined) options.stdout.write(compactJson(result) + "\n");
    return 0;
  } catch (error) {
    try {
      options.stderr.write(`${program}: ${diagnostic(error)}\n`);
    } catch {
      // The status alone reports the failure.
    }
    return 1;
  }
}
