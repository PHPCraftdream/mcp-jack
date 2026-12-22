/** Diagnostics and help text of spec/07-commands.md sections 2 and 8. */

export type Failure = "usage" | "config" | "protocol" | "remote" | "status" | "enroll-401" | "cancelled";

export const MESSAGES: Readonly<Record<Failure, string>> = {
  usage: "invalid command or options; see help",
  config: "invalid configuration or private storage",
  protocol: "unsupported or invalid protocol message",
  remote: "remote call failed; no retry performed",
  status: "authenticated HTTP {status}; no retry performed",
  "enroll-401": "enroll rejected with HTTP 401; the invite may be invalid, expired or already used, or the key unknown",
  cancelled: "operation cancelled or deadline exceeded",
};

/** A failure with its diagnostic id; every other thrown value is reported as `config`. */
export class CommandError extends Error {
  constructor(readonly failure: Failure, readonly status = 0) {
    super(failure);
    this.name = "CommandError";
  }
}

export function diagnostic(error: unknown): string {
  if (!(error instanceof CommandError)) return MESSAGES.config;
  return MESSAGES[error.failure].replace("{status}", String(error.status));
}

export const HELP: readonly string[] = [
  "{program} keygen server|user --secret FILE --public FILE",
  "{program} bootstrap --state FILE --invite-file FILE",
  "{program} enroll --config FILE --invite-file FILE --name NAME",
  "{program} whoami --config FILE",
  "{program} key-rotate --config FILE --new-key-file FILE",
  "{program} user-list --config FILE",
  "{program} user-get --config FILE --kid KID",
  "{program} user-create --config FILE --public FILE --name NAME --admin true|false [--not-before TIME] [--not-after TIME]",
  "{program} user-set-admin --config FILE --kid KID --admin true|false",
  "{program} user-revoke --config FILE --kid KID",
  "{program} invite-create --config FILE --invite-file FILE --admin true|false [--ttl-seconds N] [--key-ttl-seconds N]",
  "{program} invite-list --config FILE",
  "{program} invite-list-used --config FILE",
  "{program} invite-revoke --config FILE --invite-id INVITE_ID",
  "{program} nonce-init-unused --config FILE --confirm-unused-deployment DEPLOYMENT_ID",
  "{program} nonce-inspect --config FILE",
  "{program} nonce-reconcile-terminal --config FILE --expected-hash HASH --receipt-file FILE --confirm-no-redelivery INTENT_ID",
  "{program} server-key-init-unused --config FILE --confirm-unused-endpoint URL --confirm-unused-aud AUD",
  "{program} server-key-status --config FILE",
  "{program} server-key-announce --config FILE --reference REFERENCE --kid KID",
  "{program} help",
  "",
  "Every FILE is an absolute path. TIME is in Unix seconds.",
  "Commands with --config that reach a server send one signed request and never repeat it.",
  "After a failed remote command the result is unknown: look at the server's state before you try again.",
  "invite-create writes the code only to the new private file; after an error the file is kept.",
  "key-rotate writes the new key before the request and does not change the config.",
  "nonce-init-unused and server-key-init-unused are only for a store that has never been used.",
  "nonce-inspect, nonce-reconcile-terminal and server-key-status do not permit a server to start.",
  "The server that uses a store must be stopped before a nonce or server-key command.",
];

export function helpText(program: string): string {
  return HELP.map((line) => line.replaceAll("{program}", () => program) + "\n").join("");
}
