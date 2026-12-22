/** A client configuration with its key loaded. */
import { ClientUserKey } from "../../user-key/key.js";
import { importClientUserKeyCredential, importClientUserKeyPrivateEnvelope } from "../../user-key/transfer.js";
import { CommandError } from "../messages.js";
import { parseClientConfig } from "./configs.js";
import type { ClientConfig } from "./configs.js";
import { readPrivate } from "./private.js";

export interface Connection extends ClientConfig {
  readonly signer: ClientUserKey;
}

function importKey(config: ClientConfig, bytes: Buffer): ClientUserKey {
  switch (config.keyFormat) {
    case "raw-seed":
      return new ClientUserKey(bytes);
    case "private-envelope":
      return importClientUserKeyPrivateEnvelope(bytes);
    case "credential":
      return importClientUserKeyCredential(bytes, { url: config.endpoint, aud: config.aud,
        server_public_key: config.serverPublicKey, server_kid: config.serverKid }).signer;
  }
}

export function loadConnection(path: string): Connection {
  const config = parseClientConfig(readPrivate(path, 16384));
  const bytes = readPrivate(config.keyFile, 4096);
  try {
    const signer = importKey(config, bytes);
    if (signer.kid() === config.serverKid) throw new CommandError("config");
    return { ...config, signer };
  } finally {
    bytes.fill(0);
  }
}
