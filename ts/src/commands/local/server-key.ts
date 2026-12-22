/** `server-key-*` on the SDK's rotation server store. */
import { keyId } from "../../core/encoding.js";
import { RotationServerProvider } from "../../rotation/server/provider.js";
import { RotationServerStore } from "../../rotation/server/store.js";
import type { RotationServerStoreOptions } from "../../rotation/server/store-format.js";
import { ClientUserKey } from "../../user-key/key.js";
import { parseServerKeyConfig } from "../files/configs.js";
import type { ServerKeyConfig, SignerEntry } from "../files/configs.js";
import { checkFile, checkParent, readPrivate } from "../files/private.js";
import type { Invocation } from "../grammar.js";
import { CommandError } from "../messages.js";
import type { Json } from "../output.js";

function profile(invocation: Invocation): { config: ServerKeyConfig; options: RotationServerStoreOptions } {
  const config = parseServerKeyConfig(readPrivate(invocation.text("config"), 16384));
  checkParent(config.storeFile);
  return { config, options: {
    binding: { endpoint: config.endpoint, aud: config.aud },
    window: config.window,
    checkpoint: { ordinal: 0, hash: "-", kid: config.anchorKid, publicKeyB64u: config.anchorPublicKey, publishedAt: 0 },
    anchorReference: config.anchorReference,
  } };
}

export function serverKeyInitialize(invocation: Invocation): void {
  const { config, options } = profile(invocation);
  if (invocation.text("confirm-unused-endpoint") !== config.endpoint || invocation.text("confirm-unused-aud") !== config.aud) {
    throw new CommandError("config");
  }
  RotationServerStore.initializeUnused(config.storeFile, options);
}

export function serverKeyStatus(invocation: Invocation): Json {
  const { config, options } = profile(invocation);
  checkFile(config.storeFile);
  const found = RotationServerStore.inspect(config.storeFile, options);
  return { store_id: found.storeId, owner_generation: found.ownerGeneration, window: found.window, high_water: found.highWater,
    clock_revision: found.clockRevision, unsafe: found.unsafe, dirty: found.dirty, fenced: found.fenced,
    state_revision: found.stateRevision, head_ordinal: found.headOrdinal, head_hash: found.headHash,
    retained_keys: found.retainedKeys, publication_present: found.publicationPresent };
}

function loadSigner(entry: SignerEntry): { reference: string; signer: ClientUserKey } {
  const seed = readPrivate(entry.seedFile, 32);
  try {
    const signer = new ClientUserKey(seed);
    if (keyId(signer.publicKey()) !== entry.kid) throw new CommandError("config");
    return { reference: entry.reference, signer };
  } finally {
    seed.fill(0);
  }
}

export function serverKeyAnnounce(invocation: Invocation): Json {
  const { config, options } = profile(invocation);
  checkFile(config.storeFile);
  const reference = invocation.text("reference");
  const kid = invocation.text("kid");
  if (!config.signers.some((entry) => entry.reference === reference && entry.kid === kid)) throw new CommandError("config");
  const keys = config.signers.map(loadSigner);
  const store = RotationServerStore.open(config.storeFile, options);
  let closed = false;
  try {
    const { record, revision } = new RotationServerProvider(store, keys).announce(reference, kid);
    store.close();
    closed = true;
    return { ordinal: record.ordinal, hash: record.hash, published_at: record.publishedAt, activates_at: record.activatesAt,
      state_revision: revision, record: record.wire };
  } finally {
    if (!closed) {
      try {
        store.close();
      } catch {
        // A fenced store stays closed to further use.
      }
    }
  }
}
