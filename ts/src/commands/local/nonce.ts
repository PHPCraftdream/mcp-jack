/** `nonce-*` on the SDK's durable nonce store. */
import { DurableNonceStore } from "../../server/durable/store.js";
import type { DurableReceipt } from "../../server/durable/format.js";
import { parseNonceConfig } from "../files/configs.js";
import type { NonceConfig } from "../files/configs.js";
import { exactMembers, integerMember, parseStrict, textMember } from "../files/documents.js";
import { checkFile, checkParent, readPrivate } from "../files/private.js";
import type { Invocation } from "../grammar.js";
import { CommandError } from "../messages.js";
import type { Json } from "../output.js";

const RECEIPT_MEMBERS = ["version", "deployment_id", "store_generation", "owner_generation", "intent_id", "operation_id", "kid",
  "nonce", "signature", "request_hash", "timestamp", "retain_until", "high_water"] as const;

function profile(invocation: Invocation): NonceConfig {
  const config = parseNonceConfig(readPrivate(invocation.text("config"), 16384));
  checkParent(config.path);
  return config;
}

function receiptRow(r: DurableReceipt): Json {
  return { version: r.version, deployment_id: r.deploymentId, store_generation: r.storeGeneration, owner_generation: r.ownerGeneration,
    intent_id: r.intentId, operation_id: r.operationId, kid: r.kid, nonce: r.nonce, signature: r.signature,
    request_hash: r.requestHash, timestamp: r.timestamp, retain_until: r.retainUntil, high_water: r.highWater };
}

export function parseReceipt(bytes: Uint8Array): DurableReceipt {
  const members = exactMembers(parseStrict(bytes), RECEIPT_MEMBERS);
  const number = (name: string): number => integerMember(members, name, 0, Number.MAX_SAFE_INTEGER);
  const string = (name: string): string => textMember(members, name);
  return { version: number("version"), deploymentId: string("deployment_id"), storeGeneration: number("store_generation"),
    ownerGeneration: number("owner_generation"), intentId: string("intent_id"), operationId: string("operation_id"), kid: string("kid"),
    nonce: string("nonce"), signature: string("signature"), requestHash: string("request_hash"), timestamp: number("timestamp"),
    retainUntil: number("retain_until"), highWater: number("high_water") };
}

export function nonceInitialize(invocation: Invocation): void {
  const config = profile(invocation);
  if (invocation.text("confirm-unused-deployment") !== config.deploymentId) throw new CommandError("config");
  DurableNonceStore.initializeUnused(config.path, { deploymentId: config.deploymentId, window: config.window });
}

export function nonceInspect(invocation: Invocation): Json {
  const config = profile(invocation);
  checkFile(config.path);
  const found = DurableNonceStore.inspectRecovery(config.path, { deploymentId: config.deploymentId, window: config.window });
  return { version: 1, deployment_id: found.deployment, store_id: found.storeId, store_generation: found.generation,
    owner_generation: found.owner, window: found.window, high_water: found.highWater, dirty: found.dirty, unsafe: found.unsafe,
    hash: found.hash, live: found.live.map(receiptRow), intents: found.intents.map(receiptRow),
    tombstones: found.tombstones.map(receiptRow) };
}

export function nonceReconcile(invocation: Invocation): void {
  const config = profile(invocation);
  checkFile(config.path);
  const receipt = parseReceipt(readPrivate(invocation.text("receipt-file"), 16384));
  if (invocation.text("confirm-no-redelivery") !== receipt.intentId) throw new CommandError("config");
  DurableNonceStore.reconcileUnknown(config.path, { deploymentId: config.deploymentId, window: config.window },
    invocation.text("expected-hash"), receipt);
}
