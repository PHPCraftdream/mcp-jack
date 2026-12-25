/** The three configurations of spec/07-commands.md section 5; parsing reads no other file. */
import type { EncryptionMode } from "../../enc1/mode.js";
import { checkDestination } from "../../client/transport/url-policy.js";
import { validatePublicKey } from "../../core/ed25519.js";
import { decodeBase64URLFixed, keyId } from "../../core/encoding.js";
import type { RawJsonNode } from "../../core/json-raw.js";
import { ROTATION_MAX_RETAINED_KEYS } from "../../rotation/wire/chain.js";
import { boundedText, exactMembers, integerMember, parseStrict, refuseDocument, textMember } from "./documents.js";
import { pathAllowed } from "./paths.js";

export interface ClientConfig {
  readonly endpoint: string;
  readonly aud: string;
  readonly serverKey: Uint8Array;
  readonly serverPublicKey: string;
  readonly serverKid: string;
  readonly keyFile: string;
  readonly keyFormat: "raw-seed" | "private-envelope" | "credential";
  readonly timeoutMs: number;
  readonly modern: boolean;
  readonly encryption: EncryptionMode;
}

export interface NonceConfig {
  readonly path: string;
  readonly deploymentId: string;
  readonly window: number;
}

export interface SignerEntry {
  readonly reference: string;
  readonly kid: string;
  readonly seedFile: string;
}

export interface ServerKeyConfig {
  readonly storeFile: string;
  readonly endpoint: string;
  readonly aud: string;
  readonly window: number;
  readonly anchorKid: string;
  readonly anchorPublicKey: string;
  readonly anchorReference: string;
  readonly signers: readonly SignerEntry[];
}

type Members = ReadonlyMap<string, RawJsonNode>;

function document(bytes: Uint8Array, required: readonly string[], optional: readonly string[] = []): Members {
  const members = exactMembers(parseStrict(bytes), ["version", ...required], optional);
  integerMember(members, "version", 1, 1);
  return members;
}

function pathMember(members: Members, name: string): string {
  const value = textMember(members, name);
  return pathAllowed(value) ? value : refuseDocument();
}

/** A public key member with its matching key id. */
function pin(members: Members, keyName: string, kidName: string): { key: Uint8Array; publicKey: string; kid: string } {
  const publicKey = textMember(members, keyName);
  const key = decodeBase64URLFixed(publicKey, 32);
  const kid = textMember(members, kidName);
  if (validatePublicKey(key) !== null || keyId(key) !== kid) refuseDocument();
  return { key, publicKey, kid };
}

export function parseClientConfig(bytes: Uint8Array): ClientConfig {
  const members = document(bytes, ["endpoint", "aud", "server_public_key", "server_kid", "key_file", "key_format", "call_timeout_ms"], ["era", "encryption"]);
  const endpoint = textMember(members, "endpoint");
  new URL(endpoint); // refuses what the string policy lets through and cannot be dialled
  const aud = textMember(members, "aud");
  const server = pin(members, "server_public_key", "server_kid");
  const keyFormat = textMember(members, "key_format");
  const era = members.has("era") ? textMember(members, "era") : "legacy";
  const encryption = members.has("encryption") ? textMember(members, "encryption") : "off";
  if (encryption !== "off" && encryption !== "optional" && encryption !== "required") refuseDocument();
  checkDestination(endpoint, encryption);
  if (aud === "" || (keyFormat !== "raw-seed" && keyFormat !== "private-envelope" && keyFormat !== "credential") ||
    (era !== "legacy" && era !== "modern" && era !== "auto")) refuseDocument();
  return { endpoint, aud, serverKey: server.key, serverPublicKey: server.publicKey, serverKid: server.kid,
    keyFile: pathMember(members, "key_file"), keyFormat, timeoutMs: integerMember(members, "call_timeout_ms", 100, 30000),
    modern: era === "modern", encryption };
}

export function parseNonceConfig(bytes: Uint8Array): NonceConfig {
  const members = document(bytes, ["path", "deployment_id", "window"]);
  return { path: pathMember(members, "path"), deploymentId: boundedText(members, "deployment_id", 1024),
    window: integerMember(members, "window", 1, 120) };
}

function serverEndpoint(members: Members): string {
  const endpoint = boundedText(members, "endpoint", 2048);
  const authority = /^https?:\/\/([^/?#]+)/i.exec(endpoint)?.[1];
  if (authority === undefined || authority.includes("@") || authority.includes(" ") ||
    /[\u0000-\u001f\u007f#\\]|%(?![0-9A-Fa-f]{2})/.test(endpoint)) refuseDocument();
  new URL(endpoint);
  return endpoint;
}

function signers(node: RawJsonNode | undefined): SignerEntry[] {
  if (node === undefined) return [];
  const items = node.items ?? refuseDocument();
  if (items.length > ROTATION_MAX_RETAINED_KEYS) refuseDocument();
  const seen = new Set<string>();
  return items.map((item) => {
    const members = exactMembers(item, ["reference", "kid", "seed_file"]);
    const reference = boundedText(members, "reference", 1024);
    const kid = textMember(members, "kid");
    decodeBase64URLFixed(kid, 32);
    const identity = JSON.stringify([reference, kid]);
    if (seen.has(identity)) refuseDocument();
    seen.add(identity);
    return { reference, kid, seedFile: pathMember(members, "seed_file") };
  });
}

export function parseServerKeyConfig(bytes: Uint8Array): ServerKeyConfig {
  const members = document(bytes,
    ["store_file", "endpoint", "aud", "window", "anchor_kid", "anchor_public_key", "anchor_reference"], ["signers"]);
  const anchor = pin(members, "anchor_public_key", "anchor_kid");
  return { storeFile: pathMember(members, "store_file"), endpoint: serverEndpoint(members), aud: boundedText(members, "aud", 1024),
    window: integerMember(members, "window", 1, 120), anchorKid: anchor.kid, anchorPublicKey: anchor.publicKey,
    anchorReference: boundedText(members, "anchor_reference", 1024), signers: signers(members.get("signers")) };
}
