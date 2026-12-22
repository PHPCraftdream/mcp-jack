/** Strict JSON documents of spec/07-commands.md section 5, on the SDK's strict parser. */
import { parseCandidateJsonRaw } from "../../core/json-raw.js";
import type { RawJsonNode } from "../../core/json-raw.js";
import { CommandError } from "../messages.js";

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function refuseDocument(): never {
  throw new CommandError("config");
}

/** UTF-8 without a byte order mark, one value, no duplicate member or unpaired surrogate at any depth. */
export function parseStrict(bytes: Uint8Array, maxNesting?: number): RawJsonNode {
  // ignoreBOM keeps a BOM in the text, where the parser refuses it.
  return parseCandidateJsonRaw(utf8.decode(bytes), maxNesting);
}

/** The members of an object that has every required name and no unlisted one. */
export function exactMembers(node: RawJsonNode, required: readonly string[], optional: readonly string[] = []): ReadonlyMap<string, RawJsonNode> {
  const members = node.members ?? refuseDocument();
  if (required.some((name) => !members.has(name))) refuseDocument();
  for (const name of members.keys()) if (!required.includes(name) && !optional.includes(name)) refuseDocument();
  return members;
}

export function textMember(members: ReadonlyMap<string, RawJsonNode>, name: string): string {
  const value = members.get(name)?.value;
  return typeof value === "string" ? value : refuseDocument();
}

/** An integer written without fraction or exponent, inside the range. */
export function integerMember(members: ReadonlyMap<string, RawJsonNode>, name: string, min: number, max: number): number {
  const node = members.get(name);
  if (node === undefined || typeof node.value !== "number" || !/^(0|[1-9][0-9]*)$/.test(node.text) ||
    !Number.isSafeInteger(node.value) || node.value < min || node.value > max) refuseDocument();
  return node.value;
}

/** A non-empty string of at most `maximum` UTF-8 bytes. */
export function boundedText(members: ReadonlyMap<string, RawJsonNode>, name: string, maximum: number): string {
  const value = textMember(members, name);
  if (value === "" || Buffer.byteLength(value, "utf8") > maximum) refuseDocument();
  return value;
}
