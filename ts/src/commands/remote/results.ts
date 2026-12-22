/** Typed members of an answer; a missing member or a wrong type is `remote`. */
import type { RawJsonNode } from "../../core/json-raw.js";
import { CommandError } from "../messages.js";
import type { Json } from "../output.js";

export type Members = ReadonlyMap<string, RawJsonNode>;

export function refuseAnswer(): never {
  throw new CommandError("remote");
}

export function text(members: Members, name: string): string {
  const value = members.get(name)?.value;
  return typeof value === "string" ? value : refuseAnswer();
}

export function flag(members: Members, name: string): boolean {
  const value = members.get(name)?.value;
  return typeof value === "boolean" ? value : refuseAnswer();
}

/** A signed 64-bit integer, kept exact. */
export function integer(members: Members, name: string): bigint {
  const node = members.get(name);
  if (node === undefined || node.text.length > 20 || !/^-?(0|[1-9][0-9]*)$/.test(node.text)) return refuseAnswer();
  const value = BigInt(node.text);
  return value === BigInt.asIntN(64, value) ? value : refuseAnswer();
}

function time(members: Members, name: string): bigint | null {
  return members.get(name)?.value === null ? null : integer(members, name);
}

export function list<T>(members: Members, name: string, entry: (item: Members) => T): T[] {
  const items = members.get(name)?.items ?? refuseAnswer();
  return items.map((item) => entry(item.members ?? refuseAnswer()));
}

/** `whoami` output, in contract order. */
export function identity(members: Members): { [name: string]: Json } {
  return { kid: text(members, "kid"), name: text(members, "name"), admin: flag(members, "admin"),
    not_before: time(members, "not_before"), not_after: time(members, "not_after") };
}

export function user(members: Members): { [name: string]: Json } {
  const { kid, ...rest } = identity(members);
  return { kid: kid as Json, public_key: text(members, "public_key"), ...rest };
}

export function invite(members: Members): { [name: string]: Json } {
  return { invite_id: text(members, "invite_id"), admin: flag(members, "admin"), created_by: text(members, "created_by"),
    created_at: integer(members, "created_at"), expires_at: integer(members, "expires_at") };
}

export function usedInvite(members: Members): { [name: string]: Json } {
  return { ...invite(members), used_by: text(members, "used_by"), used_at: integer(members, "used_at") };
}
