/** Compact JSON of spec/07-commands.md section 3: given member order, exact integers, minimal escapes. */

export type Json = null | boolean | number | bigint | string | readonly Json[] | { readonly [name: string]: Json };

export function compactJson(value: Json, sortMembers = false): string {
  if (typeof value === "bigint") return value.toString();
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item: Json) => compactJson(item, sortMembers)).join(",")}]`;
  const object = value as { readonly [name: string]: Json };
  const names = Object.keys(object);
  if (sortMembers) names.sort();
  return `{${names.map((name) => `${JSON.stringify(name)}:${compactJson(object[name] as Json, sortMembers)}`).join(",")}}`;
}
