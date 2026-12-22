/** Path values of spec/07-commands.md section 4. */

const RESERVED = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
const FORBIDDEN = /[\u0000-\u001f/:*?"<>|]/;

/** Whether the string has no unpaired surrogate. */
export function wellFormed(value: string): boolean {
  return Buffer.from(value, "utf8").toString("utf8") === value;
}

function windowsSegment(segment: string): boolean {
  return segment !== "" && !/[. ]$/.test(segment) && !FORBIDDEN.test(segment) && !RESERVED.test(segment.split(".")[0] as string);
}

/** Whether a path is absolute, already normalized and acceptable on the platform. */
export function pathAllowed(value: string, windows: boolean = process.platform === "win32"): boolean {
  if (!wellFormed(value) || value.includes("\0") || Buffer.byteLength(value, "utf8") > 4096) return false;
  if (windows) return /^[A-Za-z]:\\/.test(value) && value.slice(3).split("\\").every(windowsSegment);
  return value.startsWith("/") && value.slice(1).split("/").every((segment) => segment !== "" && segment !== "." && segment !== "..");
}
