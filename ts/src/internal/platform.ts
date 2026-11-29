import { lstatSync } from "node:fs";
import { isAbsolute, normalize } from "node:path";

export type StorePlatform = "linux" | "win32" | "unsupported";

/** Supported host profiles for local stores; all other hosts fail closed. */
export const STORE_PLATFORM: StorePlatform = process.platform === "linux"
  ? "linux"
  : process.platform === "win32" ? "win32" : "unsupported";

/** Return the supported file profile for a path, rejecting noncanonical Windows paths. */
export function storePlatformForPath(path: string): StorePlatform {
  if (STORE_PLATFORM === "unsupported" || (STORE_PLATFORM === "win32" && (!isAbsolute(path) || normalize(path) !== path))) {
    return "unsupported";
  }
  return STORE_PLATFORM;
}

/** Best-effort final-component symlink refusal on Windows; other lstat failures are ignored. */
export function refuseWindowsSymlink(path: string): void {
  if (STORE_PLATFORM !== "win32") return;
  let symlink = false;
  try { symlink = lstatSync(path).isSymbolicLink(); } catch { return; }
  if (symlink) throw new Error("store: symbolic link");
}
