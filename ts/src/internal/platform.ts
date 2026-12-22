import { lstatSync, realpathSync } from "node:fs";
import { basename, isAbsolute, normalize, win32 } from "node:path";

export type StorePlatform = "linux" | "win32" | "portable";

export function storePlatformForHost(platform: string): StorePlatform {
  if (platform === "linux") return "linux";
  if (platform === "win32") return "win32";
  return "portable";
}

export const STORE_PLATFORM: StorePlatform = storePlatformForHost(process.platform);

/** A Windows path that names its volume; `\\dir\\file` depends on the current drive. */
export function windowsVolumeQualified(path: string): boolean {
  const { root } = win32.parse(path);
  return root.length > 1 && root.endsWith("\\");
}

export function storePathValid(path: string): boolean {
  if (STORE_PLATFORM === "linux") return true;
  if (STORE_PLATFORM === "win32" && !windowsVolumeQualified(path)) return false;
  return isAbsolute(path) && normalize(path) === path;
}

/**
 * Whether the final name of a path is the file's own name. The owner marker is named after it, and
 * Windows maps a trailing dot or space, a stream suffix and an 8.3 short name to another name.
 */
export function ownStoreName(path: string): boolean {
  if (STORE_PLATFORM !== "win32") return true;
  const name = basename(path);
  if (/[. ]$/.test(name) || name.includes(":")) return false;
  let resolved: string;
  // A file that does not exist yet, or a volume that cannot resolve names, has no alias to find.
  try { resolved = realpathSync.native(path); } catch { return true; }
  return basename(resolved).toLowerCase() === name.toLowerCase();
}

export function refuseStoreSymlink(path: string): void {
  if (STORE_PLATFORM === "linux") return;
  let symlink = false;
  try { symlink = lstatSync(path).isSymbolicLink(); } catch { return; }
  if (symlink) throw new Error("store: symbolic link");
}
