import { lstatSync } from "node:fs";
import { isAbsolute, normalize } from "node:path";

export type StorePlatform = "linux" | "win32" | "portable";

export function storePlatformForHost(platform: string): StorePlatform {
  if (platform === "linux") return "linux";
  if (platform === "win32") return "win32";
  return "portable";
}

export const STORE_PLATFORM: StorePlatform = storePlatformForHost(process.platform);

export function storePathValid(path: string): boolean {
  return STORE_PLATFORM === "linux" || (isAbsolute(path) && normalize(path) === path);
}

export function refuseStoreSymlink(path: string): void {
  if (STORE_PLATFORM === "linux") return;
  let symlink = false;
  try { symlink = lstatSync(path).isSymbolicLink(); } catch { return; }
  if (symlink) throw new Error("store: symbolic link");
}
