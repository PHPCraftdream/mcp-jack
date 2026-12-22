/** File rules of spec/07-commands.md section 4. Windows permissions are neither checked nor set. */
import { closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, openSync, readSync, unlinkSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { CommandError } from "../messages.js";
import { pathAllowed } from "./paths.js";

const WINDOWS = process.platform === "win32";

function refuse(): never {
  throw new CommandError("config");
}

function effectiveUser(): bigint {
  return BigInt((process.geteuid ?? refuse)());
}

/** The parent is the caller's 0700 directory; no ancestor lets another user replace it. */
export function checkParent(path: string): void {
  if (!pathAllowed(path)) refuse();
  if (WINDOWS) return;
  const user = effectiveUser();
  const parent = dirname(path);
  for (let current = parent; ; current = dirname(current)) {
    const info = lstatSync(current, { bigint: true });
    if (!info.isDirectory() || (info.uid !== 0n && info.uid !== user)) refuse();
    if (current === parent && (info.uid !== user || (info.mode & 0o777n) !== 0o700n)) refuse();
    if ((info.mode & 0o022n) !== 0n && !((info.mode & 0o1000n) !== 0n && info.uid === 0n)) refuse();
    if (dirname(current) === current) return;
  }
}

/** The file rules for a store a command reads; its content is the store's. */
export function checkFile(path: string): void {
  checkParent(path);
  const info = lstatSync(path, { bigint: true });
  if (!info.isFile() || (!WINDOWS && (info.uid !== effectiveUser() || (info.mode & 0o777n) !== 0o600n))) refuse();
}

/** Reads a private file of at most `limit` bytes; the caller wipes the result when it is secret. */
export function readPrivate(path: string, limit: number): Buffer {
  checkParent(path);
  const before = lstatSync(path, { bigint: true });
  const usable = (info: typeof before): boolean => info.isFile() && info.size <= BigInt(limit) &&
    (WINDOWS || (info.uid === effectiveUser() && (info.mode & 0o777n) === 0o600n));
  if (!usable(before)) refuse();
  const fd = openSync(path, WINDOWS ? constants.O_RDONLY : constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  const buffer = Buffer.alloc(limit + 1);
  try {
    const after = fstatSync(fd, { bigint: true });
    if (!usable(after) || after.ino !== before.ino || (!WINDOWS && after.dev !== before.dev)) refuse();
    let length = 0;
    for (;;) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      length += count;
      if (length > limit) refuse();
      if (count === 0) break;
    }
    const out = Buffer.alloc(length);
    buffer.copy(out, 0, 0, length);
    return out;
  } finally {
    buffer.fill(0);
    closeSync(fd);
  }
}

function syncDirectory(path: string): void {
  if (WINDOWS) return;
  const fd = openSync(dirname(path), constants.O_RDONLY);
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/** A new empty private file this call owns. */
export interface Reservation {
  readonly path: string;
  readonly fd: number;
}

/** Reserves all files or none: a failed reservation removes the earlier ones. */
export function reserveFiles(paths: readonly string[]): Reservation[] {
  const reserved: Reservation[] = [];
  try {
    for (const path of paths) {
      checkParent(path);
      const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (WINDOWS ? 0 : constants.O_NOFOLLOW);
      reserved.push({ path, fd: openSync(path, flags, 0o600) });
      // The umask of the host must not narrow the required mode.
      if (!WINDOWS) fchmodSync((reserved[reserved.length - 1] as Reservation).fd, 0o600);
    }
    for (const file of reserved) {
      fsyncSync(file.fd);
      syncDirectory(file.path);
    }
    return reserved;
  } catch (error) {
    for (const file of reserved) {
      // One failing cleanup must not leave the other reservations behind.
      try { closeSync(file.fd); } catch { /* The removal still applies. */ }
      try { unlinkSync(file.path); } catch { /* The first failure is reported. */ }
    }
    throw error;
  }
}

/** Writes and flushes one reservation and closes it; a partial result stays for the operator. */
export function writeReserved(file: Reservation, content: Uint8Array): void {
  try {
    let position = 0;
    while (position < content.length) {
      const count = writeSync(file.fd, content, position, content.length - position, position);
      if (count === 0) refuse();
      position += count;
    }
    fsyncSync(file.fd);
  } finally {
    closeSync(file.fd);
  }
  syncDirectory(file.path);
}

/** Creates several new files; no existing file is overwritten or deleted. */
export function createFiles(files: readonly (readonly [path: string, content: Uint8Array])[]): void {
  const reserved = reserveFiles(files.map(([path]) => path));
  let written = 0;
  try {
    for (const [index, file] of reserved.entries()) {
      written = index + 1;
      writeReserved(file, (files[index] as readonly [string, Uint8Array])[1]);
    }
  } finally {
    for (const file of reserved.slice(written)) closeSync(file.fd);
  }
}
