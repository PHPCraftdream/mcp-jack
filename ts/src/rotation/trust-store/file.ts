import { randomBytes } from "node:crypto";
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readSync, renameSync, statfsSync, unlinkSync, writeSync } from "node:fs";
import { basename, dirname, isAbsolute, join, normalize } from "node:path";
import { ownStoreName, refuseStoreSymlink, STORE_PLATFORM, storePathValid } from "../../internal/platform.js";
import { RotationError } from "../wire/record.js";
import { ROTATION_MAX_TRUST_SNAPSHOT_BYTES } from "../snapshot/trust-json.js";

const markerLimit = 128;

function refuse(code = "rotation_state_unavailable"): never {
  throw new RotationError(code);
}

function privateDirectory(path: string): void {
  const platform = STORE_PLATFORM;
  if (platform !== "linux" && !storePathValid(path)) refuse();
  if (platform !== "linux") return;
  if (process.getuid === undefined || !isAbsolute(path) || normalize(path) !== path) refuse();
  const uid = process.getuid();
  const parent = dirname(path);
  for (let current = parent;; current = dirname(current)) {
    const value = lstatSync(current);
    if (!value.isDirectory() || value.isSymbolicLink() || (value.uid !== uid && value.uid !== 0)) refuse();
    if (current === parent && (value.uid !== uid || (value.mode & 0o777) !== 0o700)) refuse();
    if ((value.mode & 0o022) !== 0 && !((value.mode & 0o1000) !== 0 && value.uid === 0)) refuse();
    if (dirname(current) === current) break;
  }
  const type = BigInt.asUintN(32, statfsSync(parent, { bigint: true }).type);
  if (![0xef53n, 0x58465342n, 0x9123683en].includes(type)) refuse();
}

function checkFile(fd: number, maximum: number): number {
  const value = fstatSync(fd);
  if (STORE_PLATFORM === "linux") {
    if (process.getuid === undefined || !value.isFile() || value.uid !== process.getuid() ||
      (value.mode & 0o777) !== 0o600 || value.nlink !== 1 || !Number.isSafeInteger(value.size) || value.size < 1 || value.size > maximum) refuse();
  } else {
    if (!value.isFile() || !Number.isSafeInteger(value.size) || value.size < 1 || value.size > maximum) refuse();
  }
  return value.size;
}

function readPrivate(path: string, maximum: number): Buffer {
  if (STORE_PLATFORM !== "linux") refuseStoreSymlink(path);
  const flags = STORE_PLATFORM === "linux"
    ? constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
    : STORE_PLATFORM === "portable" ? constants.O_RDONLY | constants.O_NONBLOCK : constants.O_RDONLY;
  const fd = openSync(path, flags);
  try {
    const size = checkFile(fd, maximum);
    const bytes = Buffer.alloc(size);
    let position = 0;
    while (position < size) {
      const count = readSync(fd, bytes, position, size - position, position);
      if (count === 0) refuse();
      position += count;
    }
    if (readSync(fd, Buffer.alloc(1), 0, 1, size) !== 0 || checkFile(fd, maximum) !== size) refuse();
    return bytes;
  } finally {
    closeSync(fd);
  }
}

export function syncStoreDirectory(path: string): void {
  if (STORE_PLATFORM === "win32") return;
  if (STORE_PLATFORM === "linux") {
    const fd = openSync(dirname(path), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try { fsyncSync(fd); } finally { closeSync(fd); }
    return;
  }
  let fd: number;
  try { fd = openSync(dirname(path), constants.O_RDONLY); }
  catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (["EACCES", "EPERM", "EINVAL", "ENOTSUP", "EOPNOTSUPP", "ENOSYS", "EISDIR", "EBADF"].includes(code ?? "")) return;
    throw error;
  }
  try { fsyncSync(fd); }
  catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (!["EINVAL", "ENOTSUP", "EOPNOTSUPP", "ENOSYS"].includes(code ?? "")) throw error;
  } finally { closeSync(fd); }
}
function writeOwned(fd: number, bytes: Uint8Array): void {
  let position = 0;
  while (position < bytes.length) {
    const count = writeSync(fd, bytes, position, bytes.length - position, position);
    if (count === 0) refuse();
    position += count;
  }
  if (checkFile(fd, ROTATION_MAX_TRUST_SNAPSHOT_BYTES) !== bytes.length) refuse();
  fsyncSync(fd);
}

function bounded(bytes: Uint8Array): boolean {
  return bytes instanceof Uint8Array && bytes.length > 0 && bytes.length <= ROTATION_MAX_TRUST_SNAPSHOT_BYTES;
}

/** Internal cooperating-owner file profile; not ClockGuard, trust ACK, or recovery. */
export class RotationFileOwner {
  private fenced = false;
  private closed = false;

  private constructor(private readonly path: string, private readonly marker: Buffer) {}

  private static acquire(path: string): RotationFileOwner {
    privateDirectory(path);
    if (!ownStoreName(path)) refuse();
    const marker = Buffer.from(`mcp-jack/rotation-owner/v1\n${randomBytes(32).toString("base64url")}\n`, "ascii");
    const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL |
      (STORE_PLATFORM === "linux" ? constants.O_NOFOLLOW : 0);
    const fd = STORE_PLATFORM === "linux" ? openSync(path + ".owner", flags, 0o600)
      : STORE_PLATFORM === "portable" ? openSync(path + ".owner", "wx", 0o600) : openSync(path + ".owner", flags);
    try { writeOwned(fd, marker); } finally { closeSync(fd); }
    syncStoreDirectory(path);
    return new RotationFileOwner(path, marker);
  }

  /** Explicit unused creation only; existing/uncertain artifacts are not removed. */
  static initializeUnused(path: string, bytes: Uint8Array): void {
    const owner = this.createUnusedOwner(path, bytes);
    try { owner.close(); }
    catch { owner.fence(); refuse("rotation_state_unknown"); }
  }

  /** Higher store holds the marker through dirty initialization and clock setup. */
  static createUnusedOwner(path: string, bytes: Uint8Array): RotationFileOwner {
    let owner: RotationFileOwner | undefined;
    let created = false;
    try {
      if (!bounded(bytes)) refuse();
      owner = this.acquire(path);
      const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL |
        (STORE_PLATFORM === "linux" ? constants.O_NOFOLLOW : 0);
      const fd = STORE_PLATFORM === "linux" ? openSync(path, flags, 0o600)
        : STORE_PLATFORM === "portable" ? openSync(path, "wx", 0o600) : openSync(path, flags);
      created = true;
      try { writeOwned(fd, bytes); } finally { closeSync(fd); }
      syncStoreDirectory(path);
      return owner;
    } catch {
      if (owner !== undefined) {
        if (created) owner.fence();
        try { owner.close(); } catch { /* Unknown artifact stays fenced. */ }
      }
      refuse(created ? "rotation_state_unknown" : "rotation_state_unavailable");
    }
  }

  /** Noncreating open; stale markers are not PID-checked and do not break automatically. */
  static open(path: string): RotationFileOwner {
    let owner: RotationFileOwner | undefined;
    try {
      owner = this.acquire(path);
      owner.read();
      return owner;
    } catch {
      if (owner !== undefined) {
        try { owner.close(); } catch { /* Only a confirmed own marker is removed. */ }
      }
      return refuse();
    }
  }

  private ensure(): void {
    if (this.closed || this.fenced) refuse();
    try {
      privateDirectory(this.path);
      if (!readPrivate(this.path + ".owner", markerLimit).equals(this.marker)) refuse();
    } catch {
      this.fenced = true;
      refuse("rotation_state_unknown");
    }
  }

  read(): Uint8Array {
    this.ensure();
    try { return readPrivate(this.path, ROTATION_MAX_TRUST_SNAPSHOT_BYTES); }
    catch { return refuse(); }
  }

  /**
   * Exact byte CAS for the serialized owner; crypto/handler code is not called inside.
   * Fully synchronous, so the caller's buffers are used without copies.
   */
  replace(expected: Uint8Array, desired: Uint8Array): void {
    this.ensure();
    if (!bounded(expected) || !bounded(desired)) refuse();
    if (Buffer.compare(this.read(), expected) !== 0) refuse("rotation_state_changed");
    const temporary = join(dirname(this.path), `.${basename(this.path)}.${randomBytes(16).toString("hex")}.tmp`);
    try {
      const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL |
        (STORE_PLATFORM === "linux" ? constants.O_NOFOLLOW : 0);
      const fd = STORE_PLATFORM === "linux" ? openSync(temporary, flags, 0o600)
        : STORE_PLATFORM === "portable" ? openSync(temporary, "wx", 0o600) : openSync(temporary, flags);
      try { writeOwned(fd, desired); } finally { closeSync(fd); }
      if (STORE_PLATFORM !== "linux") refuseStoreSymlink(this.path);
      this.ensure();
      renameSync(temporary, this.path);
      if (STORE_PLATFORM === "win32") {
        // Successful temp-file fsync + rename performs replace, but without directory fsync the rename's directory-entry persistence after a crash is not guaranteed.
        return;
      }
      syncStoreDirectory(this.path);
    } catch {
      this.fenced = true;
      refuse("rotation_state_unknown");
    }
  }

  fence(): void { this.fenced = true; }

  /**
   * Removes this owner's own marker even after a fence: the caller keeps its
   * state fail-closed by other means (the durable nonce store's persisted
   * dirty epoch). A foreign or unreadable marker is never removed.
   */
  release(): void {
    if (this.closed) return;
    try {
      privateDirectory(this.path);
      if (!readPrivate(this.path + ".owner", markerLimit).equals(this.marker)) refuse();
      unlinkSync(this.path + ".owner");
      syncStoreDirectory(this.path);
      this.closed = true;
    } catch {
      this.fenced = true;
      refuse("rotation_state_unknown");
    }
  }

  /** Higher store must first drain/settle and confirm a clean logical state. */
  close(): void {
    if (this.closed) return;
    this.ensure();
    try {
      unlinkSync(this.path + ".owner");
      syncStoreDirectory(this.path);
      this.closed = true;
    } catch {
      this.fenced = true;
      refuse("rotation_state_unknown");
    }
  }
}
