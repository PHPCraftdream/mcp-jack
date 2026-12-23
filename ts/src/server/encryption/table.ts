/** The in-memory session table of spec/candidate/session-encryption.md section 3.3. */
import { MAX_LIFETIME_SECONDS } from "../../enc1/codec.js";
import type { SessionKeys } from "../../enc1/codec.js";

/** Server session limits; every member has the default of the spec. */
export interface EncryptionLimits {
  /** Session lifetime in seconds, 1..3600, default 3600. */
  readonly lifetimeSeconds?: number;
  /** Sessions per registered user, all of whose keys share the limit; default 8, the oldest is dropped. */
  readonly sessionsPerKey?: number;
  /** Sessions in total, default 4096; a further open is 429. */
  readonly totalSessions?: number;
}

function limit(value: number | undefined, fallback: number, max: number, name: string): number {
  const result = value ?? fallback;
  if (!Number.isSafeInteger(result) || result < 1 || result > max) {
    throw new Error(`server: encryptionLimits.${name} must be an integer in 1..${max}`);
  }
  return result;
}

interface Entry {
  readonly kid: string;
  readonly owner: string;
  readonly keys: SessionKeys;
  /** Verifier effective time: it never steps back, so a session never revives. */
  readonly expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
}

export class SessionTable {
  readonly lifetimeSeconds: number;
  readonly #perKey: number;
  readonly #total: number;
  readonly #entries = new Map<string, Entry>();
  // By registry name: key rotation keeps it, so it cannot be used to exceed the limit.
  // Insertion ordered, so the first element is the oldest session of the user.
  readonly #byOwner = new Map<string, Set<string>>();

  constructor(limits: EncryptionLimits = {}) {
    this.lifetimeSeconds = limit(limits.lifetimeSeconds, MAX_LIFETIME_SECONDS, MAX_LIFETIME_SECONDS, "lifetimeSeconds");
    this.#perKey = limit(limits.sessionsPerKey, 8, Number.MAX_SAFE_INTEGER, "sessionsPerKey");
    this.#total = limit(limits.totalSessions, 4096, Number.MAX_SAFE_INTEGER, "totalSessions");
  }

  /** Takes ownership of `keys`; false (and the keys erased) when the server is full. */
  add(sid: string, owner: string, kid: string, keys: SessionKeys, now: number): boolean {
    for (const [id, entry] of this.#entries) if (now >= entry.expiresAt) this.#remove(id);
    const own = this.#byOwner.get(owner);
    while (own !== undefined && own.size >= this.#perKey) {
      this.#remove(own.values().next().value as string);
    }
    if (this.#entries.size >= this.#total) {
      keys.c2s.fill(0);
      keys.s2c.fill(0);
      return false;
    }
    // Erases at expiry even when no further request arrives.
    const timer = setTimeout(() => this.#remove(sid), this.lifetimeSeconds * 1000);
    timer.unref();
    this.#entries.set(sid, { kid, owner, keys, expiresAt: now + this.lifetimeSeconds, timer });
    let set = this.#byOwner.get(owner);
    if (set === undefined) this.#byOwner.set(owner, (set = new Set()));
    set.add(sid);
    return true;
  }

  /** Copies of the keys, which the caller erases: eviction may erase the stored ones at any time. */
  keys(sid: string, kid: string, now: number): SessionKeys | undefined {
    const entry = this.#entries.get(sid);
    if (entry === undefined || entry.kid !== kid) return undefined;
    if (now >= entry.expiresAt) {
      this.#remove(sid);
      return undefined;
    }
    return { c2s: Buffer.from(entry.keys.c2s), s2c: Buffer.from(entry.keys.s2c) };
  }

  #remove(sid: string): void {
    const entry = this.#entries.get(sid);
    if (entry === undefined) return;
    clearTimeout(entry.timer);
    entry.keys.c2s.fill(0);
    entry.keys.s2c.fill(0);
    this.#entries.delete(sid);
    const set = this.#byOwner.get(entry.owner);
    set?.delete(sid);
    if (set?.size === 0) this.#byOwner.delete(entry.owner);
  }
}
