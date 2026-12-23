/**
 * The client session cache of enc1: one session per signer kid, endpoint, audience and server key,
 * shared by concurrent requests, renewed before it expires and never silently
 * given up (spec/candidate/session-encryption.md sections 3 and 5.2).
 */
import { randomBytes } from "node:crypto";
import { decodeBase64URLFixed, encodeBase64URL } from "../../core/encoding.js";
import { Code, JackError } from "../../core/errors.js";
import { parseCandidateJsonRaw } from "../../core/json-raw.js";
import { ID_BYTES, KEY_BYTES, MAX_LIFETIME_SECONDS, SUITE, deriveKeys, x25519PublicKey } from "../../enc1/codec.js";
import type { SessionKeys } from "../../enc1/codec.js";
import type { EncryptionMode } from "../../enc1/mode.js";
import { HTTPError, parseErrorBody } from "../errors.js";

/** The verified answer to one `jack.session.open` and the `sig` of its request. */
export interface OpenReply {
  readonly status: number;
  readonly body: Uint8Array;
  readonly requestSig: string;
}

/** Signs and sends the opening call with these arguments; verification failures throw. */
export type SendOpen = (args: { readonly public_key: string; readonly suite: string }, signal: AbortSignal) => Promise<OpenReply>;

export interface SessionUse {
  readonly aud: string;
  readonly kid: string;
  readonly endpoint: string;
  /** The pinned server key, or the anchor of a rotating server. */
  readonly serverKid: string;
  readonly send: SendOpen;
  /** The caller's own signal: it stops this caller's wait, not an opening others share. */
  readonly signal?: AbortSignal | null | undefined;
}

/** One request's copy of a session; `keys` are erased by the user. */
export interface SessionLease {
  readonly sid: Uint8Array;
  readonly keys: SessionKeys;
  /** Drops the cached session, for `encryption_session_unknown`. */
  discard(): void;
}

let clockOverride: (() => number) | undefined;

/** @internal Test only: a monotonic millisecond clock; undefined restores it. */
export function setSessionClockForTests(clock: (() => number) | undefined): void {
  clockOverride = clock;
}

const nowMs = (): number => (clockOverride ?? (() => performance.now()))();

class Session {
  readonly #keys: SessionKeys;
  readonly #sid: Uint8Array;
  readonly #renewAt: number;
  readonly #timer: ReturnType<typeof setTimeout>;
  #wiped = false;

  constructor(keys: SessionKeys, sid: Uint8Array, startedMs: number, lifetimeSeconds: number) {
    this.#keys = keys;
    this.#sid = sid;
    const lifetime = lifetimeSeconds * 1000;
    // Renewed before the end, so a request is not sent into an expiring session.
    this.#renewAt = startedMs + lifetime - Math.min(30_000, lifetime / 10);
    this.#timer = setTimeout(() => this.wipe(), lifetime);
    this.#timer.unref();
  }

  /**
   * undefined once due for renewal or erased; an erased key must never seal
   * anything. `justOpened` skips the renewal margin, so that a slow opening is
   * used once instead of being replaced forever.
   */
  lease(justOpened: boolean): { sid: Uint8Array; keys: SessionKeys } | undefined {
    if (this.#wiped || (!justOpened && nowMs() >= this.#renewAt)) {
      this.wipe();
      return undefined;
    }
    return { sid: new Uint8Array(this.#sid), keys: { c2s: Buffer.from(this.#keys.c2s), s2c: Buffer.from(this.#keys.s2c) } };
  }

  wipe(): void {
    this.#wiped = true;
    clearTimeout(this.#timer);
    this.#keys.c2s.fill(0);
    this.#keys.s2c.fill(0);
  }
}

interface Opening {
  readonly promise: Promise<Session | undefined>;
  readonly controller: AbortController;
  waiters: number;
}

interface Entry {
  session?: Session;
  opening?: Opening;
  unsupportedUntil?: number;
}

type SessionOwner = Pick<SessionUse, "aud" | "kid" | "endpoint" | "serverKid">;

const entryId = (use: SessionOwner): string => JSON.stringify([use.kid, use.endpoint, use.aud, use.serverKid]);

export class ClientSessions {
  readonly #mode: EncryptionMode;
  readonly #entries = new Map<string, Entry>();
  #opened = false;

  constructor(mode: EncryptionMode) {
    this.#mode = mode;
  }

  /** True once a session existed: from then on nothing may go out in the clear. */
  get opened(): boolean {
    return this.#opened;
  }

  /** A lease of the session for `use`, or undefined when the server verifiably does not support enc1. */
  async lease(use: SessionUse): Promise<SessionLease | undefined> {
    const id = entryId(use);
    let opened: Session | undefined;
    for (;;) {
      let entry = this.#entries.get(id);
      if (entry === undefined) this.#entries.set(id, (entry = {}));
      const leased = entry.session?.lease(entry.session === opened);
      if (leased !== undefined) {
        const session = entry.session as Session;
        const owner = entry;
        return {
          ...leased,
          discard: () => {
            session.wipe();
            if (owner.session === session) delete owner.session;
          },
        };
      }
      delete entry.session;
      // Only `optional` reuses the verdict, for an hour and only before any session existed:
      // the answer "undefined" lets a request out in the clear.
      if (this.#mode === "optional" && !this.#opened && entry.unsupportedUntil !== undefined && nowMs() < entry.unsupportedUntil) {
        return undefined;
      }
      const session = await this.#wait(entry, use);
      opened = session;
      if (session === undefined) {
        if (this.#mode === "required" || this.#opened) {
          throw new JackError(0, Code.ENCRYPTION_UNAVAILABLE, "jack client: the server does not support encryption");
        }
        return undefined;
      }
    }
  }

  /**
   * Looks at the verified answer to a plain request: a server that asks for encryption is no longer
   * remembered as one without it. Nothing is repeated.
   */
  notePlainAnswer(use: SessionOwner, status: number, body: Uint8Array): void {
    if (status !== 403 || parseErrorBody(body).code !== Code.ENCRYPTION_REQUIRED) return;
    delete this.#entries.get(entryId(use))?.unsupportedUntil;
  }

  /** Erases every session and its timer. */
  close(): void {
    for (const entry of this.#entries.values()) entry.session?.wipe();
    this.#entries.clear();
  }

  #wait(entry: Entry, use: SessionUse): Promise<Session | undefined> {
    const signal = use.signal ?? undefined;
    if (signal?.aborted === true) return Promise.reject(abortReason(signal));
    let opening = entry.opening;
    if (opening === undefined) {
      const controller = new AbortController();
      // An abandoned opening must not clear the one that replaced it.
      const settle = (): void => {
        if (entry.opening?.controller === controller) delete entry.opening;
      };
      const promise = this.#open(use, controller.signal).then(
        (session) => {
          settle();
          if (session === undefined) entry.unsupportedUntil = nowMs() + MAX_LIFETIME_SECONDS * 1000;
          else {
            entry.session = session;
            delete entry.unsupportedUntil;
            this.#opened = true;
          }
          return session;
        },
        (error: unknown) => {
          settle();
          throw error;
        },
      );
      void promise.catch(() => undefined); // every waiter may have left
      entry.opening = opening = { promise, controller, waiters: 0 };
    }
    const shared = opening;
    shared.waiters += 1;
    if (signal === undefined) return shared.promise;
    return new Promise((resolve, reject) => {
      const abort = (): void => {
        reject(abortReason(signal));
        shared.waiters -= 1;
        // Nobody is left: stop the call, and let the next caller start its own.
        if (shared.waiters === 0) {
          shared.controller.abort();
          if (entry.opening === shared) delete entry.opening;
        }
      };
      signal.addEventListener("abort", abort, { once: true });
      shared.promise.then(resolve, reject).finally(() => signal.removeEventListener("abort", abort)).catch(() => undefined);
    });
  }

  async #open(use: SessionUse, signal: AbortSignal): Promise<Session | undefined> {
    const seed = randomBytes(KEY_BYTES);
    try {
      const clientPublic = x25519PublicKey(seed);
      const startedMs = nowMs();
      const reply = await use.send({ public_key: encodeBase64URL(clientPublic), suite: SUITE }, signal);
      if (reply.status !== 200) {
        const { code, message } = parseErrorBody(reply.body);
        if (reply.status === 403 && code === Code.OPERATION_DENIED) return undefined;
        if (reply.status < 400) throw badReply();
        throw new HTTPError(reply.status, code, message);
      }
      const result = openResult(reply.body);
      const keys = deriveKeys(seed, result.serverPublic,
        { aud: use.aud, clientKid: use.kid, requestSig: reply.requestSig, clientPublic, serverPublic: result.serverPublic, sid: result.sid });
      if (keys === undefined) throw badReply();
      return new Session(keys, result.sid, startedMs, result.expiresIn);
    } finally {
      seed.fill(0);
    }
  }
}

function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("This operation was aborted", "AbortError");
}

function badReply(): JackError {
  return new JackError(0, Code.ENCRYPTION_BAD_RESPONSE, "jack client: the session answer is not usable");
}

/** The result members of section 3.1, read from a body whose signature was already checked. */
function openResult(body: Uint8Array): { sid: Uint8Array; serverPublic: Uint8Array; expiresIn: number } {
  try {
    const root = parseCandidateJsonRaw(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body));
    const result = root.members?.get("result")?.members;
    const isError = result?.get("isError");
    const members = result?.get("structuredContent")?.members;
    const sid = members?.get("sid")?.value;
    const publicKey = members?.get("public_key")?.value;
    const expires = members?.get("expires_in");
    if (root.members?.has("error") === true || (isError !== undefined && isError.value !== false) ||
      members?.get("suite")?.value !== SUITE || typeof sid !== "string" || typeof publicKey !== "string" ||
      expires === undefined || !/^[1-9][0-9]{0,3}$/.test(expires.text) || Number(expires.text) > MAX_LIFETIME_SECONDS) {
      throw badReply();
    }
    return { sid: decodeBase64URLFixed(sid, ID_BYTES), serverPublic: decodeBase64URLFixed(publicKey, KEY_BYTES), expiresIn: Number(expires.text) };
  } catch {
    throw badReply();
  }
}
