/**
 * Conformance kit clause engine: clause ID sets, the pass/skip/fail reporter
 * and deterministic fixture helpers shared by the run functions.
 *
 * Contract (kit contract v1.0, design doc section 7): a run function takes a
 * tiny runner-agnostic assert callback, an injected clock and the PUBLIC skip
 * channel `opts.onSkip`. Every failure names its clause ID: the failure is
 * reported through `t.fail("<CLAUSE-ID>: <reason>")` and then thrown as a
 * {@link KitFailure} carrying the same clause ID, so the message always
 * begins with the clause ID even if a consumer's `fail` implementation does
 * not throw. Skips go to `onSkip(clauseID, reason)` — never to a log only;
 * a conformance claim must be derivable from `onSkip` callbacks alone.
 */
import { encodeBase64URL, keyId } from "../core/encoding.js";

/** Version of the kit clause contract reported by every kit run (design section 7). */
export const KIT_CONTRACT_VERSION = "1.0";

/** The StateStore lane clause IDs executed by `runStateStore` (SS-8 skipped as N/A in TS, SS-11 retired). */
export const SS_CLAUSE_IDS = [
  "SS-1", "SS-2", "SS-3", "SS-4", "SS-5", "SS-6", "SS-7", "SS-8", "SS-9", "SS-10", "SS-12",
] as const;

/** The durable nonce admission lane clause IDs executed by `runNonceDurable`. */
export const DURABLE_NA_CLAUSE_IDS = [
  "NA-1", "NA-2", "NA-3", "NA-4", "NA-5", "NA-6", "NA-7", "NA-8", "NA-9", "NA-10", "NA-11", "NA-12",
] as const;

/**
 * Runner-agnostic assertion surface: three two-line adapters cover
 * `node:test`/`assert`, vitest and jest. `fail` MUST throw (declared
 * `never`); all other methods report and throw on mismatch like their
 * runner's native assertion.
 */
export interface ConformanceAssert {
  equal(actual: unknown, expected: unknown, msg?: string): void;
  ok(value: unknown, msg?: string): void;
  fail(msg: string): never;
}

/** Public skip channel: called once per skipped clause ID with the reason. */
export type SkipReport = (clauseID: string, reason: string) => void;

/** Run options. `onSkip` is the public skip channel; conformance claims MUST pass a non-nil one. */
export interface RunOptions {
  /** Clause ID allow-list; `undefined` or "all" runs everything. IDs excluded by `only` are neither executed, reported as skipped, nor listed in the run summary. */
  only?: string[] | "all";
  onSkip?: SkipReport;
  /**
   * Receives the {@link RunSummary} once the run COMPLETES (kit contract
   * v1.0, design section 7); the same summary is also the run function's
   * resolved value. Not called on a failed run — a failed run rejects with
   * a clause-ID diagnostic instead.
   */
  onSummary?: (summary: RunSummary) => void;
}

/** One clause verdict in a {@link RunSummary}. */
export interface ClauseVerdict {
  clauseID: string;
  reason: string;
}

/**
 * Runner-agnostic result of one kit run (design sections 7 and 4.4.5):
 * contract version, executed tier and the EXACT executed/skipped clause IDs.
 * `executed` lists clause IDs that ran and passed, in execution order;
 * `skipped` lists every explicitly skipped ID with its reason (capability
 * opt-outs, N/A declarations, absent reopen hooks). IDs excluded by `only`
 * appear in NEITHER list. Exceptions: NA-9's replay half, NA-11's forward
 * half and NA-1's first-use half may EXECUTE while an optional/partial half
 * is skipped for lack of a capability, for lack of any nonnegative lower
 * sample (NA-11 at clock base 0) or because the receipt envelope is not
 * observable through the public seam (NA-1, stable reason
 * `NA1_RECEIPT_ENVELOPE_SKIP_REASON`) — in that case the clause ID appears
 * in BOTH `executed` and `skipped` (the skip
 * is the half, never a silent pass).
 */
export interface RunSummary {
  /** Kit clause contract version (design section 7). */
  kitContract: string;
  /** Executed tier: "core" (StateStore lane) or "durable" (durable nonce admission lane). */
  tier: "core" | "durable";
  /** Clause IDs that ran and passed, in execution order. */
  executed: string[];
  /** Explicitly skipped clause IDs with reasons (including NA-1's receipt-envelope, NA-9's/NA-11's optional-half skips, which may coexist with an executed entry). */
  skipped: ClauseVerdict[];
}

/** Internal sentinel: thrown by Reporter.skipClause to abort a clause body as SKIPPED (never executed). */
class SkipAbort extends Error {}

/** A clause failure carrying its clause ID; thrown after the assert callback reported it. */
export class KitFailure extends Error {
  constructor(
    readonly clauseID: string,
    readonly reason: string,
    /** The error thrown by the consumer's assert callback, if it threw one. */
    readonly callbackError?: unknown,
  ) {
    super(`${clauseID}: ${reason}`);
    this.name = "KitFailure";
  }
}

/** One reporter per run function: skips are recorded and mirrored to onSkip; failures go through the assert callback. */
export class Reporter {
  private readonly skipped = new Map<string, string>();
  private readonly executedIds: string[] = [];

  constructor(private readonly t: ConformanceAssert, private readonly opts: RunOptions) {}

  /** True when the clause is selected by the `only` filter. */
  shouldRun(clauseID: string): boolean {
    const only = this.opts.only;
    return only === undefined || only === "all" || only.includes(clauseID);
  }

  /** Records and reports one skipped clause ID with its reason (public channel + summary). */
  skip(clauseID: string, reason: string): void {
    this.skipped.set(clauseID, reason);
    this.opts.onSkip?.(clauseID, reason);
  }

  /**
   * Records a skip and aborts the enclosing clause body as SKIPPED (thrown
   * sentinel caught by runClause) — the clause is NEVER recorded executed.
   * Use inside a clause body for mid-body capability skips (e.g. malformed
   * optional hooks); use skip() when execution never started.
   */
  skipClause(clauseID: string, reason: string): never {
    this.skip(clauseID, reason);
    throw new SkipAbort(clauseID);
  }

  /** Records one executed-and-passed clause ID (called by runClause on success). */
  pass(clauseID: string): void {
    this.executedIds.push(clauseID);
  }

  /** Builds the run summary (tier "core" or "durable"); NA-1/NA-9/NA-11 may legitimately appear in both lists. */
  summary(tier: "core" | "durable"): RunSummary {
    return {
      kitContract: KIT_CONTRACT_VERSION,
      tier,
      executed: [...this.executedIds],
      skipped: [...this.skipped.entries()].map(([clauseID, reason]) => ({ clauseID, reason })),
    };
  }

  /**
   * Reports one clause failure through the assert callback with the message
   * "<CLAUSE-ID>: <reason>", then ALWAYS throws exactly one KitFailure with
   * the same clause ID — even when the consumer's `fail` itself throws (a
   * standard assert adapter throws AssertionError; that error is captured on
   * the KitFailure), so the run produces exactly one clause diagnostic and
   * the failure can never be mistaken for a setup error or another clause's
   * failure.
   */
  fail(clauseID: string, reason: string): never {
    let callbackError: unknown;
    try {
      this.t.fail(`${clauseID}: ${reason}`);
    } catch (error) {
      callbackError = error;
    }
    throw new KitFailure(clauseID, reason, callbackError);
  }
}

/** Runs one clause body; success records an executed verdict. Assert-callback failures whose message already begins with the clause ID (the kit prefixes every t.equal/t.ok message) are converted to a KitFailure WITHOUT a second diagnostic; any other unexpected error is reported as that clause's failure, never as a setup crash. */
export async function runClause(r: Reporter, clauseID: string, body: () => void | Promise<void>): Promise<void> {
  try {
    await body();
    r.pass(clauseID);
  } catch (error) {
    if (error instanceof SkipAbort) return; // skipped: reported via onSkip, never executed
    if (error instanceof KitFailure) throw error;
    const message = error instanceof Error ? error.message : String(error);
    if (message.startsWith(`${clauseID}: `)) {
      // The assert callback already emitted the clause-prefixed diagnostic;
      // wrap it once, preserving the exact message, and never re-report.
      throw new KitFailure(clauseID, message.slice(clauseID.length + 2), error);
    }
    r.fail(clauseID, `unexpected error: ${message}`);
  }
}

/** Runtime guard: a reopenable fixture is usable when reopen() and dispose() are callable. */
export function isUsableReopenable(fixture: unknown): boolean {
  return (
    typeof fixture === "object" && fixture !== null &&
    typeof (fixture as { reopen?: unknown }).reopen === "function" &&
    typeof (fixture as { dispose?: unknown }).dispose === "function"
  );
}

/** Best-effort disposal of any object with a callable dispose (malformed fixtures included). */
export async function disposeIfCallable(fixture: unknown): Promise<void> {
  const disposable = fixture as { dispose?: unknown } | undefined | null;
  if (typeof disposable?.dispose === "function") {
    await disposeQuietly(disposable as { dispose(): void | Promise<void> });
  }
}

/**
 * Best-effort instance cleanup: disposal is attempted exactly ONCE here.
 * Retry budget accounting (Go robustness): the strict close at a reopen
 * transition is the FIRST attempt; a failed strict close is followed by this
 * single cleanup retry — never more. For ordinary cleanup (no prior strict
 * failure) one attempt is sufficient. Disposal errors never mask a clause
 * verdict (never turn a failure into a pass, or a pass into a failure).
 */
export async function disposeQuietly(instance: { dispose(): void | Promise<void> }): Promise<void> {
  try {
    await instance.dispose();
  } catch {
    // Single quiet attempt: no further retries (the strict transition, when
    // present, already consumed the first attempt budget).
  }
}

/** Deterministic pseudo-random bytes derived from an integer seed (kit fixture material, never crypto-quality). */
export function kitBytes(seed: number, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let x = (seed >>> 0) * 2654435761 + 1013904223;
  for (let i = 0; i < length; i++) {
    x = (x * 1103515245 + 12345) >>> 0;
    out[i] = (x >>> 24) & 0xff;
  }
  return out;
}

/** Deterministic valid base64url fixture string of exactly `length` decoded bytes. */
export function kitB64(seed: number, length: number): string {
  return encodeBase64URL(kitBytes(seed, length));
}

/**
 * A fixed, valid Ed25519 public key (RFC 8032 test 1 vector) used by the
 * SS-10 persistent-store fixtures: state-file loaders validate kid/publicKey
 * binding and point validity, so the seeded key must be a real key.
 */
export const SS10_PUBLIC_KEY: Uint8Array = Uint8Array.from({
  length: 32,
}, (_v, i) => parseInt(
  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".slice(i * 2, i * 2 + 2),
  16,
));

/** The kid bound to {@link SS10_PUBLIC_KEY} (base64url(SHA-256(public key))). */
export const SS10_KID = keyId(SS10_PUBLIC_KEY);

/**
 * A second fixed, valid Ed25519 public key (RFC 8032 test 2 vector) for the
 * multi-key state probes (SS-5 ordering / SS-9 pre-state): state-file loaders
 * validate kid = keyId(publicKey), so every seeded key must be a real,
 * bound key pair.
 */
export const SS5_PUBLIC_KEY: Uint8Array = Uint8Array.from({
  length: 32,
}, (_v, i) => parseInt(
  "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c".slice(i * 2, i * 2 + 2),
  16,
));

/** The kid bound to {@link SS5_PUBLIC_KEY}. */
export const SS5_KID = keyId(SS5_PUBLIC_KEY);
