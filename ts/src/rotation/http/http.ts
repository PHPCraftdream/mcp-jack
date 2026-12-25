import { parseRequestAuth } from "../../core/auth-header.js";
import { RequestChannel, exemptCall } from "../../client/encryption/channel.js";
import { ClientSessions } from "../../client/encryption/sessions.js";
import { RESPONSE_OVERHEAD_BYTES } from "../../enc1/codec.js";
import { OPEN_VERIFIED_BODY } from "../../enc1/hooks.js";
import { encryptionMode } from "../../enc1/mode.js";
import type { EncryptionMode } from "../../enc1/mode.js";
import { randomNonce, signRequest } from "../../client/signing/auth.js";
import type { Signer } from "../../client/signing/signer.js";
import { checkDestination } from "../../client/transport/url-policy.js";
import { JackError } from "../../core/errors.js";
import { RotationController } from "../trust-store/controller.js";
import type { RotationRefreshResult, RotationResponse } from "../trust-store/controller.js";
import { RotationDeadline, exchange, requestError } from "./http-wire.js";
import { RotationError, ROTATION_MAX_ORDINAL } from "../wire/record.js";
import { ROTATION_MAX_RETAINED_KEYS } from "../wire/chain.js";
import { RotationTrustStore } from "../trust-store/store.js";
import { encodeRotationTrustSnapshot } from "../snapshot/trust-json.js";
import type { RotationTrustSnapshot } from "../snapshot/trust.js";

export interface RotationHTTPReply {
  readonly status: number;
  readonly body: Uint8Array;
}

function mapped(error: unknown): JackError {
  return requestError(error instanceof JackError || error instanceof RotationError ? error.code : "rotation_request_unavailable");
}

function capacity(snapshot: RotationTrustSnapshot, now: number): void {
  if (snapshot.revision < 1 || snapshot.revision > ROTATION_MAX_ORDINAL || snapshot.keys.length > ROTATION_MAX_RETAINED_KEYS) throw requestError("rotation_state_changed");
  let pending = 0;
  let retired = 0;
  for (const key of snapshot.keys) {
    if (key.notBefore > now) pending++;
    else if (key.knownCutoff !== null && key.knownCutoff <= now) retired++;
  }
  if (pending > 128 || retired > 1024) throw requestError("rotation_state_changed");
}

export interface RotationHTTPOptions {
  /** Candidate session encryption enc1; default "off". Unknown values are refused. */
  readonly encryption?: EncryptionMode;
}

/** Candidate single-attempt POST client; the caller owns the store and explicit refresh. */
export class RotationHTTPClient {
  private readonly controller: RotationController;
  private readonly endpoint: URL;
  private readonly target: string;
  private readonly profile: Pick<RotationTrustSnapshot, "binding" | "window" | "checkpoint">;
  readonly #sessions: ClientSessions | undefined;

  constructor(private readonly store: RotationTrustStore, private readonly signer: Signer, private readonly timeoutMs: number,
    options: RotationHTTPOptions = {}) {
    const mode = encryptionMode(options.encryption, "jack client: encryption");
    this.#sessions = mode === "off" ? undefined : new ClientSessions(mode);
    try {
      if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) throw requestError("rotation_state_unknown");
      const snapshot = store.snapshot().snapshot;
      this.profile = Object.freeze({ binding: snapshot.binding, window: snapshot.window, checkpoint: snapshot.checkpoint });
      const raw = this.profile.binding.endpoint;
      checkDestination(raw, mode);
      this.endpoint = new URL(raw);
      const authority = /^[A-Za-z]+:\/\/[^/?#]+/.exec(raw)?.[0];
      if (authority === undefined) throw requestError("rotation_state_unknown");
      const suffix = raw.slice(authority.length).split("#", 1)[0] ?? "";
      this.target = suffix.startsWith("/") ? suffix : "/" + suffix;
      this.controller = new RotationController(store);
    } catch (error) {
      throw requestError(error instanceof JackError || error instanceof RotationError ? error.code : "rotation_state_unknown");
    }
  }

  private encoded(snapshot: RotationTrustSnapshot): Buffer {
    return Buffer.from(encodeRotationTrustSnapshot(snapshot, this.profile.binding, this.profile.window, this.profile.checkpoint));
  }

  /**
   * The one request of a call, inside a session when encryption is on: then the
   * session is opened first, and `encryption_session_unknown` is answered by one
   * new session and one resend.
   */
  private async send(body: Uint8Array, limit: number, deadline: RotationDeadline, expected?: RotationTrustSnapshot): Promise<RotationResponse> {
    const sessions = this.#sessions;
    if (!(body instanceof Uint8Array) || body.length > 1024 * 1024) throw requestError("rotation_result_invalid");
    if (sessions === undefined || exemptCall("POST", body)) return this.post(body, limit, deadline, expected);
    // The session is awaited first, so the caller's buffer is copied now.
    const plain = Buffer.from(body);
    for (let attempt = 0; ; attempt++) {
      const owner = { aud: this.profile.binding.aud, kid: this.signer.kid(), endpoint: this.profile.binding.endpoint, serverKid: this.profile.checkpoint.kid };
      const lease = await sessions.lease({ ...owner,
        signal: deadline.controller.signal,
        send: async (args) => {
          const call = Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
            params: { name: "jack.session.open", arguments: args } }));
          const reply = await this.post(call, 64 * 1024, deadline);
          // Verified with the rotation-known server keys, like every other answer.
          return { status: reply.status, body: this.controller.verifyResponse(reply), requestSig: reply.requestSignature };
        } });
      if (lease === undefined) {
        const response = await this.post(plain, limit, deadline, expected);
        if (response.status === 403) sessions.notePlainAnswer(owner, response.status, this.controller.verifyResponse(response));
        return response;
      }
      const channel = RequestChannel.seal(lease, "POST", this.target, [["mcp-protocol-version", "2025-11-25"]], plain);
      const response = await this.post(channel.envelope, limit + RESPONSE_OVERHEAD_BYTES, deadline, expected, true);
      const open = (status: number, verified: Uint8Array): Uint8Array => {
        const opened = channel.open(response.requestSignature, status, new Headers(), verified).body;
        channel.close();
        if (opened.length > limit) throw requestError("rotation_result_invalid");
        return opened;
      };
      if (response.status === 409 && attempt === 0) {
        const verified = this.controller.verifyResponse(response);
        if (channel.open(response.requestSignature, response.status, new Headers(), verified).sessionUnknown) {
          channel.close();
          continue;
        }
      }
      return { ...response, [OPEN_VERIFIED_BODY]: open };
    }
  }

  private async post(body: Uint8Array, limit: number, deadline: RotationDeadline, expected?: RotationTrustSnapshot,
    encrypted = false): Promise<RotationResponse> {
    deadline.check();
    const owned = Buffer.from(body);
    const snapshot = this.store.snapshot().snapshot;
    if (expected !== undefined && !this.encoded(snapshot).equals(this.encoded(expected))) throw requestError("rotation_state_changed");
    const clock = this.store.checkSnapshotClock(snapshot);
    capacity(snapshot, clock.highWater);
    const header = signRequest(this.signer, this.profile.binding.aud, "POST", this.target, owned, randomNonce(), clock.highWater);
    const auth = parseRequestAuth([header]);
    // Signer callback must not send a request after the store lifetime is lost.
    const dispatch = this.store.checkSnapshotClock(snapshot);
    capacity(snapshot, dispatch.highWater);
    if (Math.abs(dispatch.highWater - auth.ts) > this.profile.window) throw requestError("timestamp_out_of_window");
    deadline.check();
    return exchange(this.endpoint, this.target, header, auth.sig, owned, limit, deadline, encrypted);
  }

  /** Exactly one POST; an ordinary response does not extend trust automatically. */
  async call(body: Uint8Array, signal?: AbortSignal): Promise<RotationHTTPReply> {
    const deadline = new RotationDeadline(this.timeoutMs, signal);
    try {
      const response = await this.send(body, 1024 * 1024, deadline);
      deadline.check();
      const verified = this.controller.verifyResponse(response);
      deadline.check();
      return Object.freeze({ status: response.status, body: verified });
    } catch (error) { throw mapped(error); }
    finally { deadline.close(); }
  }

  /** One explicit page from the ACKed cursor; no pagination/retry. */
  async refresh(signal?: AbortSignal): Promise<RotationRefreshResult> {
    const deadline = new RotationDeadline(this.timeoutMs, signal);
    try {
      deadline.check();
      const snapshot = this.store.snapshot().snapshot;
      const body = Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "jack.server.key", arguments: { after_ordinal: snapshot.head.ordinal, after_hash: snapshot.head.hash } } }));
      const response = await this.send(body, 256 * 1024, deadline, snapshot);
      deadline.check();
      const result = this.controller.acceptRefresh(response, 1, snapshot.head);
      deadline.check();
      return result;
    } catch (error) { throw mapped(error); }
    finally { deadline.close(); }
  }
}
