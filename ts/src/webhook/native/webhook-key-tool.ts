import { Code, JackError } from "../../core/errors.js";
import { TOOL_WEBHOOK_KEY } from "../../server/verify.js";
import type { NativeCall, NativeResult, NativeTools } from "../../server/verify.js";

export { TOOL_WEBHOOK_KEY };

/** The configured webhook JWK set and advisory egress ranges to publish. */
export interface WebhookKeyToolOptions {
  readonly signingKeys: { readonly keys: readonly unknown[] };
  readonly egressIpRanges?: readonly string[];
}

/** The JWK members the R7.3 profile reads; all of them are public strings. */
const PUBLIC_JWK_MEMBERS = ["kty", "crv", "x", "kid", "alg", "use"] as const;

/** Drops every other member (a private `d`, for example) and every entry that is not an object. */
function publicJwks(keys: readonly unknown[]): Record<string, string>[] {
  return keys
    .filter((key): key is Record<string, unknown> => typeof key === "object" && key !== null && !Array.isArray(key))
    .map((key) => Object.fromEntries(PUBLIC_JWK_MEMBERS.flatMap((name) => {
      const value = Object.hasOwn(key, name) ? key[name] : undefined;
      return typeof value === "string" ? [[name, value] as const] : [];
    })));
}

/** Publishes the public part of the configured key set. A receiver MAY require the R7.6 cross-check with the Server Card.
 * The tool does not read the card: the caller must configure a subset of the published card keys. */
export class WebhookKeyTool implements NativeTools {
  constructor(private readonly options: WebhookKeyToolOptions) {}

  /** Returns the public members of the configured JWKs, and only to an authenticated caller. */
  call(c: NativeCall): NativeResult {
    if (c.caller === undefined || c.tool !== TOOL_WEBHOOK_KEY) {
      throw new JackError(403, Code.OPERATION_DENIED, "operation is not permitted");
    }
    const { signingKeys, egressIpRanges = [] } = this.options;
    return {
      structured: {
        webhook_key: {
          signing_keys: { keys: publicJwks(signingKeys.keys) },
          egress_ip_ranges: egressIpRanges,
        },
      },
    };
  }
}
