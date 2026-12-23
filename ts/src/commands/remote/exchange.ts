/**
 * Exactly one POST under one deadline that covers connect, headers and body. node:http with a fresh
 * agent follows no redirect, uses no proxy, decodes no content and leaves no pooled socket.
 */
import { request as httpRequest } from "node:http";
import type { ClientRequest, IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";

export const MAX_RESPONSE_BYTES = 1 << 20;

export interface Reply {
  /** Undefined when no response status arrived. */
  readonly status: number | undefined;
  /** Received header lines as name, value pairs; undefined unless the whole body arrived within the cap. */
  readonly answer: { readonly rawHeaders: readonly string[]; readonly body: Buffer } | undefined;
}

export function post(url: URL, target: string, headers: Readonly<Record<string, string>>, body: Uint8Array, timeoutMs: number,
  maxBytes = MAX_RESPONSE_BYTES): Promise<Reply> {
  return new Promise<Reply>((resolve) => {
    let status: number | undefined;
    let request: ClientRequest | undefined;
    let settled = false;
    const chunks: Buffer[] = [];
    const finish = (rawHeaders?: readonly string[]): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      request?.destroy();
      resolve({ status, answer: rawHeaders === undefined ? undefined : { rawHeaders, body: Buffer.concat(chunks) } });
      for (const chunk of chunks) chunk.fill(0);
    };
    const fail = (): void => finish();
    const timer = setTimeout(fail, timeoutMs);
    const respond = (response: IncomingMessage): void => {
      status = response.statusCode;
      let total = 0;
      response.on("data", (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxBytes) fail();
        else if (!settled) chunks.push(chunk);
      });
      response.on("end", () => finish(response.complete ? response.rawHeaders : undefined));
      response.on("error", fail);
      response.on("close", fail);
    };
    try {
      const secure = url.protocol === "https:";
      const options = {
        host: url.hostname.replace(/^\[|\]$/g, ""),
        port: url.port === "" ? (secure ? 443 : 80) : Number(url.port),
        method: "POST",
        path: target,
        headers: { ...headers, Host: url.host, "Content-Length": String(body.length), Connection: "close" },
        agent: false as const,
        maxHeaderSize: 16384,
      };
      request = secure
        ? httpsRequest({ ...options, minVersion: "TLSv1.2", rejectUnauthorized: true }, respond)
        : httpRequest(options, respond);
      request.on("upgrade", (response, socket) => {
        status = response.statusCode;
        socket.destroy();
        fail();
      });
      request.on("error", fail);
      request.on("close", () => {
        // A response that arrived settles through its own events.
        if (status === undefined) fail();
      });
      request.end(body);
    } catch {
      fail();
    }
  });
}
