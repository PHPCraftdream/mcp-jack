/**
 * SDK-private: the bytes createSigningFetch verified, handed to the RPC client so it does not collect its
 * Response a second time. The array is referenced nowhere else (a Response copies its input) and is taken once.
 */
const bodies = new WeakMap<Response, Uint8Array>();

export function rememberVerifiedBody(response: Response, body: Uint8Array): void {
  bodies.set(response, body);
}

export function takeVerifiedBody(response: Response): Uint8Array | undefined {
  const body = bodies.get(response);
  bodies.delete(response);
  return body;
}
