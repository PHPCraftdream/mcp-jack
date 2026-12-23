/** SDK-private property keys that connect encryption to the pipelines without widening their public options. */

/** StreamVerifyOptions: decrypts verified `message` values. */
export const FRAME_OPENER = Symbol("mcp-jack.enc1.frame-opener");
/** StreamSignerOptions: encrypts `message` values before they are signed. */
export const FRAME_SEALER = Symbol("mcp-jack.enc1.frame-sealer");
/** RotationResponseKeyRequest: the plaintext of a signed envelope, for the server-key page check. */
export const SIGNED_PLAINTEXT = Symbol("mcp-jack.enc1.signed-plaintext");
/** RotationResponse: decrypts the body once its signature has been verified. */
export const OPEN_VERIFIED_BODY = Symbol("mcp-jack.enc1.open-verified-body");
/** VerifyRequest: the server's handling of one request between authentication and dispatch. */
export const ENCRYPTION_GATE = Symbol("mcp-jack.enc1.gate");

export interface FrameOpener {
  /** Called once with the sid of the verified open header. */
  start(sid: string): void;
  /** The decrypted data value, or undefined when the frame must be refused. */
  open(seq: number, data: string): string | undefined;
  close(): void;
}

export interface FrameSealer {
  seal(seq: number, data: string): string;
  close(): void;
}
