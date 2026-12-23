/** The one setting of spec/candidate/session-encryption.md section 5, shared by client and server. */

/** `off` (default), `optional` or `required`. */
export type EncryptionMode = "off" | "optional" | "required";

/** Absent is `off`; anything else unknown is a construction error, never a silent `off`. */
export function encryptionMode(value: unknown, where: string): EncryptionMode {
  if (value === undefined) return "off";
  if (value === "off" || value === "optional" || value === "required") return value;
  throw new Error(`${where} must be "off", "optional" or "required"`);
}
