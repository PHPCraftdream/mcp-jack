// Shared by the programs of interop/encryption/contract.md.
import type { EncryptionMode } from "../../enc1/mode.js";

export function fail(error: unknown): never {
  process.stderr.write(`encryption interop: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
  throw error;
}

/** `--name value` pairs. */
export function flags(): (name: string, fallback?: string) => string {
  const argv = process.argv.slice(2);
  return (name, fallback) => {
    const at = argv.indexOf(`--${name}`);
    const value = at < 0 ? fallback : argv[at + 1];
    return value ?? fail(`missing --${name}`);
  };
}

export function modeOf(value: string): EncryptionMode {
  return value === "off" || value === "optional" || value === "required" ? value : fail(`unknown --encryption ${value}`);
}

export const emit = (value: unknown): void => {
  process.stdout.write(`${JSON.stringify(value)}\n`);
};
