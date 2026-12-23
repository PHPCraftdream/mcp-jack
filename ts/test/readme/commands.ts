import { runCommand } from "mcp-jack/commands";

export async function admin(args: readonly string[]): Promise<void> {
  process.exitCode = await runCommand(args, { program: "my-tool admin", stdout: process.stdout, stderr: process.stderr });
}
