import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, sep } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { COMMANDS, parseArguments } from "../../src/commands/grammar.js";
import { commandNames, commandNamesFor, runCommand } from "../../src/commands/index.js";
import { HANDLERS } from "../../src/commands/handlers.js";
import type { CommandGroup } from "../../src/commands/index.js";
import { HELP, MESSAGES } from "../../src/commands/messages.js";
import { fixture } from "../support/fixtures/index.js";
import { privateDirectory, run } from "./support.js";
import type { Ran } from "./support.js";

interface Contract {
  default_program: string;
  commands: { name: string; role?: string[]; options: { name: string; kind: string; required: boolean; min?: number; max?: number }[] }[];
  help: string[];
  messages: Record<string, string>;
  argument_cases: { id: string; args: string[]; accepted: boolean }[];
  selections: { groups: CommandGroup[]; names: string[]; help: string[] }[];
  group_cases: { id: string; groups: CommandGroup[]; args: string[]; accepted: boolean }[];
}

const contract = fixture("commands.json") as unknown as Contract;
const windows = process.platform === "win32";
const P = windows ? "C:\\private\\file" : "/private/file";
const S = windows ? "\\" : "/";
const substitute = (text: string): string => text.replaceAll("{P}", () => P).replaceAll("{S}", () => S);

test("command list and option grammar equal the contract", () => {
  assert.deepEqual([...commandNames], contract.commands.map((command) => command.name));
  assert.ok(Object.isFrozen(commandNames));
  assert.deepEqual(
    COMMANDS.map(({ name, roles, options }) => ({ name, roles, options: options.map((o) => ({ ...o })) })),
    contract.commands.map(({ name, role, options }) => ({ name, roles: role,
      options: options.map((o) => ({ name: o.name, kind: o.kind, required: o.required,
        ...(o.min === undefined ? {} : { min: o.min, max: o.max }) })) })));
});

test("every command of the contract has a handler and no handler is left over", () => {
  assert.deepEqual(Object.keys(HANDLERS).sort(), contract.commands.map((command) => command.name).sort());
  for (const handler of Object.values(HANDLERS)) assert.equal(typeof handler, "function");
});

test("help and messages equal the contract", async () => {
  assert.deepEqual([...HELP], contract.help);
  assert.deepEqual({ ...MESSAGES }, contract.messages);
  const text = contract.help.map((line) => line.replaceAll("{program}", contract.default_program) + "\n").join("");
  for (const word of ["help", "--help"]) assert.deepEqual(await run(word), { status: 0, out: text, err: "" });
});

for (const entry of contract.argument_cases) {
  test(`argument case ${entry.id}`, async () => {
    const args = entry.args.map(substitute);
    if (entry.accepted) {
      assert.equal(parseArguments(args).command, args[0]);
    } else {
      assert.deepEqual(await run(...args), { status: 1, out: "", err: "jack: invalid command or options; see help\n" });
    }
  });
}

test("JavaScript number and end-of-text traps are refused", () => {
  const base = ["user-create", "--config", P, "--public", P, "--name", "dave", "--admin", "true"];
  for (const value of ["1\n", "１", "١", "Infinity", "0b1", "1e1", " 1"]) {
    assert.throws(() => parseArguments([...base, "--not-after", value]), { failure: "usage" }, JSON.stringify(value));
  }
  assert.throws(() => parseArguments(["user-list", "--config", `${P}\ud800`]), { failure: "usage" });
  assert.throws(() => parseArguments(["server-key-announce", "--config", P, "--reference", "\udc00", "--kid", "A".repeat(43)]), { failure: "usage" });
});

test("program label rule, output failures and a promise that never rejects", async () => {
  let err = "";
  let help = "";
  const stderr = { write: (text: string) => { err += text; } };
  const quiet = { write: () => false };
  assert.equal(await runCommand(["help"], { program: "a".repeat(64), stdout: quiet, stderr }), 0);
  assert.equal(err, "");
  for (const program of [" x", "x ", "a".repeat(65), "é", "a\n", "a\tb"]) {
    err = "";
    assert.equal(await runCommand(["help"], { program, stdout: quiet, stderr }), 1);
    assert.equal(err, "jack: invalid command or options; see help\n", JSON.stringify(program));
  }
  help = "";
  assert.equal(await runCommand(["help"], { program: "", stdout: { write: (text) => { help += text; } }, stderr }), 0);
  assert.ok(help.startsWith("jack keygen "), "an empty label means jack");
  err = "";
  const broken = { write: () => { throw new Error("closed"); } };
  assert.equal(await runCommand(["help"], { program: "my tool $&", stdout: broken, stderr }), 1);
  assert.equal(err, "my tool $&: invalid configuration or private storage\n");
  assert.equal(await runCommand(["nope"], { stdout: quiet, stderr: broken }), 1);
  assert.equal(await runCommand(null as never, null as never), 1);
});

test("the package root does not load the commands", () => {
  const root = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../../src/index.js"), "utf8");
  assert.doesNotMatch(root, /commands/);
});

const refusal = { status: 1, out: "", err: "jack: invalid command or options; see help\n" };
const textOf = (lines: readonly string[]): string => lines.map((line) => line.replaceAll("{program}", "jack") + "\n").join("");

async function runFor(groups: readonly CommandGroup[] | undefined, ...args: string[]): Promise<Ran> {
  let out = "";
  let err = "";
  const status = await runCommand(args, { ...(groups === undefined ? {} : { groups }),
    stdout: { write: (text) => { out += text; } }, stderr: { write: (text) => { err += text; } } });
  return { status, out, err };
}

test("names and help of every selection equal the contract", async () => {
  for (const { groups, names, help } of contract.selections) {
    assert.deepEqual([...commandNamesFor(groups)], names, groups.join());
    assert.deepEqual([...commandNamesFor([...groups].reverse())], names, groups.join());
    for (const word of ["help", "--help"]) {
      assert.deepEqual(await runFor(groups, word), { status: 0, out: textOf(help), err: "" }, groups.join());
    }
  }
});

test("no choice means every group", async () => {
  for (const groups of [undefined, []]) {
    assert.deepEqual([...commandNamesFor(groups)], [...commandNames]);
    assert.deepEqual(await runFor(groups, "help"), { status: 0, out: textOf(contract.help), err: "" });
  }
});

for (const entry of contract.group_cases) {
  test(`group case ${entry.id}`, async (context) => {
    const dir = privateDirectory(context);
    // An accepted command names a missing directory; a refused one could create its files.
    const path = entry.accepted ? join(dir, "absent", "file") : join(dir, "file");
    const ran = await runFor(entry.groups, ...entry.args.map((a) => a.replaceAll("{P}", () => path).replaceAll("{S}", () => sep)));
    if (!entry.accepted) assert.deepEqual(ran, refusal);
    else if (entry.args[0] === "help" || entry.args[0] === "--help") {
      assert.deepEqual({ status: ran.status, err: ran.err }, { status: 0, err: "" });
    } else assert.deepEqual(ran, { status: 1, out: "", err: "jack: invalid configuration or private storage\n" });
    assert.deepEqual(readdirSync(dir), []);
  });
}

test("a choice that is not a list of known groups fails every call", async () => {
  const choices: unknown[] = ["client", null, 1, {}, new Set(["client"]), ["Client"], [""], [undefined], new Array(1)];
  for (const [index, choice] of choices.entries()) {
    const groups = choice as CommandGroup[];
    assert.deepEqual(await runFor(groups, "help"), refusal, `choice ${index}`);
    assert.deepEqual([...commandNamesFor(groups)], [], `choice ${index}`);
  }
});
