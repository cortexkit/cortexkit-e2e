#!/usr/bin/env bun
/**
 * Walks `ck setup` page by page in a terminal, as a person does who has just rented a server.
 *
 *   bun stack/setup-by-hand.ts --packages <folder> --ck <test-support ck> [--with ck-claustrum=/path/to/build]...
 *
 * run.ts answers all questions with flags, among them where the vault's key lies, so it sees none
 * of these pages. Nobody has opened a keyring on such a server, and Setup asks for a password for
 * the vault instead. After each restart of the computer the vault waits for that password.
 *
 * It needs what run.ts needs, and tmux.
 */
import { randomBytes } from "node:crypto";
import { resolve } from "node:path";
import { parseArgs } from "node:util";

import { must, shell, USER } from "./computer.js";
import { check, failures, freshUser, LIST_ENVIRONMENT, modules, serve, waitForAll } from "./install.js";
import { Terminal } from "./terminal.js";

const SETUP_LIMIT_MS = 600_000;
// Setup draws a page in several steps, so a key that comes at once can be lost.
const PAGE_MS = 1_500;

const TMUX = `tmux -L ${USER}`;
const screen = (): string => shell(`${TMUX} capture-pane -p -t setup`, USER).output;
const press = (...keys: string[]): void => void must(`${TMUX} send-keys -t setup ${keys.map((key) => `'${key}'`).join(" ")}`, USER);
const titleOf = (text: string): string | undefined => /╭─ (.+?) ─/.exec(text)?.[1];

/** Goes through Setup's pages and takes what each one suggests. Returns the pages' titles and Setup's last words. */
async function walk(loginPassword: string, vaultPassword: string): Promise<{ titles: string[]; ending: string }> {
  must(`${TMUX} new-session -d -s setup -x 110 -y 45 && ${TMUX} send-keys -t setup 'export LANG=C.UTF-8 SUBC_TEST_REAL_PROMPT=1 ${LIST_ENVIRONMENT}; clear; ./ck setup; echo "setup ended with $?"' Enter`, USER);
  const titles: string[] = [];
  let answered = "";
  for (const started = Date.now(); Date.now() - started < SETUP_LIMIT_MS; await Bun.sleep(PAGE_MS)) {
    const text = screen();
    if (/^setup ended with \d+/m.test(text)) return { titles, ending: text.trim() };
    const lastLine = text.trimEnd().split("\n").at(-1) ?? "";
    if (/^Password: *$/.test(lastLine)) { // Linux itself asks here, outside of Setup's pages.
      press(loginPassword, "Enter");
      continue;
    }
    // The line at the bottom names the keys once a page is ready for them.
    if (text === answered || !/select|close|apply|continue|written them down/.test(lastLine)) continue;
    const title = titleOf(text);
    if (title && titles.at(-1) !== title) titles.push(title);
    if (text.includes("Choose a password for your vault")) {
      for (const key of [vaultPassword, "Tab", vaultPassword]) {
        press(key);
        await Bun.sleep(500);
      }
    }
    press("Enter");
    answered = text;
  }
  throw new Error(`Setup stood still after the pages ${titles.join(", ")}. Its last page is ${titleOf(screen()) ?? "without a title"}.`);
}

/**
 * What a restart of the computer does to the vault: the kernel forgets the key of the open vault.
 * It keeps that key in the user's keyring, which outlives a logout.
 */
function restartComputer(): void {
  must("systemctl --user stop cortexkit-subc.service", USER);
  // keyctl(KEYCTL_CLEAR, KEY_SPEC_USER_KEYRING), without the package that brings the `keyctl` command.
  must(`python3 -c 'import ctypes, platform
number = {"x86_64": 250, "aarch64": 219}[platform.machine()]
raise SystemExit(ctypes.CDLL(None).syscall(number, 7, -4) != 0)'`, USER);
  must("systemctl --user start cortexkit-subc.service", USER);
}

/** Types a password into `ck auth unlock`. */
async function unlock(password: string): Promise<{ exitCode: number | null; said: string }> {
  return new Terminal("./ck auth unlock").converse([[/assword[^\n]*: ?/, password]], 60_000);
}

const { values } = parseArgs({ options: { packages: { type: "string" }, ck: { type: "string" }, with: { type: "string", multiple: true, default: [] } } });
if (!values.packages || !values.ck) throw new Error("usage: bun stack/setup-by-hand.ts --packages <folder> --ck <test-support ck> [--with name=path]...");
const replacements = Object.fromEntries(values.with.map((pair) => [pair.slice(0, pair.indexOf("=")), resolve(pair.slice(pair.indexOf("=") + 1))]));
const ck = resolve(values.ck);

const server = serve({ packages: resolve(values.packages), ck, replacements });
try {
  freshUser(ck);
  const loginPassword = randomBytes(8).toString("hex");
  const vaultPassword = randomBytes(10).toString("hex");
  must(`sudo chpasswd <<< '${USER}:${loginPassword}'`);

  const { titles, ending } = await walk(loginPassword, vaultPassword);
  shell(`${TMUX} kill-server`, USER);
  check("Setup ends well when a person takes what each page suggests", ending.includes("setup ended with 0"), `pages: ${titles.join(", ")}\n${ending}`);
  check("Setup says how to open the vault after a restart", ending.includes("ck auth unlock"));
  check("Setup made a recovery key", ending.includes("Recovery key: created"));
  check("Setup made it possible to ask whether it's the person", ending.includes("Verify it's you: set up"));
  const first = waitForAll(1);
  const count = modules().length;
  check(`all ${count} modules are healthy after ${first.seconds} s`, first.waiting.length === 0, first.waiting.join("\n"));

  restartComputer();
  await Bun.sleep(30_000);
  const locked = shell("./ck auth status", USER).output.split("\n")[0]!;
  check("after a restart of the computer the vault waits for its password", /locked/i.test(locked), locked);
  const wrong = await unlock("not the password");
  check("a wrong password doesn't open it", wrong.exitCode !== 0, wrong.said.slice(-400));
  const right = await unlock(vaultPassword);
  check("the right password opens it", right.exitCode === 0, right.said.slice(-400));
  const second = waitForAll(count);
  check(`all ${count} modules are healthy ${second.seconds} s after that`, second.waiting.length === 0, second.waiting.join("\n"));
} finally {
  server.stop();
}
console.log(failures.length === 0 ? "everything passed" : `${failures.length} failed: ${failures.join("; ")}`);
process.exit(failures.length === 0 ? 0 : 1);
