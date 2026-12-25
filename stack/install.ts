/** What every test of a whole installation shares: its checks, its list of packages, its user and the modules' state. */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { must, shell, USER } from "./computer.js";
import { LIST_PUBLIC_KEY, packAll, serveList, type Target } from "./release-list.js";

/** Two runs at once on one computer each serve their own list of packages. */
const PORT = Number(process.env.CK_STACK_LIST_PORT ?? 8765);
const LIST_URL = `http://127.0.0.1:${PORT}`;
/** The unit that stands for the person's login. */
export const LOGIN_UNIT = `ck-stack-login-${USER}`;
export const READY_WAIT_MS = 300_000;

export const failures: string[] = [];
export function check(what: string, ok: boolean, detail = ""): void {
  console.log(`${ok ? "PASS" : "FAIL"}  ${what}${detail ? `\n      ${detail.replaceAll("\n", "\n      ")}` : ""}`);
  if (!ok) failures.push(what);
}

/** Runs a part that throws when it fails, and records it as one check. */
export async function attempt(what: string, part: () => Promise<void>): Promise<boolean> {
  const error = await part().then(() => "", (reason) => String(reason));
  check(what, error === "", error);
  return error === "";
}

/** What `ck` needs to install from this test's list, for a shell of the test user. */
export const LIST_ENVIRONMENT = `CK_RELEASE_INDEX_URL=${LIST_URL}/index.json CK_TEST_RELEASE_INDEX_PUBKEY=${LIST_PUBLIC_KEY}`;

/** Packs the programs and serves them. Call `stop` on the answer at the end. */
export function serve(programs: { packages: string; ck: string; replacements: Record<string, string>; desktop?: { archive: string; version: string } }): { stop(): void } {
  if (process.platform !== "linux") throw new Error("this installs a systemd user service, so it runs on Linux only");
  const shape = must(`${programs.ck} --ck-build-shape`).trim();
  if (shape !== "test-support: on") throw new Error(`${programs.ck} can't install from a test list (${shape})`);
  const target: Target = process.arch === "arm64" ? "linux-arm64" : "linux-x64";
  const folder = mkdtempSync(join(tmpdir(), "ck-stack-"));
  console.log(`packing ${target} from ${programs.packages}${Object.entries(programs.replacements).map(([name, path]) => `, ${name} from ${path}`).join("")}`);
  return serveList(packAll({ target, ...programs }, folder, LIST_URL), folder, PORT);
}

/** Creates the test user anew, logged in and with `ck` in its place. */
export function freshUser(ck: string): void {
  if (shell(`id ${USER}`).exitCode === 0) {
    // Deleting the user deletes its keys, and an account may have no other computer.
    const kept = shell(`sudo cat /home/${USER}/KEEP`);
    if (kept.exitCode === 0) throw new Error(`${USER} is still needed and stays: ${kept.output.trim()}`);
    shell("systemctl --user stop cortexkit-subc.service", USER);
    shell(`sudo systemctl stop ${LOGIN_UNIT}; sudo loginctl disable-linger ${USER}; sudo loginctl terminate-user ${USER}; sleep 2; sudo pkill -KILL -u ${USER}; sleep 1; sudo find /tmp /var/tmp -xdev -user ${USER} -delete; sudo rm -f /usr/share/polkit-1/actions/io.cortexkit.subc.elevate.u$(id -u ${USER}).policy; sudo userdel -rf ${USER}`);
  }
  // The person is logged in, as over SSH, until LOGIN_UNIT is stopped.
  must(`sudo useradd -m -s /bin/bash ${USER} && sudo systemd-run --quiet --collect --unit=${LOGIN_UNIT} -p PAMName=login -p User=${USER} sleep infinity`);
  // As on a rented server: administrator rights, but no password.
  must(`sudo tee /etc/sudoers.d/${USER} <<< '${USER} ALL=(ALL) NOPASSWD: ALL'`);
  must(`for i in $(seq 1 30); do sudo test -S /run/user/$(id -u ${USER})/bus && exit 0; sleep 1; done; exit 1`);
  // Where the public installer puts `ck` before it starts Setup, with its folder permissions;
  // other programs look for it there.
  must(`install -m 644 ${ck} /tmp/ck-stack-ck`);
  must(`umask 077 && mkdir -p ~/.local/share/cortexkit && mkdir -m 755 ~/.local/share/cortexkit/cmd && install -m 755 /tmp/ck-stack-ck ~/.local/share/cortexkit/cmd/ck && ln -s ~/.local/share/cortexkit/cmd/ck ~/ck`, USER);
}

export interface ModuleState { name: string; state: string; health: string }

export function modules(): ModuleState[] {
  const result = shell("./ck stack status --json 2>/dev/null", USER);
  try {
    return (JSON.parse(result.output) as { modules: ModuleState[] }).modules;
  } catch {
    return []; // The daemon isn't answering yet.
  }
}

/** The module's own sentence about its state, which is the second line of `ck health`. */
export const reason = (name: string): string => shell(`./ck health ${name}`, USER).output.split("\n")[1]?.trim() ?? "no reason given";

/** Wait until every module runs and is healthy. Returns the seconds it took, or the ones that aren't. */
export function waitForAll(expected: number): { seconds: number; waiting: string[] } {
  const started = Date.now();
  let waiting: string[] = ["no answer from the daemon"];
  while (Date.now() - started < READY_WAIT_MS) {
    const current = modules();
    waiting = current.filter((m) => m.state !== "running" || m.health !== "healthy").map((m) => `${m.name}: ${m.state}, ${m.health}`);
    if (current.length < expected) waiting.push(`${current.length} of ${expected} modules listed`);
    if (waiting.length === 0) break;
    Bun.sleepSync(2_000);
  }
  return { seconds: Math.round((Date.now() - started) / 1000), waiting: waiting.map((line) => (line.includes(": running,") ? `${line}. ${reason(line.split(":")[0]!)}` : line)) };
}
