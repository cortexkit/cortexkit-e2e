#!/usr/bin/env bun
/**
 * Installs every CortexKit module on an empty Linux computer with the real `ck setup`, and checks
 * that they all become ready, understand each other, and come back after a restart.
 *
 *   bun stack/run.ts --packages <folder> --ck <test-support ck> [--with ck-broca=/path/to/build]...
 *     [--account <id> --chrome <program>]    also sign in; the account's passkey as JSON on stdin (sign-in.ts)
 *     [--app <fed-app-stdio>]                 also pair an app without a screen (paired-app.ts); needs --account
 *     [--test-daemon <ck-subc-under-test>]   also hire a Fonso and give it work (chat.ts)
 *
 * It creates a Linux user called `cktest` and deletes that user at the start of each run, so run
 * it on a throwaway computer: systemd, sudo without a password, and nothing else named cktest.
 */
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import type { Passkey } from "./browser.js";
import { firstChat, useTestDaemon } from "./chat.js";
import { complaintsIn, isKnown, type Complaint } from "./complaints.js";
import { must, shell, USER } from "./computer.js";
import { PairedApp } from "./paired-app.js";
import { LIST_PUBLIC_KEY, packAll, serveList, type Target } from "./release-list.js";
import { removeThisComputer, signIn, signInForApp } from "./sign-in.js";

const PORT = 8765;
const READY_WAIT_MS = 300_000;
// How long nothing may complain once everything is ready. Retries that began during the start
// pause for up to two minutes, so a shorter wait before it would catch their last words.
const SETTLE_MS = 150_000;
const QUIET_MS = 60_000;

/** Parts Setup may leave out on a computer without the hardware for them. */
const MAY_BE_UNSUPPORTED = ["synapse"];

const failures: string[] = [];
function check(what: string, ok: boolean, detail = ""): void {
  console.log(`${ok ? "PASS" : "FAIL"}  ${what}${detail ? `\n      ${detail.replaceAll("\n", "\n      ")}` : ""}`);
  if (!ok) failures.push(what);
}

/** Runs a part that throws when it fails, and records it as one check. */
async function attempt(what: string, part: () => Promise<void>): Promise<boolean> {
  const error = await part().then(() => "", (reason) => String(reason));
  check(what, error === "", error);
  return error === "";
}

function freshUser(ck: string): void {
  if (shell(`id ${USER}`).exitCode === 0) {
    shell("systemctl --user stop cortexkit-subc.service", USER);
    shell(`sudo loginctl terminate-user ${USER}; sleep 2; sudo pkill -KILL -u ${USER}; sleep 1; sudo find /tmp /var/tmp -xdev -user ${USER} -delete; sudo userdel -rf ${USER}`);
  }
  must(`sudo useradd -m -s /bin/bash ${USER} && sudo loginctl enable-linger ${USER}`);
  must(`for i in $(seq 1 30); do sudo test -S /run/user/$(id -u ${USER})/bus && exit 0; sleep 1; done; exit 1`);
  // Where the public installer puts `ck` before it starts Setup, with its folder permissions;
  // other programs look for it there.
  must(`install -m 644 ${ck} /tmp/ck-stack-ck`);
  must(`umask 077 && mkdir -p ~/.local/share/cortexkit && mkdir -m 755 ~/.local/share/cortexkit/cmd && install -m 755 /tmp/ck-stack-ck ~/.local/share/cortexkit/cmd/ck && ln -s ~/.local/share/cortexkit/cmd/ck ~/ck`, USER);
}

interface ModuleState { name: string; state: string; health: string }

function modules(): ModuleState[] {
  const result = shell("./ck stack status --json 2>/dev/null", USER);
  try {
    return (JSON.parse(result.output) as { modules: ModuleState[] }).modules;
  } catch {
    return []; // The daemon isn't answering yet.
  }
}

/** Wait until every module runs and is healthy. Returns the seconds it took, or the ones that aren't. */
function waitForAll(expected: number): { seconds: number; waiting: string[] } {
  const started = Date.now();
  let waiting: string[] = ["no answer from the daemon"];
  while (Date.now() - started < READY_WAIT_MS) {
    const current = modules();
    waiting = current.filter((m) => m.state !== "running" || m.health !== "healthy").map((m) => `${m.name}: ${m.state}, ${m.health}`);
    if (current.length < expected) waiting.push(`${current.length} of ${expected} modules listed`);
    if (waiting.length === 0) break;
    Bun.sleepSync(2_000);
  }
  return { seconds: Math.round((Date.now() - started) / 1000), waiting };
}

/** Without a model nobody can hire or ask anything, however healthy the modules are. */
function secondsToFirstModel(): number | undefined {
  const started = Date.now();
  while (Date.now() - started < READY_WAIT_MS) {
    const status = shell("./ck models status --json 2>/dev/null", USER);
    if (status.exitCode === 0 && (JSON.parse(status.output) as { model_count: number }).model_count > 0) return Math.round((Date.now() - started) / 1000);
    Bun.sleepSync(1_000);
  }
  return undefined;
}

const readLines = new Map<string, number>();

/** What the logs complained about since the last call. */
function newComplaints(): Complaint[] {
  const list = must("find ~/.local/share/cortexkit -path '*/logs/*.log' -type f", USER).trim().split("\n").filter(Boolean);
  const found = new Map<string, Complaint>();
  for (const file of list) {
    const lines = must(`cat '${file}'`, USER).split("\n");
    const fresh = lines.slice(readLines.get(file) ?? 0, -1);
    readLines.set(file, lines.length - 1);
    const parts = file.split("/");
    const folder = parts[parts.length - 3]!;
    const module = folder === "run" ? parts[parts.length - 1]!.split(".")[0]! : folder;
    // A module may write the same line to its own log and to the daemon's copy of its stderr.
    for (const complaint of complaintsIn(module, fresh)) {
      const key = `${module} ${complaint.text}`;
      const seen = found.get(key);
      if (!seen) found.set(key, complaint);
      else seen.count = Math.max(seen.count, complaint.count);
    }
  }
  return [...found.values()].filter((complaint) => !isKnown(complaint));
}

const show = (complaints: Complaint[]): string => complaints.map((c) => `${c.module} (${c.count}x): ${c.text.slice(0, 400)}`).join("\n");

function checkLogs(when: string): void {
  Bun.sleepSync(SETTLE_MS);
  const starting = newComplaints();
  const misunderstood = starting.filter((c) => c.misunderstanding);
  check(`${when}: no module misunderstood another one`, misunderstood.length === 0, show(misunderstood));
  Bun.sleepSync(QUIET_MS);
  const later = newComplaints();
  check(`${when}: no complaint in a quiet minute afterwards`, later.length === 0, show(later));
  // The second line of `ck health` is the module's own sentence about its state.
  const reason = (name: string): string => shell(`./ck health ${name}`, USER).output.split("\n")[1]?.trim() ?? "no reason given";
  const unhealthy = modules().filter((m) => m.health !== "healthy").map((m) => `${m.name}: ${m.health}. ${reason(m.name)}`);
  check(`${when}: everything is still healthy`, unhealthy.length === 0, unhealthy.join("\n"));
}

interface Finding { id: string; owner: string; severity: string; summary: string }

/** The computer's own check-up, which a person runs first when something seems wrong. */
function checkDoctor(when: string): void {
  const result = shell("./ck doctor --json 2>/dev/null", USER);
  const findings = (JSON.parse(result.output) as { findings: Finding[] }).findings.filter((f) => f.severity !== "info");
  check(`${when}: \`ck doctor\` finds nothing wrong`, findings.length === 0, findings.map((f) => `${f.owner}, ${f.id}: ${f.summary}`).join("\n"));
}

function options(argv: string[]): { packages: string; ck: string; testDaemon: string; account: string; chrome: string; app: string; replacements: Record<string, string> } {
  const replacements: Record<string, string> = {};
  let packages = "", ck = "", testDaemon = "", account = "", chrome = "google-chrome", app = "";
  for (let i = 0; i < argv.length; i += 2) {
    const [flag, value] = [argv[i], argv[i + 1]];
    if (!value) throw new Error(`${flag} needs a value`);
    if (flag === "--packages") packages = resolve(value);
    else if (flag === "--ck") ck = resolve(value);
    else if (flag === "--test-daemon") testDaemon = resolve(value);
    else if (flag === "--account") account = value;
    else if (flag === "--chrome") chrome = value;
    else if (flag === "--app") app = resolve(value);
    else if (flag === "--with" && value.includes("=")) replacements[value.slice(0, value.indexOf("="))] = resolve(value.slice(value.indexOf("=") + 1));
    else throw new Error(`unknown option ${flag} ${value}`);
  }
  if (!packages || !ck) throw new Error("usage: bun stack/run.ts --packages <folder> --ck <test-support ck> [--with name=path]...");
  return { packages, ck, testDaemon, account, chrome, app, replacements };
}

const { packages, ck, testDaemon, account, chrome, app, replacements } = options(process.argv.slice(2));
const target: Target = process.arch === "arm64" ? "linux-arm64" : "linux-x64";
if (process.platform !== "linux") throw new Error("this installs a systemd user service, so it runs on Linux only");
const shape = must(`${ck} --ck-build-shape`).trim();
if (shape !== "test-support: on") throw new Error(`${ck} can't install from a test list (${shape})`);

const served = mkdtempSync(join(tmpdir(), "ck-stack-"));
const baseUrl = `http://127.0.0.1:${PORT}`;
console.log(`packing ${target} from ${packages}${Object.entries(replacements).map(([name, path]) => `, ${name} from ${path}`).join("")}`);
const list = packAll({ target, packages, ck, replacements }, served, baseUrl);
const server = serveList(list, served, PORT);
try {
  freshUser(ck);
  const started = Date.now();
  // Setup runs beside this process, which has to stay free to serve the packages.
  const setup = Bun.spawn(["sudo", "-n", "-u", USER, "-H", "bash", "-c",
    `export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus CK_RELEASE_INDEX_URL=${baseUrl}/index.json CK_TEST_RELEASE_INDEX_PUBKEY=${LIST_PUBLIC_KEY}; cd ~; ./ck setup --yes --first-computer --safety-level balanced --key-path ~/vault.key --verbose > setup.log 2>&1`],
    { cwd: "/", env: process.env });
  const exitCode = await setup.exited;
  const log = must("cat setup.log", USER);
  const summary = log.slice(log.lastIndexOf("\nDone.") + 1).split("\n").filter(Boolean);
  check(`Setup installs everything (${Math.round((Date.now() - started) / 1000)} s)`, exitCode === 0, exitCode === 0 ? summary[0] : log.slice(-3000));
  if (exitCode === 0) {
    const left = summary.filter((line) => /^\s+-\s/.test(line) && !MAY_BE_UNSUPPORTED.some((name) => line.includes(`(${name})`)));
    check("Setup leaves nothing out", left.length === 0, left.join("\n"));

    const models = secondsToFirstModel();
    check(models === undefined ? "a model can be chosen" : `a model can be chosen ${models} s after Setup`, models !== undefined && models <= 30);

    const first = waitForAll(1);
    const count = modules().length;
    check(`all ${count} modules are healthy after ${first.seconds} s`, first.waiting.length === 0, first.waiting.join("\n"));
    checkLogs("after the installation");
    checkDoctor("after the installation");

    // What a reboot does. `ck stack stop` would ask a person to confirm.
    must("systemctl --user restart cortexkit-subc.service", USER);
    const second = waitForAll(count);
    check(`all ${count} modules are healthy ${second.seconds} s after a restart`, second.waiting.length === 0, second.waiting.join("\n"));
    checkLogs("after the restart");

    must("pkill -KILL -f 'ck-nats-server.*/nats/server.conf'", USER);
    Bun.sleepSync(10_000);
    const third = waitForAll(count);
    check(`all ${count} modules are healthy again ${third.seconds + 10} s after the message bus died`, third.waiting.length === 0, third.waiting.join("\n"));
    checkLogs("after the message bus died");

    const passkey = account ? (JSON.parse(await Bun.stdin.text()) as Passkey) : undefined;
    let signedIn = false;
    if (passkey) {
      signedIn = await attempt("the computer signs in with a passkey", () => signIn({ id: account, passkey, chrome }));
    } else {
      console.log("SKIP  signing in: it needs --account <id> and that account's passkey on stdin");
    }

    let appLeaves: (() => Promise<void>) | undefined;
    if (testDaemon) {
      await useTestDaemon(testDaemon);
      const fourth = waitForAll(count);
      check(`all ${count} modules are healthy with the test daemon`, fourth.waiting.length === 0, fourth.waiting.join("\n"));

      // Pairing asks for "Verify it's you", which only the test daemon can answer without a person.
      let paired: PairedApp | undefined;
      if (signedIn && passkey && app) {
        const device = new PairedApp(app);
        const forApp = () => signInForApp({ id: account, passkey, chrome });
        appLeaves = () => device.leave(forApp);
        const joined = await attempt("an app joins the account", async () => device.join(account, await forApp()));
        if (joined && await attempt("the app pairs with the computer", () => device.pair())) paired = device;
      }
      await attempt("the first day runs to its end", () => firstChat(check, paired && ((module, method, params) => paired!.call(module, method, params))));
      checkLogs("after the first chat");
    } else {
      console.log("SKIP  the first chat: it needs --test-daemon <ck-subc-under-test>");
    }

    // Also after a failure above, or the account fills up with devices that are gone.
    if (appLeaves) await attempt("the app leaves the account again", appLeaves);
    if (signedIn) await attempt("the computer leaves the account again", removeThisComputer);
  }
} finally {
  server.stop();
}
writeFileSync("stack-result.json", `${JSON.stringify({ failures }, null, 2)}\n`);
console.log(failures.length === 0 ? "everything passed" : `${failures.length} failed: ${failures.join("; ")}`);
process.exit(failures.length === 0 ? 0 : 1);
