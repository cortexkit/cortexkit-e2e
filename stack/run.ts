#!/usr/bin/env bun
/**
 * Installs every CortexKit module on an empty Linux computer with the real `ck setup`, and checks
 * that they all become ready, understand each other, and come back after a restart.
 *
 *   bun stack/run.ts --packages <folder> --ck <test-support ck> [--with ck-broca=/path/to/build]...
 *     [--account <id> --chrome <program>]    also sign in; the account's passkey as JSON on stdin (sign-in.ts)
 *     [--app <fed-app-stdio>]                 also pair an app without a screen (paired-app.ts); needs --account
 *     [--phone <phone-probe>]                 also pair Alfonso for Android without its screens (phone.ts); needs --account
 *     [--test-daemon <ck-subc-under-test>]   also hire a Fonso and give it work (chat.ts)
 *     [--role additional]                     install the person's second computer and stop there (two-computers.ts)
 *     [--restarts no]                         leave out the restarts, when only the chat is of interest
 *     [--desktop <version>=<archive>]         also install Alfonso for the desktop
 *     [--search-model qwen3-embedding-0.6b]   also download the model for search by meaning; needs a graphics card
 *
 * It creates a Linux user called `cktest` (or CK_STACK_USER) and deletes that user at the start of
 * each run, so run it on a throwaway computer: systemd, sudo without a password, npm, and nothing
 * else with that name. Another user of that computer may run CortexKit meanwhile.
 */
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import type { Passkey } from "./browser.js";
import { firstChat, presentedApp, until, useTestDaemon } from "./chat.js";
import { complaintsIn, isKnown, type Complaint } from "./complaints.js";
import { must, shell, USER } from "./computer.js";
import { setUpConfirmation } from "./confirm.js";
import { newCustomer } from "./customer.js";
import { PairedApp } from "./paired-app.js";
import { Phone } from "./phone.js";
import { LIST_PUBLIC_KEY, packAll, serveList, type Target } from "./release-list.js";
import { removeThisComputer, signIn, signInForApp } from "./sign-in.js";
import { Terminal } from "./terminal.js";

/** Two runs at once on one computer each serve their own list of packages. */
const PORT = Number(process.env.CK_STACK_LIST_PORT ?? 8765);
const LOGIN_UNIT = `ck-stack-login-${USER}`;
const READY_WAIT_MS = 300_000;
// How long nothing may complain once everything is ready. Retries that began during the start
// pause for up to two minutes, so a shorter wait before it would catch their last words.
const SETTLE_MS = 150_000;
const QUIET_MS = 60_000;
// Many small rented servers have 4 GB in all.
const MEMORY_LIMIT_MIB = 3_500;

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
    // Deleting the user deletes its keys, and an account may have no other computer.
    const kept = shell(`sudo cat /home/${USER}/KEEP`);
    if (kept.exitCode === 0) throw new Error(`${USER} is still needed and stays: ${kept.output.trim()}`);
    shell("systemctl --user stop cortexkit-subc.service", USER);
    shell(`sudo systemctl stop ${LOGIN_UNIT}; sudo loginctl disable-linger ${USER}; sudo loginctl terminate-user ${USER}; sleep 2; sudo pkill -KILL -u ${USER}; sleep 1; sudo find /tmp /var/tmp -xdev -user ${USER} -delete; sudo rm -f /usr/share/polkit-1/actions/io.cortexkit.subc.elevate.u$(id -u ${USER}).policy; sudo userdel -rf ${USER}`);
  }
  // The person is logged in, as over SSH, until `logOut`.
  must(`sudo useradd -m -s /bin/bash ${USER} && sudo systemd-run --quiet --collect --unit=${LOGIN_UNIT} -p PAMName=login -p User=${USER} sleep infinity`);
  // As on a rented server: administrator rights, but no password.
  must(`sudo tee /etc/sudoers.d/${USER} <<< '${USER} ALL=(ALL) NOPASSWD: ALL'`);
  must(`for i in $(seq 1 30); do sudo test -S /run/user/$(id -u ${USER})/bus && exit 0; sleep 1; done; exit 1`);
  // Where the public installer puts `ck` before it starts Setup, with its folder permissions;
  // other programs look for it there.
  must(`install -m 644 ${ck} /tmp/ck-stack-ck`);
  must(`umask 077 && mkdir -p ~/.local/share/cortexkit && mkdir -m 755 ~/.local/share/cortexkit/cmd && install -m 755 /tmp/ck-stack-ck ~/.local/share/cortexkit/cmd/ck && ln -s ~/.local/share/cortexkit/cmd/ck ~/ck`, USER);
}

/** On a computer without a desktop everything stops when the person logs out, unless they follow Setup's advice. */
function logOut(setupLog: string): void {
  check("Setup says that work stops at the logout, and what keeps it running", setupLog.includes("loginctl enable-linger"));
  // Typed in a login of its own, because the system refuses it from outside of one.
  const { exitCode, output } = shell(`sudo systemd-run --quiet --wait --pipe --collect -p PAMName=login -p User=${USER} loginctl enable-linger`);
  check("that command works without administrator rights", exitCode === 0, output);
  if (exitCode !== 0) must(`sudo loginctl enable-linger ${USER}`);
  must(`sudo systemctl stop ${LOGIN_UNIT}`);
  Bun.sleepSync(60_000);
  const running = modules().filter((m) => m.state === "running").length;
  check(`a minute after the logout, ${running} modules are still running`, running > 0);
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

/** The module's own sentence about its state, which is the second line of `ck health`. */
const reason = (name: string): string => shell(`./ck health ${name}`, USER).output.split("\n")[1]?.trim() ?? "no reason given";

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
  return { seconds: Math.round((Date.now() - started) / 1000), waiting: waiting.map((line) => (line.includes(": running,") ? `${line}. ${reason(line.split(":")[0]!)}` : line)) };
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
  const unhealthy = modules().filter((m) => m.health !== "healthy").map((m) => `${m.name}: ${m.health}. ${reason(m.name)}`);
  check(`${when}: everything is still healthy`, unhealthy.length === 0, unhealthy.join("\n"));
}

/**
 * The memory of all CortexKit programs with nobody using them. Pss splits a page that several
 * programs share between them, so the sum is what the computer really gives up.
 */
function checkMemory(): void {
  const lines = must(`for p in $(ps -u ${USER} -o pid=); do exe=$(sudo readlink /proc/$p/exe) || continue; case "$exe" in */share/cortexkit/*) pss=$(sudo awk '/^Pss:/ {print $2}' /proc/$p/smaps_rollup) && echo "$(basename "$exe") $pss";; esac; done 2>/dev/null; true`);
  const programs = lines.trim().split("\n").map((line) => line.split(" ")).map(([name, kib]) => ({ name, mib: Math.round(Number(kib) / 1024) })).sort((a, b) => b.mib - a.mib);
  const sum = programs.reduce((total, program) => total + program.mib, 0);
  check(`all modules together take ${sum} MiB of memory`, sum <= MEMORY_LIMIT_MIB, `most: ${programs.slice(0, 6).map((p) => `${p.name} ${p.mib}`).join(", ")}`);
}

interface Finding { id: string; owner: string; severity: string; summary: string }

/** The computer's own check-up, which a person runs first when something seems wrong. */
function checkDoctor(when: string): void {
  const list = (findings: Finding[]) => findings.map((f) => `${f.owner}, ${f.id}: ${f.summary}`).join("\n");
  const wrong = () => (JSON.parse(shell("./ck doctor --json 2>/dev/null", USER).output) as { findings: Finding[] }).findings.filter((f) => f.severity !== "info");
  const findings = wrong();
  // Ubuntu 24.04 forbids what the sandbox needs, unless an administrator allows it for `bwrap`. Ubuntu 22.04 and
  // Red Hat 9 have a `bwrap` older than 0.8, which can't stop a command from making namespaces of its own.
  const sandboxed = shell("bwrap --unshare-user --disable-userns --ro-bind / / true", USER).exitCode === 0;
  const weak = findings.filter((f) => f.id.startsWith("sandbox."));
  const others = findings.filter((f) => !weak.includes(f));
  check(`${when}: \`ck doctor\` finds nothing wrong`, others.length === 0 && (weak.length === 0) === sandboxed, list(findings));
  const repair = weak.map((f) => /`(sudo sh -c "[^`]+")`/.exec(f.summary)?.[1]).find(Boolean);
  // With a `bwrap` that is too old, only a newer Linux helps, so there is no command to name.
  const tooOld = weak.some((f) => f.summary.includes("too old"));
  if (sandboxed || !repair) return check(`${when}: \`ck doctor\` says how to repair a weak sandbox`, sandboxed || tooOld, list(weak));
  // Other test users need this computer as Ubuntu makes it, so the permission is taken back.
  const profile = "/etc/apparmor.d/bwrap-userns-restrict";
  try {
    must(repair.replace("apt install", "DEBIAN_FRONTEND=noninteractive apt-get install -yq"));
    const left = wrong();
    check(`${when}: the command that \`ck doctor\` names repairs a weak sandbox`, left.length === 0, list(left));
  } finally {
    must(`sudo apparmor_parser -R ${profile}; sudo rm -f ${profile}`);
  }
}

function options(argv: string[]): { packages: string; ck: string; testDaemon: string; account: string; chrome: string; app: string; phone: string; additional: boolean; searchModel: string; restarts: boolean; replacements: Record<string, string>; desktop?: { archive: string; version: string } } {
  const replacements: Record<string, string> = {};
  let packages = "", ck = "", testDaemon = "", account = "", chrome = "google-chrome", app = "", phone = "", additional = false, searchModel = "", restarts = true;
  let desktop: { archive: string; version: string } | undefined;
  for (let i = 0; i < argv.length; i += 2) {
    const [flag, value] = [argv[i], argv[i + 1]];
    if (!value) throw new Error(`${flag} needs a value`);
    if (flag === "--packages") packages = resolve(value);
    else if (flag === "--ck") ck = resolve(value);
    else if (flag === "--test-daemon") testDaemon = resolve(value);
    else if (flag === "--account") account = value;
    else if (flag === "--chrome") chrome = value;
    else if (flag === "--app") app = resolve(value);
    else if (flag === "--phone") phone = resolve(value);
    else if (flag === "--role" && value === "additional") additional = true;
    else if (flag === "--search-model") searchModel = value;
    else if (flag === "--restarts" && value === "no") restarts = false;
    else if (flag === "--desktop" && value.includes("=")) desktop = { version: value.slice(0, value.indexOf("=")), archive: resolve(value.slice(value.indexOf("=") + 1)) };
    else if (flag === "--with" && value.includes("=")) replacements[value.slice(0, value.indexOf("="))] = resolve(value.slice(value.indexOf("=") + 1));
    else throw new Error(`unknown option ${flag} ${value}`);
  }
  if (!packages || !ck) throw new Error("usage: bun stack/run.ts --packages <folder> --ck <test-support ck> [--with name=path]...");
  return { packages, ck, testDaemon, account, chrome, app, phone, additional, searchModel, restarts, replacements, desktop };
}

const { packages, ck, testDaemon, account, chrome, app, phone, additional, searchModel, restarts, replacements, desktop } = options(process.argv.slice(2));
const target: Target = process.arch === "arm64" ? "linux-arm64" : "linux-x64";
if (process.platform !== "linux") throw new Error("this installs a systemd user service, so it runs on Linux only");
const shape = must(`${ck} --ck-build-shape`).trim();
if (shape !== "test-support: on") throw new Error(`${ck} can't install from a test list (${shape})`);

const served = mkdtempSync(join(tmpdir(), "ck-stack-"));
const baseUrl = `http://127.0.0.1:${PORT}`;
console.log(`packing ${target} from ${packages}${Object.entries(replacements).map(([name, path]) => `, ${name} from ${path}`).join("")}`);
const list = packAll({ target, packages, ck, replacements, desktop }, served, baseUrl);
const server = serveList(list, served, PORT);
try {
  freshUser(ck);
  const started = Date.now();
  // Setup runs beside this process, which has to stay free to serve the packages.
  const setup = Bun.spawn(["sudo", "-n", "-u", USER, "-H", "bash", "-c",
    `export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus CK_RELEASE_INDEX_URL=${baseUrl}/index.json CK_TEST_RELEASE_INDEX_PUBKEY=${LIST_PUBLIC_KEY}; cd ~; ./ck setup --yes ${additional ? "--add-computer" : "--first-computer"} --safety-level balanced --key-path ~/vault.key --verbose > setup.log 2>&1`],
    { cwd: "/", env: process.env });
  const exitCode = await setup.exited;
  const log = must("cat setup.log", USER);
  const summary = log.slice(log.lastIndexOf("\nDone.") + 1).split("\n").filter(Boolean);
  check(`Setup installs everything (${Math.round((Date.now() - started) / 1000)} s)`, exitCode === 0, exitCode === 0 ? summary[0] : log.slice(-3000));
  if (exitCode === 0 && additional) {
    logOut(log);
    if (testDaemon) await useTestDaemon(testDaemon);
    const ready = waitForAll(1);
    check(`all modules are healthy after ${ready.seconds} s`, ready.waiting.length === 0, ready.waiting.join("\n"));
  } else if (exitCode === 0) {
    const left = summary.filter((line) => /^\s+-\s/.test(line) && !MAY_BE_UNSUPPORTED.some((name) => line.includes(`(${name})`)));
    check("Setup leaves nothing out", left.length === 0, left.join("\n"));

    const models = secondsToFirstModel();
    check(models === undefined ? "a model can be chosen" : `a model can be chosen ${models} s after Setup`, models !== undefined && models <= 30);

    const first = waitForAll(1);
    const count = modules().length;
    check(`all ${count} modules are healthy after ${first.seconds} s`, first.waiting.length === 0, first.waiting.join("\n"));
    checkLogs("after the installation");
    let password = "";
    await attempt("the person sets up \"Verify it's you\"", async () => { password = await setUpConfirmation(check); });
    checkDoctor("after the installation");
    checkMemory();
    logOut(log);

    if (restarts) {
      await attempt("`ck stack restart` starts everything again", async () => {
        // A `ck` built for tests asks nobody unless it's told to, so that no test disturbs a person.
        const { exitCode, said } = await new Terminal("SUBC_TEST_REAL_PROMPT=1 ./ck stack restart").converse([[/Password[^\n]*: ?/, password]], 180_000);
        if (exitCode !== 0) {
          must("systemctl --user start cortexkit-subc.service", USER); // The rest of the run needs it.
          throw new Error(`exit ${exitCode}: ${said.slice(-800)}`);
        }
      });
      const restarted = waitForAll(count);
      check(`all ${count} modules are healthy ${restarted.seconds} s after \`ck stack restart\``, restarted.waiting.length === 0, restarted.waiting.join("\n"));

      // What a reboot does.
      must("systemctl --user restart cortexkit-subc.service", USER);
      const second = waitForAll(count);
      check(`all ${count} modules are healthy ${second.seconds} s after a restart`, second.waiting.length === 0, second.waiting.join("\n"));
      checkLogs("after the restart");

      must("pkill -KILL -f 'ck-nats-server.*/nats/server.conf'", USER);
      Bun.sleepSync(10_000);
      const third = waitForAll(count);
      check(`all ${count} modules are healthy again ${third.seconds + 10} s after the message bus died`, third.waiting.length === 0, third.waiting.join("\n"));
      checkLogs("after the message bus died");
    }

    await attempt("a new customer's computer has all that nobody sets up", () => newCustomer(check, modules().map((m) => m.name)));

    const passkey = account ? (JSON.parse(await Bun.stdin.text()) as Passkey) : undefined;
    let signedIn = false;
    if (passkey) {
      signedIn = await attempt("the computer signs in with a passkey", () => signIn({ id: account, passkey, chrome }));
    } else {
      console.log("SKIP  signing in: it needs --account <id> and that account's passkey on stdin");
    }

    const leaving: [string, () => Promise<void>][] = [];
    /** Joins the account and pairs; undefined when that failed. */
    const pairDevice = async <T extends PairedApp>(what: string, device: T, key: Passkey): Promise<T | undefined> => {
      const forDevice = () => signInForApp({ id: account, passkey: key, chrome });
      leaving.push([`${what} leaves the account again`, () => device.leave(forDevice)]);
      const joined = await attempt(`${what} joins the account`, async () => device.join(account, await forDevice()));
      return joined && await attempt(`${what} pairs with the computer`, () => device.pair(password)) ? device : undefined;
    };
    const paired = signedIn && passkey && app ? await pairDevice("an app", new PairedApp([app]), passkey) : undefined;
    const pairedPhone = signedIn && passkey && phone ? await pairDevice("a phone", new Phone(phone), passkey) : undefined;

    if (searchModel) {
      const began = Date.now();
      const { exitCode, output } = shell(`./ck synapse models download ${searchModel}`, USER);
      check(`the model for search by meaning downloads (${Math.round((Date.now() - began) / 1000)} s)`, exitCode === 0, exitCode === 0 ? "" : output.slice(-1_000));
    }

    if (testDaemon) {
      await useTestDaemon(testDaemon);
      const fourth = waitForAll(count);
      check(`all ${count} modules are healthy with the test daemon`, fourth.waiting.length === 0, fourth.waiting.join("\n"));
      // Without the public release list the answer can't name a version yet, but the service must be
      // able to run the installed `ck` that gives it.
      const updates = await until(150_000, async () => (await presentedApp("service", "updates.status", {})).result?.report as Record<string, any> | null ?? undefined);
      const why = updates?.index?.reason?.code as string | undefined;
      check("the service can look for updates", updates !== undefined && !["ck_missing", "check_timeout", "check_unreadable"].includes(why ?? ""), JSON.stringify(updates)?.slice(0, 400));

      await attempt("the first day runs to its end", () => firstChat(check, paired && ((module, method, params) => paired.call(module, method, params)), searchModel !== "", pairedPhone));
      checkLogs("after the first chat");
    } else {
      console.log("SKIP  the first chat: it needs --test-daemon <ck-subc-under-test>");
    }

    // Also after a failure above, or the account fills up with devices that are gone.
    for (const [what, leave] of leaving) await attempt(what, leave);
    if (signedIn) await attempt("the computer leaves the account again", removeThisComputer);
  }
} finally {
  server.stop();
}
writeFileSync("stack-result.json", `${JSON.stringify({ failures }, null, 2)}\n`);
console.log(failures.length === 0 ? "everything passed" : `${failures.length} failed: ${failures.join("; ")}`);
process.exit(failures.length === 0 ? 0 : 1);
