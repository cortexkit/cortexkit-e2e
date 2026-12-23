/**
 * The first thing a new customer does on the installed stack: add a key, register a project, hire
 * a Fonso and give it work. The person's side is played through the calls the Alfonso app makes;
 * the AI provider is a stand-in on this computer (stand-in.ts).
 *
 * It needs a daemon built for tests, which answers "Verify it's you" from a list. The app is a
 * paired one (paired-app.ts) if the run has one; otherwise that daemon presents one named client as
 * the app.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { must, shell, USER } from "./computer.js";
import { MARK, PORT, StandIn } from "./stand-in.js";

const APP = "cke2e-app"; // The client name that the test daemon presents as the Alfonso app.
const KEY = "anthropic-gw-test";
const MODEL = "claude-opus-5-5";
const TURN_WAIT_MS = 180_000;
// Long enough to get past slow refreshes, so that one slow part doesn't hide the rest of the day.
const HIRE_WAIT_MS = 15 * 60_000;

type Check = (what: string, ok: boolean, detail?: string) => void;
type Json = Record<string, any>;

const quoted = (value: string): string => `'${value.replaceAll("'", "'\\''")}'`;

interface Reply { result?: Json; error?: Json }
/** One call to a module, as the Alfonso app. */
export type App = (module: string, method: string, params: Json) => Promise<Reply>;

/** Modules wrap their answer once more. */
const unwrapped = (reply: Reply): Reply => (reply.error ? reply : { result: reply.result?.result ?? reply.result });

/** The app as the test daemon presents it, for runs without an account and a paired app. */
const presentedApp: App = async (module, method, params) => {
  const output = must(`./bun call.js $XDG_RUNTIME_DIR/subc-connection.json ${APP} chat ${module} ${method} ${quoted(JSON.stringify(params))}`, USER);
  return JSON.parse(output.trim().split("\n").at(-1)!) as Reply;
};

/** Waits without blocking this process, because the stand-in answers from it. */
async function until<T>(limitMs: number, probe: () => T | undefined | Promise<T | undefined>): Promise<T | undefined> {
  const started = Date.now();
  for (;;) {
    const found = await probe();
    if (found !== undefined || Date.now() - started > limitMs) return found;
    await Bun.sleep(1_000);
  }
}

/** Right after a start the project and package lists may still be catching up with the message hub. */
function onceTheHubAnswers(command: string): Promise<ReturnType<typeof shell> | undefined> {
  return until(120_000, () => {
    const reply = shell(command, USER);
    return /hub_not_ready|hub_unavailable/.test(reply.output) ? undefined : reply;
  });
}

/** Replaces the installed daemon with the test build; everything else stays as Setup installed it. */
export async function useTestDaemon(program: string): Promise<void> {
  const built = await Bun.build({ entrypoints: [join(import.meta.dir, "call.ts")], target: "bun" });
  if (!built.success) throw new Error(`call.ts doesn't build: ${built.logs.join("\n")}`);
  const script = join(tmpdir(), "ck-stack-call.js");
  writeFileSync(script, await built.outputs[0]!.text());
  const home = `/home/${USER}`;
  must(`sudo install -o ${USER} -m 755 ${program} ${home}/.local/share/cortexkit/bin/ckdev-subc && sudo install -o ${USER} -m 755 ${process.execPath} ${home}/bun && sudo install -o ${USER} -m 644 ${script} ${home}/call.js`);
  must(`for i in $(seq 100); do echo approve; done > confirm.txt
mkdir -p ~/.config/systemd/user/cortexkit-subc.service.d
cat > ~/.config/systemd/user/cortexkit-subc.service.d/test.conf <<X
[Service]
Environment=SUBC_TEST_OPERATOR_APP_HARNESS=${APP}
Environment=SUBC_TEST_OPERATOR_SCRIPT=$HOME/confirm.txt
Environment=SUBC_TEST_OPERATOR_EVENTS=$HOME/confirmations.jsonl
ExecStart=
ExecStart="$HOME/.local/share/cortexkit/bin/ckdev-subc" --config-store-root "$HOME/.local/share/cortexkit/config-store"
X
systemctl --user daemon-reload && systemctl --user restart cortexkit-subc.service`, USER);
}

/** `person` is a paired app; without one, the test daemon presents this suite as the app. */
export async function firstChat(check: Check, person: App = presentedApp): Promise<void> {
  const fileText = `written-${randomBytes(6).toString("hex")}`;
  const standIn = new StandIn(fileText);
  await standIn.start();
  try {
    await tellTheStory(fileText, standIn, check, async (...call) => unwrapped(await person(...call)));
  } finally {
    writeFileSync("stack-chat.json", `${JSON.stringify(standIn.served, null, 2)}\n`);
    await standIn.stop();
  }
}

async function tellTheStory(fileText: string, standIn: StandIn, check: Check, app: App): Promise<void> {
  // What Setup should have installed for the first hire.
  let packages = "";
  const defaults = await until(120_000, () => {
    packages = shell("./ck packages status --computer", USER).output;
    return packages.includes("default_install_errors") ? undefined : true;
  });
  check("the standard Fonso's package installed itself", defaults === true, defaults ? "" : packages.slice(0, 1_500));
  if (!defaults) {
    // One fault shouldn't hide the ones behind it, so go on the way a person could.
    const installed = await onceTheHubAnswers("mkdir -p Work; ./ck packages install --computer @cortexkit/persona-swe-head");
    if (installed?.exitCode !== 0) return check("the standard Fonso's package installs by hand", false, installed?.output.slice(-1_500));
  }

  // Names of its own for each run, so the story can be told again on the same installation.
  const run = randomBytes(3).toString("hex");
  const startedAt = Date.now();
  shell(`./ck auth remove --id apikey:${KEY}`, USER);
  must(`echo -n not-a-real-key > key.txt && ./ck auth put --id apikey:${KEY} --payload-file key.txt --gateway-base-url http://127.0.0.1:${PORT} --gateway-auth-header x-api-key --gateway-auth-scheme raw --provider-id ${KEY}`, USER);
  must(`git init -q -b main app-${run} && cd app-${run} && echo '# Test project' > README.md && git config user.email test@example.com && git config user.name Test && git add . && git commit -qm 'First commit' && git remote add origin https://example.com/app-${run}.git`, USER);
  const register = await onceTheHubAnswers(`./ck projects register app-${run} ~/app-${run}`);
  check("a project is registered", register?.exitCode === 0, register?.exitCode === 0 ? "" : register?.output ?? "the message hub was not ready for two minutes");
  const project = must("./ck projects list", USER).match(new RegExp(`(pj-[0-9a-f]+)\\s+app-${run}`))?.[1];
  if (!project) return;
  // Changing a workspace asks a paired app to sign with its approval key, which only the real apps
  // have. So the test daemon's app does this one step.
  const placed = await presentedApp("entorhinal", "assign_workspace", { projectId: project, workspaceId: "wk-home", workspaceName: "Home", requestKey: `workspace-${run}` });
  if (placed.error) return check("the project gets a workspace", false, JSON.stringify(placed.error));

  const asked = Date.now();
  let last: Json = {};
  let requestKey: string = randomUUID();
  const hired = await until(HIRE_WAIT_MS, async () => {
    const reply = await app("prefrontal", "agent.hire", {
      request_key: requestKey, name: `Bea ${run}`, tag: `bea-${run}`, purpose: "Look after the test project.",
      placement: { project_id: project }, harness: "broca", model: { provider: KEY, model: MODEL },
    });
    last = reply;
    if (reply.result?.state === "failed") return undefined;
    // A new persona takes a few seconds to load, and a new key's models some time to be offered.
    // A refusal is kept under its request key and repeated, so asking again needs a new one.
    if (!["persona_not_ready", "model_not_offered"].includes(reply.result?.code)) return reply;
    requestKey = randomUUID();
    return undefined;
  });
  const started = hired?.result?.state === "started";
  const seconds = Math.round((Date.now() - asked) / 1000);
  check("the first Fonso is hired", started, started ? "" : JSON.stringify(last));
  // A person who has just added a key would give up long before the wait above ends.
  check(`the first hire doesn't keep a person waiting (${seconds} s)`, seconds <= 60);
  const fonso = hired?.result?.agent_id as string | undefined;
  if (!fonso) return;
  const session = await until(60_000, async () => {
    const agents = ((await app("prefrontal", "fleet.status", {})).result?.agents ?? []) as Json[];
    return agents.find((a) => a.agentId === fonso)?.residence?.session as string | undefined;
  });
  check("the new Fonso has a chat", session !== undefined);
  if (!session) return;

  const page = async (): Promise<Json> => (await app("occipital", "session.transcript_page", { session, harness: "broca", limit: 40, acceptTurnEnds: true, acceptTurnSaid: true })).result ?? {};
  const said = (messages: Json[]): string[] => messages.flatMap((m) => (m.parts ?? []) as Json[]).filter((p) => p.type === "message").map((p) => String(p.text));

  /** Sends a message as the person and waits for a `say` that `expected` accepts. */
  const ask = async (what: string, message: string, expected: (answer: string) => boolean): Promise<void> => {
    const id = randomUUID();
    const sent = await app("occipital", "session.enqueue_user_message", { session, harness: "broca", clientMessageId: id, text: message });
    if (!sent.result?.ok) return check(what, false, JSON.stringify(sent));
    let latest: Json = {};
    const answer = await until(TURN_WAIT_MS, async () => {
      latest = await page();
      const messages = (latest.messages ?? []) as Json[];
      const asked = messages.findIndex((m) => m.clientMessageId === id);
      return asked < 0 ? undefined : said(messages.slice(asked + 1)).find(expected);
    });
    check(what, answer !== undefined, answer?.replaceAll(/\s+/g, " ").slice(0, 160) ?? `no such answer after ${TURN_WAIT_MS / 1000} s; last run ${JSON.stringify(latest.lastRun)}; the last calls: ${JSON.stringify(standIn.served.slice(-3).map(({ tools: _tools, ...rest }) => rest))}`);
  };

  await ask("the Fonso reads a file and answers", `${MARK.read}: what is the title of README.md?`, (a) => a.startsWith("The file says: Test project"));

  // A key that is paid per use serves only named models until the person allows more. A worker and
  // a lookup name none, so this setting is part of the ordinary first day.
  must(`echo '{ "providers": { "${KEY}": { "pin_only": false } } }' > ~/.config/cortexkit/striatum.jsonc; sleep 5`, USER);
  await ask("a lookup answers the Fonso", `${MARK.lookup}: please look up the project's name.`, (a) => a.startsWith("The lookup says:") && a.includes("called Test project"));
  await ask("a worker commits a file and its result comes back", `${MARK.worker}: please let a worker add a file.`, (a) => a.startsWith("The worker delivered:") && a.includes("hello.txt"));
  const worker = standIn.served.findLast((call) => call.who === "worker");
  const file = shell(`cd app-${run} && for c in $(git rev-list --all); do git show $c:hello.txt 2>/dev/null; done`, USER).output;
  check("the worker's commit holds the file", file.includes(fileText), file.includes(fileText) ? "" : `found: ${file || "nothing"}; the worker's command answered: ${worker?.lastResult ?? "nothing"}`);

  // Shared rooms live on the message hub, which Setup creates also on a single computer.
  await ask("a room takes a post", `${MARK.room}: please open a room and post in it.`, (a) => a.startsWith("The room says:") && !a.includes("NOT recorded"));

  /** Waits for the card of a command that wants to leave the sandbox, and answers it. */
  const answerCard = async (person: App, choiceId: string): Promise<string | undefined> => {
    // An app must name each kind of card it can show; others aren't listed for it.
    const clientFeatures = ["sandbox-escape-approval"];
    const card = await until(60_000, async () => {
      const { result } = unwrapped(await person("cingulate", "consent.list_pending", { clientFeatures }));
      return ((result?.records ?? []) as Json[]).find((record) => record.kind === "sandbox_escape");
    });
    if (!card) return "no card came within a minute";
    const answered = unwrapped(await person("cingulate", "consent.answer", { elicitationId: card.elicitationId, choiceId, clientFeatures }));
    return answered.error && JSON.stringify(answered.error);
  };
  const commandRan = (step: string): boolean => shell(`test -e /var/tmp/${step}`, USER).exitCode === 0;
  must(`rm -f /var/tmp/${MARK.declined} /var/tmp/${MARK.allowed}`, USER);

  const [declineProblem] = await Promise.all([
    answerCard(app, "decline"),
    ask("the Fonso reads that a command outside the sandbox was declined", `${MARK.declined}: please write a file in /var/tmp.`, (a) => a.includes("Sandbox escape declined")),
  ]);
  check("the app declines the card, and the command doesn't run", !declineProblem && !commandRan(MARK.declined), declineProblem ?? "");

  // Allowing one asks a paired app "Verify it's you", which only the real apps can answer. So the
  // test daemon's app, which stands for Alfonso on this computer, allows it.
  const [allowProblem] = await Promise.all([
    answerCard(presentedApp, "run_once"),
    ask("the Fonso reads the result of an allowed command", `${MARK.allowed}: please write a file in /var/tmp.`, (a) => a.startsWith("The shell says:") && !/not run/.test(a)),
  ]);
  check("a card is allowed on the computer, and the command runs once", !allowProblem && commandRan(MARK.allowed), allowProblem ?? "");

  // Routing chooses the worker's and the lookup's model, so compare with what was really used.
  const used = [...new Set(standIn.served.filter((call) => call.who !== "other").map((call) => call.model))];
  const missing = await until(120_000, () => (used.every((model) => chargedModels(startedAt).includes(model)) ? [] : undefined))
    ?? used.filter((model) => !chargedModels(startedAt).includes(model));
  check(`the Spending Tracker priced every model that ran (${used.join(", ")})`, missing.length === 0, missing.length === 0 ? "" : `without a price: ${missing.join(", ")}`);
}

/** The models with a priced call since `sinceMs`, from the Spending Tracker's own store. */
function chargedModels(sinceMs: number): string[] {
  const query = `SELECT DISTINCT e.model FROM usage_event e JOIN priced_charge c ON c.event_key = e.event_key WHERE e.occurred_at_ms >= ${sinceMs} AND c.outcome = 'priced' AND c.charge_nanos > 0`;
  const program = `import { Database } from "bun:sqlite"; const db = new Database(process.env.HOME + "/.local/share/cortexkit/astrocyte/store.db", { readonly: true }); console.log(JSON.stringify(db.query(${JSON.stringify(query)}).all().map((row) => row.model)));`;
  return JSON.parse(must(`./bun -e ${quoted(program)}`, USER)) as string[];
}
