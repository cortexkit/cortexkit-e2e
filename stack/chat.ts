/**
 * The first thing a new customer does on the installed stack: add a key, register a project, hire
 * a Fonso and give it work. The person's side is played through the calls the Alfonso app makes;
 * the AI provider is a stand-in on this computer (stand-in.ts).
 *
 * It needs a daemon built for tests, which answers "Verify it's you" from a list. The app is a
 * paired one (paired-app.ts) if the run has one; otherwise that daemon presents one named client as
 * the app.
 */
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { must, shell, USER } from "./computer.js";
import { onThePhone, type Phone } from "./phone.js";
import { quickSessions } from "./quick-session.js";
import { MARK, PORT, ran, StandIn, TOOLS } from "./stand-in.js";

const APP = "cke2e-app"; // The client name that the test daemon presents as the Alfonso app.
// The public key of the test package index. With it the test daemon recognizes the installed programs
// as CortexKit's own, and only those get the permissions that they declare in the Credential Vault.
const TEST_INDEX_KEY = "IVL40Zt5HSRFMkLhXy6rbLfP+ntqXtMAl5YOBpiB2xI=";
export const KEY = "anthropic-gw-test";
const TURN_WAIT_MS = 180_000;
// Long enough to get past slow refreshes, so that one slow part doesn't hide the rest of the day.
const HIRE_WAIT_MS = 15 * 60_000;

export type Check = (what: string, ok: boolean, detail?: string) => void;
type Json = Record<string, any>;

const quoted = (value: string): string => `'${value.replaceAll("'", "'\\''")}'`;

interface Reply { result?: Json; error?: Json }
/** One call to a module, as the Alfonso app. */
export type App = (module: string, method: string, params: Json) => Promise<Reply>;

/** Modules wrap their answer once more. */
export const unwrapped = (reply: Reply): Reply => (reply.error ? reply : { result: reply.result?.result ?? reply.result });

/** The app as the test daemon presents it, for runs without an account and a paired app. */
export const presentedApp: App = async (module, method, params) => {
  const output = must(`./bun call.js $XDG_RUNTIME_DIR/subc-connection.json ${APP} chat ${module} ${method} ${quoted(JSON.stringify(params))}`, USER);
  return JSON.parse(output.trim().split("\n").at(-1)!) as Reply;
};

/** Waits without blocking this process, because the stand-in answers from it. */
export async function until<T>(limitMs: number, probe: () => T | undefined | Promise<T | undefined>): Promise<T | undefined> {
  const started = Date.now();
  for (;;) {
    const found = await probe();
    if (found !== undefined || Date.now() - started > limitMs) return found;
    await Bun.sleep(1_000);
  }
}

/** The model that a person would pick. The model list changes by itself, so no name is fixed here. */
export async function modelToHire(where: { runner_module: string; harness?: string } = { runner_module: "broca" }): Promise<{ provider: string; model: string } | undefined> {
  const models = (unwrapped(await presentedApp("striatum", "route.head_choices", where)).result?.models ?? []) as Json[];
  const model = models.find((one) => one.provider === KEY && String(one.model).includes("opus"))?.model as string | undefined;
  return model ? { provider: KEY, model } : undefined;
}

/** Right after a start the project and package lists may still be catching up with the message hub. */
export function onceTheHubAnswers(command: string): Promise<ReturnType<typeof shell> | undefined> {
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
Environment=CK_TEST_RELEASE_INDEX_PUBKEY=${TEST_INDEX_KEY}
Environment=SUBC_TEST_OPERATOR_SCRIPT=$HOME/confirm.txt
Environment=SUBC_TEST_OPERATOR_EVENTS=$HOME/confirmations.jsonl
ExecStart=
ExecStart="$HOME/.local/share/cortexkit/bin/ckdev-subc" --config-store-root "$HOME/.local/share/cortexkit/config-store"
X
systemctl --user daemon-reload && systemctl --user restart cortexkit-subc.service`, USER);
}

/** `person` is a paired app; without one, the test daemon presents this suite as the app. */
export async function firstChat(check: Check, person: App = presentedApp, searchByMeaning = false, phone?: Phone): Promise<void> {
  const fileText = `written-${randomBytes(6).toString("hex")}`;
  const standIn = new StandIn(fileText);
  await standIn.start();
  try {
    await tellTheStory(fileText, standIn, check, async (...call) => unwrapped(await person(...call)), searchByMeaning, phone);
  } finally {
    writeFileSync("stack-chat.json", `${JSON.stringify(standIn.served, null, 2)}\n`);
    await standIn.stop();
  }
}

async function tellTheStory(fileText: string, standIn: StandIn, check: Check, app: App, searchByMeaning: boolean, phone?: Phone): Promise<void> {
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
  // Git has no name on this computer, as on many a new customer's, and a worker must commit all the
  // same. The package gives the worker's checkout something to install.
  must(`git init -q -b main app-${run} && cd app-${run} && echo '# Test project' > README.md && echo node_modules > .gitignore && printf 'export const welcome = (name) => console.log("Hello, " + name);\\n' > entrance.js && npm init -y >/dev/null && npm install --silent is-number && git add . && git -c user.name=Test -c user.email=test@example.com commit -qm 'First commit' && git remote add origin https://example.com/app-${run}.git`, USER);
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
    const model = await modelToHire();
    if (!model) return undefined;
    const reply = await app("prefrontal", "agent.hire", {
      request_key: requestKey, name: `Bea ${run}`, tag: `bea-${run}`, purpose: "Look after the test project.",
      placement: { project_id: project }, harness: "broca", model,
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
  const ask = async (what: string, message: string, expected: (answer: string) => boolean, waitMs = TURN_WAIT_MS): Promise<void> => {
    const id = randomUUID();
    const sent = await app("occipital", "session.enqueue_user_message", { session, harness: "broca", clientMessageId: id, text: message });
    if (!sent.result?.ok) return check(what, false, JSON.stringify(sent));
    let latest: Json = {};
    const answer = await until(waitMs, async () => {
      latest = await page();
      const messages = (latest.messages ?? []) as Json[];
      const asked = messages.findIndex((m) => m.clientMessageId === id);
      return asked < 0 ? undefined : said(messages.slice(asked + 1)).find(expected);
    });
    check(what, answer !== undefined, answer?.replaceAll(/\s+/g, " ").slice(0, 160) ?? `no such answer after ${waitMs / 1000} s; last run ${JSON.stringify(latest.lastRun)}; the last calls: ${JSON.stringify(standIn.served.slice(-3).map(({ tools: _tools, ...rest }) => rest))}`);
  };

  await ask("the Fonso reads a file and answers", `${MARK.read}: what is the title of README.md?`, (a) => a.startsWith("The file says: Test project"));

  /** The models that Routing would pick from for a chat's summary; asking runs no model. */
  const summaryModels = (): Json[] => JSON.parse(must("./ck striatum what-if magic-context.summary --json", USER)).results[0].adequate;

  // A key that is paid per use serves only named models until the person allows more. A worker, a
  // lookup and a summary name none, so this setting is part of the ordinary first day, and the
  // refusal must say so.
  check("a chat's summary doesn't use a pay-per-use key without that permission", summaryModels().length === 0);
  await ask("a lookup without that permission says how to give it", `${MARK.unallowed}: please look up the project's name.`, (a) => a.startsWith("The lookup says:") && /pay[- ]per[- ]use/i.test(a) && /allow/i.test(a));
  must(`echo '{ "providers": { "${KEY}": { "pin_only": false } } }' > ~/.config/cortexkit/striatum.jsonc; sleep 5`, USER);
  check("with the permission a chat's summary finds a model", summaryModels().length > 0);
  await ask("a lookup answers the Fonso", `${MARK.lookup}: please look up the project's name.`, (a) => a.startsWith("The lookup says:") && a.includes("called Test project"));
  await ask("a worker commits a file and its result comes back", `${MARK.worker}: please let a worker add a file.`, (a) => a.startsWith("The worker delivered:") && a.includes("hello.txt"));
  const worker = standIn.served.findLast((call) => call.who === "worker");
  const file = shell(`cd app-${run} && for c in $(git rev-list --all); do git show $c:hello.txt 2>/dev/null; done`, USER).output;
  const author = shell(`cd app-${run} && git log --all --format='%an: %s' | grep 'Add hello.txt'`, USER).output.trim();
  check("a worker commits although Git has no name on this computer", author.startsWith("Alfonso worker:"), author);
  check("the project's packages are installed in the worker's checkout", standIn.served.some((call) => call.who === "worker" && call.lastResult.includes(MARK.packages)));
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
  const commandRan = (step: string): boolean => shell(`test -e ${ran(step)}`, USER).exitCode === 0;
  must(`rm -f ${ran(MARK.declined)} ${ran(MARK.allowed)}`, USER);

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

  await ask("the Fonso tries its tools", `${MARK.tools}: please try your tools.`, (a) => a === "The tools have answered.");
  for (const [index, tool] of TOOLS.entries()) {
    const answer = standIn.toolAnswers[index] ?? "no answer";
    check(`${tool.name}(${JSON.stringify(tool.args).slice(0, 60)}) works for a new Fonso`, tool.expected.test(answer), tool.expected.test(answer) ? "" : answer.slice(0, 600));
  }

  await ask("the Fonso looks for the guides that it's told to read", `${MARK.guides}: please read your guides.`, (a) => a === "The guides have answered.");
  const unknown = [...standIn.guides].filter(([, answer]) => answer.length < 400 || /unknown skill|not found/i.test(answer.slice(0, 200)));
  check(`every guide that a Fonso is told to read exists (${standIn.guides.size})`, standIn.guides.size > 0 && unknown.length === 0, unknown.map(([id, answer]) => `${id}: ${answer.slice(0, 160)}`).join("\n"));

  let flows: Json[] = [];
  const running = await until(120_000, async () => {
    const { result } = await app("prefrontal", "agent.configuration", { agentId: fonso });
    // GitHub's wait until the person has added a GitHub key.
    flows = ((result?.flows ?? []) as Json[]).filter((flow) => flow.need === "mandatory" && flow.runs === "automatic" && flow.state !== "needs_setup");
    return flows.length > 0 && flows.every((flow) => flow.ensure?.state === "ensured") ? true : undefined;
  });
  check(`the Fonso's standard automations run (${flows.map((flow) => `${flow.title}: ${flow.ensure?.state}`).join(", ")})`, running === true, running ? "" : JSON.stringify(flows).slice(0, 1_000));
  await ask("a reminder that the Fonso sets arrives in the chat", `${MARK.reminder}: please remind yourself in a moment.`, (a) => a === "The reminder has arrived.", 300_000);

  // One that writes only to its own Fonso needs no approval.
  const manifest = {
    format: 1, id: "fresh-install-check", version: 1, title: "Fresh install check",
    purpose: "Send this Fonso one message a minute to prove that its own automations run.",
    explanation: "A Fonso can install an automation for itself, and its messages arrive.",
    trigger: { schedule: { interval: "60s", missed: "skip" } }, audience: { kind: "agent", id: fonso }, sinks: [{ agent: "$audience", digest_max: "wake" }],
  };
  const script = `const runs = ((await kv.get("runs")) ?? 0) + 1;\nawait sink.digest("${fonso}", { title: "Fresh install check", body: \`Run number \${runs}.\` }, "wake");\nawait kv.set("runs", runs);\n`;
  must(`mkdir -p app-${run}/automation && printf %s ${quoted(JSON.stringify(manifest))} > app-${run}/automation/manifest.json && printf %s ${quoted(script)} > app-${run}/automation/flow.js`, USER);
  await ask("a Fonso's own automation runs without an approval", `${MARK.automation}: please install the automation.`, (a) => a === "The automation has run twice.", 300_000);

  /** Answers the Fonso's question, as Alfonso does. */
  const answerQuestion = async (): Promise<string | undefined> => {
    const open = await until(60_000, async () => {
      const pending = (await app("prefrontal", "ask.list_pending_for_user", {})).result as unknown;
      return Array.isArray(pending) ? (pending as Json[]).find((one) => String(one.question).includes("page's title")) : undefined;
    });
    if (!open) return "the question didn't reach the person within a minute";
    const kept = await app("prefrontal", "ask.persist_answer", { requestID: open.requestID, answer: MARK.choice, answeredAt: Date.now() });
    return kept.result?.ok ? undefined : JSON.stringify(kept);
  };
  const [questionProblem] = await Promise.all([
    answerQuestion(),
    ask("the person's answer reaches the Fonso", `${MARK.question}: please ask me something.`, (a) => a === `The person says: ${MARK.choice}`),
  ]);
  check("the person sees the Fonso's question and answers it", !questionProblem, questionProblem ?? "");

  const strict = standIn.served.find((one) => one.lastResult.includes("autonomy config unreadable"));
  check("the Fonso's question follows its own settings", strict === undefined, strict?.lastResult.slice(0, 300));

  await quickSessions(check, app, project);
  if (phone) await onThePhone(check, phone, `Bea ${run}`, ask);

  const second = await app("prefrontal", "agent.hire", {
    request_key: randomUUID(), name: `Ada ${run}`, tag: `ada-${run}`, purpose: "Help the first Fonso.", persona: { package: "@cortexkit/persona-assistant" },
    placement: { project_id: project, hire: true }, harness: "broca", model: await modelToHire(),
  });
  check("a second Fonso, an assistant, is hired", second.result?.state === "started", second.result?.state === "started" ? "" : JSON.stringify(second));
  // Its package is installed already, unlike at the first hire.
  const third = await app("prefrontal", "agent.hire", {
    request_key: randomUUID(), name: `Cem ${run}`, tag: `cem-${run}`, purpose: "Look after the test project, too.", persona: { package: "@cortexkit/persona-swe-head" },
    placement: { project_id: project, hire: true }, harness: "broca", model: await modelToHire(),
  });
  check("another Fonso with the first one's persona is hired", third.result?.state === "started", third.result?.state === "started" ? "" : JSON.stringify(third));
  await ask("a Fonso writes to another one", `${MARK.peer}: please write to your colleague called Ada ${run}.`, (a) => a.startsWith("The message:") && /pmid=/.test(a));
  check("the other Fonso reads the message", (await until(90_000, () => standIn.helloArrived || undefined)) === true);

  must("umask 077; printf not-a-real-key-but-long-enough > secret.txt && ./ck auth secret put ck-e2e-key --kind api-key --host example.com --material-file secret.txt && rm -f secret.txt", USER);
  const [secretProblem] = await Promise.all([
    allowSecret(presentedApp),
    ask("the Fonso calls a service with a key from the vault", `${MARK.secret}: please call the service.`, (a) => a.startsWith("The service says:") && a.includes("status 200")),
  ]);
  check("the person allows the use of that key on the computer", !secretProblem, secretProblem ?? "");
  const stayed = await removeWhileTheVaultIsOff(presentedApp);
  check("a permission removed while the vault is off is gone once it runs again", !stayed, stayed ?? "");

  if (searchByMeaning) {
    await ask("search by meaning finds code and memories", `${MARK.meaning}: please search by meaning.`, (a) => a.startsWith("By meaning:") && a.includes("entrance.js") && a.includes("semantic: ready") && a.includes("has one README"));
  }

  // Routing chooses the worker's and the lookup's model, so compare with what was really used.
  const used = [...new Set(standIn.served.filter((call) => call.who !== "other").map((call) => call.model))];
  const missing = await until(120_000, () => (used.every((model) => chargedModels(startedAt).includes(model)) ? [] : undefined))
    ?? used.filter((model) => !chargedModels(startedAt).includes(model));
  check(`the Spending Tracker priced every model that ran (${used.join(", ")})`, missing.length === 0, missing.length === 0 ? "" : `without a price: ${missing.join(", ")}`);
}

/**
 * Waits for the vault's question about a key and allows it, as Alfonso on the same computer does.
 * A vault whose permissions hold on all of a person's computers asks with a `grant` card, any other one with a `secret_use` card.
 */
async function allowSecret(person: App): Promise<string | undefined> {
  const clientFeatures = ["secret-use-approval", "secret-use-envelope", "grant-card", "grant-card-alternatives", "grant-card-secrets"];
  const card = await until(90_000, async () => {
    const { result } = unwrapped(await person("cingulate", "consent.list_pending", { clientFeatures }));
    return ((result?.records ?? []) as Json[]).find((record) => record.kind === "secret_use" || record.kind === "grant");
  });
  if (!card) return "no question from the vault came within 90 seconds";
  const home = unwrapped(await person("claustrum", "secret.home", {}));
  const { mode, device_fingerprint } = home.result?.desktop_approval ?? {};
  if (mode !== "confirm") return `the vault doesn't take approvals on this computer: ${JSON.stringify(home.error ?? home.result?.desktop_approval)}`;
  const now = Date.now();
  // A `grant` card's longer choices need the app's own signature, "For a day" doesn't.
  const [duration, choiceId, hours] = card.kind === "grant" ? ["session", "session", 24] : ["hour", "allow", 1];
  const statements: string[] = card.kind === "grant" ? [card.grant.local_statement_b64url] : card.secretUse.items.map((item: Json) => item.statement_b64url);
  const items = statements.map((encoded) => {
    const statement = Buffer.from(encoded, "base64url");
    return { request_id: JSON.parse(statement.toString()).request_id, statement_sha256: createHash("sha256").update(statement).digest("hex") };
  });
  // The vault accepts only the canonical form: these members in this order, without spaces.
  const envelope = JSON.stringify({ decision: "allow", device_fingerprint, duration, grant_expires_at_ms: now + hours * 3_600_000, issued_at_ms: now, items, v: "ck-secret-use-envelope/v1" });
  const allowed = unwrapped(await person("claustrum", "secret.approve", { envelope_b64url: Buffer.from(envelope).toString("base64url"), card_ref: card.elicitationId }));
  const granted = ((allowed.result?.results ?? []) as Json[]).every((result) => result.outcome === "granted") && !allowed.error;
  if (!granted) return JSON.stringify(allowed);
  // The vault holds the permission. The answer to the card tells the waiting command about it.
  const answered = unwrapped(await person("cingulate", "consent.answer", { elicitationId: card.elicitationId, choiceId, clientFeatures }));
  return answered.error && JSON.stringify(answered.error);
}

/** Removes the test key's permission while the vault can't hear it. Approvals has to pass that on at the vault's next start. */
async function removeWhileTheVaultIsOff(person: App): Promise<string | undefined> {
  // Approvals shows what it read last while a module is off, so the first read has to come before the stop.
  const permission = async (): Promise<Json | undefined> => {
    const { result } = unwrapped(await person("cingulate", "permissions.list_all", { clientFeatures: ["last-read-permissions"] }));
    const vault = ((result?.modules ?? []) as Json[]).find((one) => one.module === "claustrum");
    return ((vault?.grants ?? vault?.last_read?.grants ?? []) as Json[]).find((grant) => JSON.stringify(grant).includes("ck-e2e-key"));
  };
  const before = await permission();
  if (!before) return "the permission isn't in the list";
  must("./ck module stop claustrum", USER);
  try {
    const removed = unwrapped(await person("cingulate", "permissions.revoke", { module: "claustrum", id: before.id }));
    if (removed.result?.outcome !== "pending") return `the removal didn't wait for the vault: ${JSON.stringify(removed)}`;
  } finally {
    must("./ck module start claustrum", USER);
  }
  const gone = await until(60_000, async () => (/^claustrum: ok/.test(shell("./ck health claustrum", USER).output) && !(await permission()) ? true : undefined));
  return gone ? undefined : "the permission is still there after 60 seconds";
}

/** The models with a priced call since `sinceMs`, from the Spending Tracker's own store. */
function chargedModels(sinceMs: number): string[] {
  const query = `SELECT DISTINCT e.model FROM usage_event e JOIN priced_charge c ON c.event_key = e.event_key WHERE e.occurred_at_ms >= ${sinceMs} AND c.outcome = 'priced' AND c.charge_nanos > 0`;
  const program = `import { Database } from "bun:sqlite"; const db = new Database(process.env.HOME + "/.local/share/cortexkit/astrocyte/store.db", { readonly: true }); console.log(JSON.stringify(db.query(${JSON.stringify(query)}).all().map((row) => row.model)));`;
  return JSON.parse(must(`./bun -e ${quoted(program)}`, USER)) as string[];
}
