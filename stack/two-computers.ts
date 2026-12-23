#!/usr/bin/env bun
/**
 * One step on one of two test computers that share an account, for what a single computer can't
 * show: joining the first computer's message hub, and a Fonso that moves with its chat.
 *
 *   sign-in <account id>          the passkey as JSON on stdin; prints this computer's name and fingerprint
 *   accept <fingerprint>          on the first computer, while the second one joins
 *   join                          on the second computer: `ck setup join`, as Setup tells the person
 *   state                         the shared log, the Fonsos and their moves
 *   move <Fonso id> <computer>    from the computer that holds it; ends when it has left
 *   hire <name> <project id>      a second Fonso, with nothing open that would hold a move back
 *   ask <Fonso id>                on the computer that holds it now, with a stand-in model
 *   hub-files                     how many files of finished moves still wait on the hub to be deleted
 *
 * Both computers need run.ts's installation with `--test-daemon`; the second one with `--role additional`.
 */
import { randomBytes, randomUUID } from "node:crypto";

import type { Passkey } from "./browser.js";
import { KEY, MODEL, presentedApp, unwrapped, until } from "./chat.js";
import { must, shell, USER } from "./computer.js";
import { signIn } from "./sign-in.js";
import { MARK, PORT, StandIn } from "./stand-in.js";
import { Terminal } from "./terminal.js";

type Json = Record<string, any>;

const call = (module: string, method: string, params: Json = {}) => presentedApp(module, method, params).then(unwrapped);

/** Both sides ask whether the same six digits stand on the other screen; whoever runs this compares them. */
async function confirmed(command: string): Promise<void> {
  const password = randomBytes(12).toString("hex");
  must(`sudo chpasswd <<< '${USER}:${password}'`);
  const { exitCode, said } = await new Terminal(command).converse([
    [/Choose an answer \[\d+\]: /, "1"],
    [/\[y\/n\]:? ?/i, "y"],
    [/Password[^\n]*:/, password],
  ], 100_000);
  console.log(`${said}\nended with ${exitCode}`);
  if (exitCode !== 0) process.exitCode = 1;
}

async function move(fonso: string, to: string): Promise<void> {
  const began = Date.now();
  const started = await call("entorhinal", "agent.move", { agent_id: fonso, to, request_key: randomUUID() });
  console.log(JSON.stringify(started));
  const cut = started.result?.cut_id as string | undefined;
  if (!cut) return void (process.exitCode = 1);
  let last = "";
  const step = await until(300_000, async () => {
    const status = await call("entorhinal", "agent.move_status", { cut_id: cut });
    const now = JSON.stringify(status);
    if (now !== last) console.log(`${Math.round((Date.now() - began) / 1000)} s: ${now.slice(0, 1_500)}`);
    last = now;
    const name = (status.result?.step ?? status.result?.move?.step) as string | undefined;
    return ["released", "done", "aborted"].includes(name ?? "") ? name : undefined;
  });
  if (step !== "released") process.exitCode = 1;
  console.log(`the move ended as ${step} after ${Math.round((Date.now() - began) / 1000)} s`);
}

async function hire(name: string, project: string): Promise<void> {
  const hired = await call("prefrontal", "agent.hire", {
    request_key: randomUUID(), name, tag: name.toLowerCase(), purpose: "Help the first Fonso.", persona: { package: "@cortexkit/persona-assistant" },
    placement: { project_id: project, hire: true }, harness: "broca", model: { provider: KEY, model: MODEL },
  });
  console.log(JSON.stringify(hired).slice(0, 1_000));
  if (hired.result?.state !== "started") process.exitCode = 1;
}

async function ask(fonso: string): Promise<void> {
  const standIn = new StandIn("");
  await standIn.start();
  try {
    shell(`./ck auth remove --id apikey:${KEY}`, USER);
    must(`printf not-a-real-key > key.txt && ./ck auth put --id apikey:${KEY} --payload-file key.txt --gateway-base-url http://127.0.0.1:${PORT} --gateway-auth-header x-api-key --gateway-auth-scheme raw --provider-id ${KEY} && rm -f key.txt`, USER);
    const session = await until(60_000, async () => (((await call("prefrontal", "fleet.status")).result?.agents ?? []) as Json[]).find((a) => a.agentId === fonso)?.residence?.session as string | undefined);
    if (!session) throw new Error("the Fonso has no chat here");
    const page = async (): Promise<Json[]> => ((await call("occipital", "session.transcript_page", { session, harness: "broca", limit: 40, acceptTurnEnds: true, acceptTurnSaid: true })).result?.messages ?? []) as Json[];
    const before = await page();
    console.log(`the chat has ${before.length} messages, the first: ${JSON.stringify(before[0]).slice(0, 300)}`);
    const id = randomUUID();
    console.log("sent:", JSON.stringify(await call("occipital", "session.enqueue_user_message", { session, harness: "broca", clientMessageId: id, text: `${MARK.read}: what is the title of README.md?` })));
    const answer = await until(180_000, async () => {
      const messages = await page();
      const asked = messages.findIndex((m) => m.clientMessageId === id);
      return asked < 0 ? undefined : messages.slice(asked + 1).flatMap((m) => (m.parts ?? []) as Json[]).find((p) => p.type === "message" && String(p.text).startsWith("The file says:"))?.text as string | undefined;
    });
    console.log(answer ?? `no answer; the last calls: ${JSON.stringify(standIn.served.slice(-3).map(({ tools: _tools, ...rest }) => rest))}`);
    if (!answer?.includes("Test project")) process.exitCode = 1;
  } finally {
    await standIn.stop();
  }
}

const [step, ...rest] = process.argv.slice(2);
if (step === "sign-in") {
  await signIn({ id: rest[0]!, passkey: JSON.parse(await Bun.stdin.text()) as Passkey, chrome: "google-chrome" });
  console.log(must("./ck callosum fingerprint; ./ck callosum devices list --json", USER).slice(0, 3_000));
} else if (step === "accept") await confirmed(`./ck callosum pair --computer ${rest[0]}`);
else if (step === "join") await confirmed("TERM=dumb ./ck setup join"); // Otherwise it draws full-screen pages.
else if (step === "state") {
  console.log(shell("./ck projects log status; ./ck projects list; ./ck agents list", USER).output);
  console.log(JSON.stringify(await call("entorhinal", "agent.moves")).slice(0, 3_000));
} else if (step === "move") await move(rest[0]!, rest[1]!);
else if (step === "hire") await hire(rest[0]!, rest[1]!);
else if (step === "ask") await ask(rest[0]!);
else if (step === "hub-files") {
  const read = `import os, sqlite3; print(sqlite3.connect("file:" + os.path.expanduser("~/.local/share/cortexkit/engram/store.db") + "?mode=ro", uri=True).execute("select count(*) from session_hub_outstanding_deletes").fetchone()[0])`;
  console.log(must(`python3 -c '${read}'`, USER).trim());
} else throw new Error(`unknown step ${step}`);
process.exit();
