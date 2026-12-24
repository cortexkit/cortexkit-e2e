/**
 * "Notices from GitHub" the way a customer sets them up: a read-only GitHub key, a project whose
 * folder is a checkout of the repository, and one sentence to the Fonso.
 *   bun stack/notices.ts <owner/repo> <words of the event> <ck-subc-under-test>   (the GitHub key on standard input)
 * It runs after run.ts with `--test-daemon`, on the installation that run.ts left. Somebody else
 * then has to make an event in the repository that contains these words, such as a new issue.
 *
 * CK_STACK_KEY_USER names a second test user on this machine, whose installation is signed in to the
 * same account and joined to this one, as a person's other computer would be. The key then goes
 * there. The checkout and the Fonso stay here, so the other installation has no folder of the
 * repository that it can watch.
 */
import { randomBytes, randomUUID } from "node:crypto";

import { KEY, modelToHire, onceTheHubAnswers, presentedApp, unwrapped, until, useTestDaemon } from "./chat.js";
import { must, shell, USER } from "./computer.js";
import { MARK, PORT, StandIn } from "./stand-in.js";

type Json = Record<string, any>;

const [repo, words, testDaemon] = process.argv.slice(2) as [string, string, string];
const key = (await Bun.stdin.text()).trim();
const watcher = process.env.CK_STACK_KEY_USER || USER;
const call = (module: string, method: string, params: Json = {}) => presentedApp(module, method, params).then(unwrapped);
const say = (what: string): void => console.log(`${new Date().toISOString().slice(11, 19)}  ${what}`);
const plexus = (): Json => JSON.parse(shell("./ck --json health plexus", watcher).output || "{}").metrics ?? {};
const healthy = (): true | undefined => {
  const { exitCode, output } = shell("./ck health", USER);
  return exitCode === 0 && /^prefrontal +ok/m.test(output) && /^plexus +ok/m.test(output) && !/ unknown /.test(output) ? true : undefined;
};

const standIn = new StandIn("");
await standIn.start();
try {
  await useTestDaemon(testDaemon);
  if (!(await until(120_000, healthy))) throw new Error("the modules didn't come up");
  const run = randomBytes(3).toString("hex");
  shell(`./ck auth remove --id apikey:${KEY}`, USER);
  shell("./ck auth remove --id apikey:github", watcher);
  must(`printf not-a-real-key > key.txt && ./ck auth put --id apikey:${KEY} --payload-file key.txt --gateway-base-url http://127.0.0.1:${PORT} --gateway-auth-header x-api-key --gateway-auth-scheme raw --provider-id ${KEY} && rm -f key.txt`, USER);
  must(`git clone -q --depth 1 https://github.com/${repo}.git repo-${run}`, USER);
  const registered = await onceTheHubAnswers(`./ck projects register repo-${run} ~/repo-${run}`);
  // An earlier try on this installation has registered the repository already.
  const project = registered?.output.match(/root_key_exists: .*(pj-[0-9a-f]+)/)?.[1] ?? must("./ck projects list", USER).match(new RegExp(`(pj-[0-9a-f]+)\\s+repo-${run}`))?.[1];
  if (!project) throw new Error(`the project wasn't registered: ${registered?.output ?? "the message hub wasn't ready for two minutes"}`);
  await call("entorhinal", "assign_workspace", { projectId: project, workspaceId: "wk-home", workspaceName: "Home", requestKey: `workspace-${run}` });
  let last: Json = {};
  const fonso = await until(180_000, async () => {
    last = await call("prefrontal", "agent.hire", { request_key: randomUUID(), name: `Watcher ${run}`, tag: `watcher-${run}`, purpose: "Watch the repository.", placement: { project_id: project }, harness: "broca", model: await modelToHire() });
    return last.result?.state === "started" ? (last.result.agent_id as string) : undefined;
  });
  if (!fonso) throw new Error(`no Fonso was hired: ${JSON.stringify(last)}`);
  const session = await until(60_000, async () => (((await call("prefrontal", "fleet.status")).result?.agents ?? []) as Json[]).find((a) => a.agentId === fonso)?.residence?.session as string | undefined);
  await call("occipital", "session.enqueue_user_message", { session, harness: "broca", clientMessageId: randomUUID(), text: `${MARK.watch}: please watch our GitHub repository ${repo}.` });
  const watching = await until(120_000, () => standIn.served.find((one) => one.answer.includes("The watch: ")));
  say(watching ? `the Fonso set up its watch: ${watching.lastResult.slice(0, 500)}` : `the Fonso set up no watch: ${JSON.stringify(standIn.served.slice(-2)).slice(0, 1_500)}`);

  const login = Bun.spawn(["sudo", "-n", "-u", watcher, "-H", "bash", "-c", "cd ~; XDG_RUNTIME_DIR=/run/user/$(id -u) ./ck auth login --provider github --payload-file -"], { cwd: "/", env: process.env, stdin: "pipe", stdout: "pipe", stderr: "pipe" });
  login.stdin.write(`${key}\n`);
  await login.stdin.end();
  const answer = (await new Response(login.stdout).text()) + (await new Response(login.stderr).text());
  say(`the key is stored (exit ${await login.exited}): ${answer.replaceAll(key, "<key>").trim().slice(0, 600)}`);

  const stored = Date.now();
  let shown = "";
  const show = (): void => {
    const { connections, schedulerPollsCompleted, unreadableRepositories, watchGithub } = plexus();
    const now = `${connections} connections, ${schedulerPollsCompleted ? "GitHub was asked" : "GitHub not asked yet"}, the watch is ${watchGithub?.state}, not readable: ${JSON.stringify(unreadableRepositories ?? [])}`;
    if (now !== shown) say(`Service Connections after ${Math.round((Date.now() - stored) / 1000)} s: ${(shown = now)}`);
  };
  const heard = await until(40 * 60_000, () => { show(); return standIn.served.find((one) => one.lastUser.includes(words) || one.lastResult.includes(words)); });
  say(heard ? `the Fonso heard it: ${heard.lastUser.slice(-600)}` : `the Fonso heard nothing in 40 minutes; its last calls: ${JSON.stringify(standIn.served.slice(-2)).slice(0, 1_500)}`);
  if (!heard) process.exitCode = 1;

  must("./ck auth remove --id apikey:github", watcher);
  const removed = Date.now();
  await until(120_000, () => { show(); return Date.now() - removed > 90_000 ? true : undefined; });
} finally {
  await standIn.stop();
}
process.exit();
