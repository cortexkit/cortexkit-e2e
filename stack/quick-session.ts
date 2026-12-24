/** Quick sessions: chats that a person opens in a project without hiring an agent (a Fonso), one for each program that can run them. */
import { randomUUID } from "node:crypto";

import { type App, type Check, modelToHire, until } from "./chat.js";
import { shell, USER } from "./computer.js";
import { MARK } from "./stand-in.js";

type Json = Record<string, any>;

const HOSTS = [
  { runner: "broca", harness: "broca", title: "Model Runner" },
  // The test's gateway key serves Claude models, which this program can use, too.
  { runner: "thalamus-harness", harness: "claude-code", title: "Claude Code", install: "claude-code" },
];

export async function quickSessions(check: Check, app: App, project: string): Promise<void> {
  for (const { title, install, ...host } of HOSTS) {
    if (install) {
      const installed = shell(`./ck harness install ${install}`, USER);
      check(`${title} installs`, installed.exitCode === 0, installed.output.slice(-600));
      if (installed.exitCode !== 0) continue;
    }
    // A program's models are offered a little after it was installed.
    const model = await until(120_000, () => modelToHire({ runner_module: host.runner, harness: host.harness }));
    check(`models are offered for ${title}`, model !== undefined);
    if (!model) continue;
    // Agent Coordination opens the chat with its first message. The app sends every later one through Chat Views (occipital).
    const opened = await app("prefrontal", "session.open", {
      request_key: randomUUID(), project_id: project, persona: "@cortexkit/persona-session-code", model, host,
      message: { text: `${MARK.quick}: hello.`, client_message_id: randomUUID() },
    });
    const session = opened.result?.session?.session as string | undefined;
    check(`a quick session opens on ${title}`, session !== undefined, session ? "" : JSON.stringify(opened));
    if (!session) continue;

    const waitFor = async (what: string, words: string): Promise<void> => {
      let page: Json = {};
      const there = await until(90_000, async () => {
        page = (await app("occipital", "session.transcript_page", { session, harness: host.harness, limit: 20, acceptTurnEnds: true, acceptTurnSaid: true })).result ?? {};
        return ((page.messages ?? []) as Json[]).some((m) => m.role === "assistant" && JSON.stringify(m.parts ?? []).includes(words)) || undefined;
      });
      check(`${what} on ${title}`, there === true, there ? "" : `last run ${JSON.stringify(page.lastRun)}; ${JSON.stringify(page.messages ?? page).slice(-1_200)}`);
    };
    await waitFor("the quick session answers its first message", "Hello from the quick session.");
    const sent = await app("occipital", "session.enqueue_user_message", { session, harness: host.harness, clientMessageId: randomUUID(), text: `${MARK.quickAgain}: what is the title of README.md?` });
    if (!sent.result?.ok) check(`the quick session takes a second message on ${title}`, false, JSON.stringify(sent));
    else await waitFor("the quick session reads a file for its second message", "The quick session read: Test project");
  }
}
