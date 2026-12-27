/** Quick sessions: chats that a person opens in a project without hiring an agent (a Fonso), one for each program that can run them. */
import { randomUUID } from "node:crypto";

import { type App, type Check, modelToHire, until } from "./chat.js";
import { type Chat, readChat } from "./chat-list.js";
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
      let chat: Chat | undefined;
      const there = await until(90_000, async () => {
        chat = await readChat(app, session, host.harness);
        return chat.entries.some((e) => (e.kind === "say" || e.kind === "passage") && String(e.content?.text).includes(words)) || undefined;
      });
      check(`${what} on ${title}`, there === true, there ? "" : `the chat's state ${JSON.stringify(chat?.state)}; ${JSON.stringify(chat?.entries).slice(-1_200)}`);
    };
    await waitFor("the quick session answers its first message", "Hello from the quick session.");
    const sent = await app("occipital", "session.enqueue_user_message", { session, harness: host.harness, clientMessageId: randomUUID(), text: `${MARK.quickAgain}: what is the title of README.md?` });
    if (!sent.result?.ok) check(`the quick session takes a second message on ${title}`, false, JSON.stringify(sent));
    else await waitFor("the quick session reads a file for its second message", "The quick session read: Test project");
  }
}
