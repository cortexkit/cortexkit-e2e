/**
 * The AI provider for the first chat: a local server with prepared answers. It recognizes who is
 * asking (the Fonso, its worker or its lookup) by the tools and the marker in the request, and
 * counts the tool results since that marker to know the next step.
 */
import { LLMock } from "@copilotkit/aimock";

import { USER } from "./computer.js";

/** Two test users on one computer each need a port of their own. */
export const PORT = Number(process.env.CK_STACK_MODEL_PORT ?? 4010);

/** Words that connect a request to its part of the story. They travel in the prompts. */
export const MARK = { read: "STEP-READ", unallowed: "STEP-UNALLOWED", lookup: "STEP-LOOKUP", worker: "STEP-WORKER", room: "STEP-ROOM", declined: "STEP-DECLINED", allowed: "STEP-ALLOWED", secret: "STEP-SECRET", tools: "STEP-TOOLS", reminder: "STEP-REMINDER", reminded: "THE-REMINDER-ITSELF", question: "STEP-QUESTION", choice: "Use green", guides: "STEP-GUIDES", meaning: "STEP-MEANING", automation: "STEP-AUTOMATION", peer: "STEP-PEER", watch: "STEP-WATCH", notify: "STEP-NOTIFY", quick: "STEP-QUICK", quickAgain: "STEP-QUICK-AGAIN", hello: "HELLO-FROM-THE-FIRST", packages: "PACKAGES-ARE-THERE", lookupTask: "TASK-LOOKUP", workerTask: "TASK-WORKER" };

/** One harmless call of each tool that another module serves, with what must be in its answer. */
export const TOOLS: { name: string; args: Record<string, unknown>; expected: RegExp }[] = [
  { name: "github_code_search", args: { query: "fn main(", language: ["Rust"] }, expected: /\.rs/ },
  { name: "flow", args: { action: "list" }, expected: /cortexkit--flow-remind-at/ },
  { name: "flow", args: { action: "events" }, expected: /\w+\.\w+/ },
  { name: "ctx_memory", args: { action: "write", content: "The test project has one README.", category: "ARCHITECTURE", ids: [] }, expected: /#?\d+/ },
  // The memory written just before may already stand in the prompt; then the search says so instead of repeating it.
  { name: "ctx_search", args: { query: "how many README files does the test project have?" }, expected: /has one README|1 match found, all already visible/ },
  { name: "knowhow", args: { query: "How do I use the browser?" }, expected: /browser/i },
  { name: "peer_list", args: {}, expected: /you: name=Bea/ },
  { name: "inbox", args: { action: "list" }, expected: /inbox|unread|items|empty/i },
  { name: "board", args: { verb: "show" }, expected: /board|lane|empty/i },
  { name: "search", args: { query: "Test project" }, expected: /README/ },
  // A server has no desktop, and many have no Chrome. The refusals must say that and nothing about permissions.
  { name: "codemode", args: { code: "return await tools.browser_use({ action: 'navigate', url: 'https://example.com', intent: 'Open a test page', severity: { tier: 1, credential: false, financial: false } })" }, expected: /no desktop that the browser can open|Google Chrome wasn.t found/ },
  { name: "codemode", args: { code: "try { return await tools.computer_use({ action: 'list_apps' }) } catch (error) { return String(error?.message ?? error) }" }, expected: /desktop|display|screen/i },
  // A new customer has no key for pictures yet, so only that it answers counts, not how many models it lists.
  { name: "codemode", args: { code: "return await tools.media({ action: 'models', kind: 'image' })" }, expected: /completed/ },
];

/** What a command outside the sandbox writes. Another test user's file there can't be removed. */
export const ran = (step: string): string => `/var/tmp/${USER}-${step}`;

interface Message { role: string; content?: unknown }
interface Request { model: string; messages: Message[]; tools?: { function?: { name: string }; name?: string }[] }
export interface Served { who: "fonso" | "worker" | "lookup" | "quick session" | "other"; model: string; tools: string[]; lastUser: string; lastResult: string; answer: string }

type Answer = { content: string } | { toolCalls: { name: string; arguments: string }[] };
const call = (name: string, args: Record<string, unknown>): Answer => ({ toolCalls: [{ name, arguments: JSON.stringify(args) }] });

const text = (message: Message): string => (typeof message.content === "string" ? message.content : JSON.stringify(message.content ?? ""));

/** The tool results since the last user message that holds `mark`. */
function resultsSince(messages: Message[], mark: string): string[] {
  const from = messages.findLastIndex((m) => m.role === "user" && text(m).includes(mark));
  return messages.slice(from + 1).filter((m) => m.role === "tool").map(text);
}

export class StandIn {
  readonly served: Served[] = [];
  /** Every guide that a Fonso's prompt or tools tell it to read, and what `knowhow` answered. */
  readonly guides = new Map<string, string>();
  /** The first Fonso's message has reached the second one. */
  helloArrived = false;
  /** What each of `TOOLS` answered, in the same order. */
  toolAnswers: string[] = [];
  private readonly mock = new LLMock({ port: PORT, logLevel: "silent" });

  /** `fileText` is what the worker writes, so a later check can tell this run's file from any other. */
  constructor(private readonly fileText: string) {}

  async start(): Promise<void> {
    this.mock.on({}, (request) => {
      const { who, answer } = this.answer(request as unknown as Request);
      const tools = ((request as unknown as Request).tools ?? []).map((t) => t.function?.name ?? t.name ?? "?");
      const lastUser = text((request as unknown as Request).messages.findLast((m) => m.role === "user") ?? { role: "user" });
      const lastResult = text((request as unknown as Request).messages.findLast((m) => m.role === "tool") ?? { role: "tool" });
      this.served.push({ who, model: request.model, tools, lastUser: lastUser.slice(-300), lastResult: lastResult.slice(0, 1_000), answer: JSON.stringify(answer).slice(0, 300) });
      // Without token counts the Spending Tracker has nothing to price.
      return { ...answer, usage: { input_tokens: 1200, output_tokens: 80 } };
    });
    await this.mock.start();
  }

  stop(): Promise<void> {
    return this.mock.stop();
  }

  private answer({ messages, tools = [] }: Request): { who: Served["who"]; answer: Answer } {
    const has = (name: string): boolean => tools.some((t) => (t.function?.name ?? t.name) === name);
    const all = messages.filter((m) => m.role === "user").map(text).join("\n");
    if (all.includes(MARK.hello)) this.helloArrived = true;
    // Only a Fonso talks to the person. A worker's and a lookup's request carry the task's own marker.
    if (has("say")) {
      const told = JSON.stringify([tools, messages.filter((m) => m.role === "system")]);
      for (const [, id] of told.matchAll(/knowhow\(\s*(?:\{\s*)?id\s*[:=]\s*\\*"([a-z0-9._-]+)\\*"/g)) if (!this.guides.has(id!)) this.guides.set(id!, "not asked for");
      return { who: "fonso", answer: this.fonso(messages, all) };
    }
    if (all.includes(MARK.workerTask)) return { who: "worker", answer: this.worker(messages) };
    if (all.includes(MARK.quick)) return { who: "quick session", answer: this.quick(messages, all) };
    if (all.includes(MARK.lookupTask)) return { who: "lookup", answer: this.lookup(messages) };
    return { who: "other", answer: { content: "Nothing to add." } };
  }

  private fonso(messages: Message[], all: string): Answer {
    // The chat keeps the earlier steps, so the last one that the person asked for counts.
    const step = messages.filter((m) => m.role === "user").map((m) => text(m).match(/STEP-[A-Z]+/)?.[0]).findLast((mark) => mark !== undefined);
    if (!step) return { content: "Hello." };
    const results = resultsSince(messages, step);
    const last = results.at(-1) ?? "";
    if (step === MARK.read) {
      if (results.length === 0) return call("read", { path: "README.md" });
      if (results.length === 1) return call("say", { text: `The file says: ${last.match(/# (.+?)(\\n|\n|$)/)?.[1] ?? last}` });
    } else if (step === MARK.lookup || step === MARK.unallowed) {
      if (results.length === 0) return call("sidekick", { tasks: [{ explore: `${MARK.lookupTask}: what is this project called?` }] });
      if (results.length === 1) return call("say", { text: `The lookup says: ${last.slice(0, 1_500)}` });
    } else if (step === MARK.declined || step === MARK.allowed) {
      if (results.length === 0) {
        return call("bash", { command: `echo ran > ${ran(step)}`, description: "Writing a test file", escape_sandbox: "Test file outside the project" });
      }
      if (results.length === 1) return call("say", { text: `The shell says: ${last.slice(0, 500)}` });
    } else if (step === MARK.question) {
      if (results.length === 0) return call("ask", { question: "Which color should the page's title have?", options: ["Use blue", MARK.choice] });
      const answered = messages.slice(messages.findLastIndex((m) => m.role === "tool") + 1).some((m) => m.role === "user" && text(m).includes(MARK.choice));
      if (results.length === 1 && answered) return call("say", { text: `The person says: ${MARK.choice}` });
    } else if (step === MARK.meaning) {
      // Neither question shares a word with what it has to find.
      if (results.length === 0) return call("search", { query: "how do we greet visitors" });
      if (results.length === 1) return call("ctx_search", { query: "documentation available in our repository", sources: ["memory"] });
      if (results.length === 2) return call("say", { text: `By meaning: ${JSON.stringify(results).slice(0, 3_000)}` });
    } else if (step === MARK.automation) {
      if (results.length === 0) return call("flow", { action: "install", script_path: "automation/flow.js", manifest_path: "automation/manifest.json" });
      // The second run proves that an automation remembers something from the first.
      const ran = messages.slice(messages.findIndex((m) => text(m).includes(MARK.automation))).some((m) => m.role === "user" && text(m).includes("Run number 2."));
      if (results.length === 1 && ran) return call("flow", { action: "disable", flow_id: "fresh-install-check" });
      if (results.length === 1 && !/approved|installed/i.test(last)) return call("say", { text: `The automation: ${last.slice(0, 500)}` });
      if (results.length === 2) return call("say", { text: "The automation has run twice." });
    } else if (step === MARK.guides) {
      const ids = [...this.guides.keys()];
      if (results.length > 0 && results.length <= ids.length) this.guides.set(ids[results.length - 1]!, last);
      const next = ids[results.length];
      if (next) return call("knowhow", { id: next });
      if (results.length === ids.length) return call("say", { text: "The guides have answered." });
    } else if (step === MARK.peer) {
      const agent = all.match(/colleague called (\w+ \w+)/)?.[1];
      if (results.length === 0) return call("peer_send", { agent, message: `${MARK.hello}: this is the first Fonso.` });
      if (results.length === 1) return call("say", { text: `The message: ${last.slice(0, 300)}` });
    } else if (step === MARK.notify) {
      if (results.length === 0) return call("say", { text: "The person's notices list this.", level: "info" });
    } else if (step === MARK.watch) {
      const repo = all.match(/our GitHub repository ([\w.-]+\/[\w.-]*[\w-])/)?.[1];
      if (results.length === 0) return call("flow", { action: "instantiate", template: "cortexkit--flow-github-repo-events", params: { repo }, expires_in: "7d" });
      if (results.length === 1) return call("say", { text: `The watch: ${last.slice(0, 600)}` });
    } else if (step === MARK.reminder) {
      if (results.length === 0) {
        const at = new Date(Date.now() + 90_000).toISOString();
        return call("flow", { action: "instantiate", template: "cortexkit--flow-remind-at", params: { note: MARK.reminded, at }, expires_in: "1d" });
      }
      // It comes as a message of its own, in a new turn.
      const arrived = messages.slice(messages.findLastIndex((m) => m.role === "tool") + 1).some((m) => m.role === "user" && text(m).includes(MARK.reminded));
      if (results.length === 1 && arrived) return call("say", { text: "The reminder has arrived." });
    } else if (step === MARK.tools) {
      this.toolAnswers = results;
      const next = TOOLS[results.length];
      if (next) return call(next.name, next.args);
      if (results.length === TOOLS.length) return call("say", { text: "The tools have answered." });
    } else if (step === MARK.secret) {
      // The label stands for the key, which only the vault and its proxy ever see.
      if (results.length === 0) return call("bash", { command: "curl -sS -o /dev/null -w 'status %{http_code}' -H 'Authorization: Bearer {{ck-secret:ck-e2e-key}}' https://example.com/", description: "Calling a service with the stored key", timeout: 600_000, wait: true });
      if (results.length === 1) return call("say", { text: `The service says: ${last.slice(0, 500)}` });
    } else if (step === MARK.room) {
      if (results.length === 0) return call("room", { action: "create", title: "Test room", invitees: [] });
      if (results.length === 1) return call("room", { action: "post", room_id: last.match(/rm_[^\s,()]+/)?.[0] ?? last, text: "First post." });
      if (results.length === 2) return call("say", { text: `The room says: ${last.slice(0, 500)}` });
    } else {
      if (results.length === 0) {
        return call("work", { action: "run", title: "Add a file", iq: 50, prompt: `${MARK.workerTask}: create hello.txt with the given text and commit it.` });
      }
      // The launch answers at once; the worker's result arrives later as a notice in a new turn.
      const id = messages.map(text).join("\n").match(/wi_[0-9a-f]{12,}/)?.[0];
      const finished = messages.slice(messages.findLastIndex((m) => m.role === "tool") + 1).some((m) => m.role === "user" && id !== undefined && text(m).includes(id));
      if (results.length === 1 && finished) return call("work", { action: "show", id, delivery: "files" });
      if (results.length === 2) return call("say", { text: `The worker delivered: ${last.slice(0, 1_500)}` });
    }
    return { content: "sent" };
  }

  private worker(messages: Message[]): Answer {
    const results = resultsSince(messages, MARK.workerTask);
    if (results.length === 0) {
      return call("bash", { command: `echo ${this.fileText} > hello.txt && git add hello.txt && git commit -m "Add hello.txt" && git rev-parse HEAD; test -d node_modules/is-number && echo ${MARK.packages}`, description: "Adding the file" });
    }
    if (results.length > 1) return { content: "Submitted." };
    return call("submit_result", {
      status: "completed", commit_sha: results[0]!.match(/\b[0-9a-f]{40}\b/)?.[0] ?? "", changed_files: ["hello.txt"],
      verified: ["git commit succeeded"], notes: [], confidence: 95, least_confident: [], mutation_evidence: [],
    });
  }

  /** A quick session belongs to no hired agent, so it has no `say` tool: its plain words are the answer. Its second message needs a tool. */
  private quick(messages: Message[], all: string): Answer {
    if (!all.includes(MARK.quickAgain)) return { content: "Hello from the quick session." };
    const read = resultsSince(messages, MARK.quickAgain);
    if (read.length === 0) return call("read", { path: "README.md" });
    return { content: `The quick session read: ${read[0]!.match(/# (.+?)(\\n|\n|$)/)?.[1] ?? read[0]!.slice(0, 300)}` };
  }

  private lookup(messages: Message[]): Answer {
    const done = resultsSince(messages, MARK.lookupTask).length;
    if (done === 0) return call("read", { path: "README.md" });
    return { content: "The project is called Test project (README.md:1)." };
  }
}
