/**
 * The AI provider for the first chat: a local server with prepared answers. It recognizes who is
 * asking (the Fonso, its worker or its lookup) by the tools and the marker in the request, and
 * counts the tool results since that marker to know the next step.
 */
import { LLMock } from "@copilotkit/aimock";

export const PORT = 4010;

/** Words that connect a request to its part of the story. They travel in the prompts. */
export const MARK = { read: "STEP-READ", lookup: "STEP-LOOKUP", worker: "STEP-WORKER", room: "STEP-ROOM", declined: "STEP-DECLINED", allowed: "STEP-ALLOWED", lookupTask: "TASK-LOOKUP", workerTask: "TASK-WORKER" };

interface Message { role: string; content?: unknown }
interface Request { model: string; messages: Message[]; tools?: { function?: { name: string }; name?: string }[] }
export interface Served { who: "fonso" | "worker" | "lookup" | "other"; model: string; tools: string[]; lastUser: string; lastResult: string; answer: string }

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
    // Only a Fonso may hire. A worker's and a lookup's request carry the task's own marker.
    if (has("hire")) return { who: "fonso", answer: this.fonso(messages, all) };
    if (all.includes(MARK.workerTask)) return { who: "worker", answer: this.worker(messages) };
    if (all.includes(MARK.lookupTask)) return { who: "lookup", answer: this.lookup(messages) };
    return { who: "other", answer: { content: "Nothing to add." } };
  }

  private fonso(messages: Message[], all: string): Answer {
    // The newest step first, because the chat keeps the earlier ones.
    const step = [MARK.allowed, MARK.declined, MARK.room, MARK.worker, MARK.lookup, MARK.read].find((mark) => all.includes(mark));
    if (!step) return { content: "Hello." };
    const results = resultsSince(messages, step);
    const last = results.at(-1) ?? "";
    if (step === MARK.read) {
      if (results.length === 0) return call("read", { path: "README.md" });
      if (results.length === 1) return call("say", { text: `The file says: ${last.match(/# (.+?)(\\n|\n|$)/)?.[1] ?? last}` });
    } else if (step === MARK.lookup) {
      if (results.length === 0) return call("sidekick", { tasks: [{ explore: `${MARK.lookupTask}: what is this project called?` }] });
      if (results.length === 1) return call("say", { text: `The lookup says: ${last.slice(0, 1_500)}` });
    } else if (step === MARK.declined || step === MARK.allowed) {
      if (results.length === 0) {
        return call("bash", { command: `echo ran > /var/tmp/${step}`, description: "Writing a test file", escape_sandbox: "Test file outside the project" });
      }
      if (results.length === 1) return call("say", { text: `The shell says: ${last.slice(0, 500)}` });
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
      return call("bash", { command: `echo ${this.fileText} > hello.txt && git add hello.txt && git commit -m "Add hello.txt" && git rev-parse HEAD`, description: "Adding the file" });
    }
    if (results.length > 1) return { content: "Submitted." };
    return call("submit_result", {
      status: "completed", commit_sha: results[0]!.match(/\b[0-9a-f]{40}\b/)?.[0] ?? "", changed_files: ["hello.txt"],
      verified: ["git commit succeeded"], notes: [], confidence: 95, least_confident: [], mutation_evidence: [],
    });
  }

  private lookup(messages: Message[]): Answer {
    const done = resultsSince(messages, MARK.lookupTask).length;
    if (done === 0) return call("read", { path: "README.md" });
    return { content: "The project is called Test project (README.md:1)." };
  }
}
