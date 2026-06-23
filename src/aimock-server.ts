// aimock LLM driver for the M2 agentic-loop test. Scripts a deterministic
// 2-step tool flow over the OpenAI Chat Completions shape, which the real
// llm-runner loop consumes by pointing its OpenAiChat provider's base_url here.
//
// The choreography (stateless, via hasToolResult — robust under any turn count):
//   step 0 (no tool result in request yet) -> assistant emits tool_call read{filePath}
//   step 1 (request now carries the tool result) -> assistant emits the final text
//
// Per-turn "served" markers come from aimock's Journal (one entry per request it
// actually answered) — so a hung loop that times out can never read as completed.

import { LLMock } from "@copilotkit/aimock";

export interface ReadToolMockOptions {
  /**
   * The path the model asks `read` to open. RELATIVE by default ("hello.txt"):
   * AFT sandboxes reads to the route's project_root and resolves a relative path
   * against it, so a relative name is host-agnostic — it works no matter which
   * machine/temp-root the consumer's rig wrote the file into.
   */
  filePath?: string;
  /** Tool name the loop exposes for reading (AFT's agent-facing name). */
  toolName?: string;
}

export interface AimockHandle {
  baseUrl: string;
  /** Number of chat requests aimock has actually served (per-turn markers). */
  servedChatTurns(): number;
  stop(): Promise<void>;
}

/**
 * Boot an aimock server scripted to drive exactly one `read` tool call then a
 * final text turn. Returns the OpenAI-compatible base URL (already including
 * `/v1`) the loop's provider should target.
 */
export async function startReadToolMock(opts: ReadToolMockOptions = {}): Promise<AimockHandle> {
  const toolName = opts.toolName ?? "read";
  const filePath = opts.filePath ?? "hello.txt";

  const mock = new LLMock({ port: 0, logLevel: "silent" });

  // step 0: no tool result yet -> ask to read the file (relative path).
  mock.on(
    { hasToolResult: false },
    { toolCalls: [{ id: "call_read_1", name: toolName, arguments: { filePath } }] },
  );
  // step 1: the tool result is now in the request -> echo it back in the final
  // text. Echoing the tool output proves the round-trip end to end: the content
  // AFT actually read must appear in the model's final answer, so the test can
  // assert on the rig's known nonce rather than a fixed string.
  mock.on({ hasToolResult: true }, (req) => {
    const toolMsg = [...(req.messages ?? [])].reverse().find((m) => m.role === "tool");
    const content = typeof toolMsg?.content === "string" ? toolMsg.content : "";
    return { content: `DONE: ${content}` };
  });

  const url = await mock.start();
  return {
    baseUrl: `${url}/v1`,
    servedChatTurns: () => mock.journal.getAll().filter((e) => e.path.includes("/chat/completions")).length,
    stop: () => mock.stop(),
  };
}
