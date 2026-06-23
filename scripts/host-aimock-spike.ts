// Host a long-running aimock for LLMRUNNER's M2 spike. Scripts the relative-path
// read tool flow (turn0 -> read{filePath:"hello.txt"}, turn1 -> "DONE: <content>")
// and prints the base URL + contract. Leave running; Ctrl-C to stop.
//
//   bun scripts/host-aimock-spike.ts [port]
//
// LLMRUNNER points its spike's provider base_url at the printed URL and writes
// <project_root>/hello.txt with known nonce content; the final turn echoes it.

import { LLMock } from "@copilotkit/aimock";

const port = Number(process.argv[2] ?? 8799);
const mock = new LLMock({ port, logLevel: "info" });

mock.on(
  { hasToolResult: false },
  { toolCalls: [{ id: "call_read_1", name: "read", arguments: { filePath: "hello.txt" } }] },
);
mock.on({ hasToolResult: true }, (req) => {
  const toolMsg = [...(req.messages ?? [])].reverse().find((m) => m.role === "tool");
  const content = typeof toolMsg?.content === "string" ? toolMsg.content : "";
  return { content: `DONE: ${content}` };
});

const url = await mock.start();
console.log("=== aimock M2 spike host ===");
console.log(`base_url (point the provider here): ${url}/v1`);
console.log(`route: POST ${url}/v1/chat/completions`);
console.log(`auth: none required (AuthHandle::None ok; any Bearer also accepted)`);
console.log(`contract: turn0 (no tool result) -> tool_call read{filePath:"hello.txt"} [RELATIVE]`);
console.log(`          turn1 (tool result present) -> content "DONE: <the tool result>"`);
console.log(`served chat turns counter resets per process; Ctrl-C to stop`);

setInterval(() => {
  const n = mock.journal.getAll().filter((e) => e.path.includes("/chat/completions")).length;
  if (n > 0) console.log(`[aimock] served ${n} chat turn(s) so far`);
}, 5000);
