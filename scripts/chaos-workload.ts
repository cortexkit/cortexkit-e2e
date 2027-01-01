import { createInterface } from "node:readline";

import { SubcClient } from "@cortexkit/subc-client";

import { DurableJournal } from "../src/chaos/durable.js";
import { unwrapRunnerResult } from "../src/chaos/runner-wire.js";
import { sendWhenListed } from "../src/send-when-listed.js";
import { stripSupervisedIdentity } from "../src/supervised-identity.js";

interface Command {
  id: number;
  op: "send" | "session_status" | "run_status" | "catalog" | "close";
  params?: unknown;
}

function argument(name: string): string {
  const index = process.argv.indexOf(name);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value) throw new Error(`missing ${name}`);
  return value;
}

function emit(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

stripSupervisedIdentity(process.env);

const connectionFile = argument("--connection-file");
const projectRoot = argument("--project-root");
const session = argument("--session");
const moduleId = argument("--module-id");
const sendModuleId = argument("--send-module-id");
const journal = new DurableJournal(argument("--journal"));
const client = await SubcClient.connect({
  connectionFile,
  identity: { project_root: projectRoot, harness: "runner", session },
});

journal.append("DriverReady", { pid: process.pid, session, projectRoot });
emit({ event: "ready", pid: process.pid });

const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
try {
  for await (const line of input) {
    if (line.trim().length === 0) continue;
    const command = JSON.parse(line) as Command;
    journal.append("CommandIntent", { commandId: command.id, op: command.op, params: command.params });
    try {
      let result: unknown;
      switch (command.op) {
        case "send":
          // Only the scope owner can admit scoped sessions. Status reads still go
          // directly to the runner so the relay exposes no extra operations.
          // Broca may still be waiting for its model list. Repeating the same send is part of this
          // one command, because the evidence template counts commands.
          result = await sendWhenListed(
            async () => unwrapRunnerResult(await client.call(sendModuleId, "session.send", command.params, { timeoutMs: 30_000 })),
            20_000,
          );
          break;
        case "session_status":
          result = unwrapRunnerResult(await client.call(moduleId, "run.status", {}));
          break;
        case "run_status":
          result = unwrapRunnerResult(await client.call(moduleId, "run.status", command.params));
          break;
        case "catalog":
          result = await client.catalogList();
          break;
        case "close":
          result = { closed: true };
          break;
      }
      journal.append("CommandResult", { commandId: command.id, op: command.op, result });
      emit({ event: "result", id: command.id, result });
      if (command.op === "close") break;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      journal.append("CommandError", { commandId: command.id, op: command.op, error: message });
      emit({ event: "error", id: command.id, error: message });
    }
  }
} finally {
  input.close();
  process.stdin.destroy();
  client.close();
  journal.append("DriverClosed", { pid: process.pid });
  journal.close();
}
