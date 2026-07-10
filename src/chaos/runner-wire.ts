import { type JsonRecord } from "./durable.js";

export interface RunnerTool {
  name: string;
  description: string;
  input_schema: JsonRecord;
}

export interface RunnerSendParams {
  send_id: string;
  prompt: string;
  model: { provider: string; model: string };
  tools: RunnerTool[];
}

export function buildRunnerSendParams(
  sendId: string,
  prompt: string,
  tools: RunnerTool[],
): RunnerSendParams {
  return {
    send_id: sendId,
    prompt,
    model: { provider: "mock", model: "mock-model" },
    tools,
  };
}

export function unwrapRunnerResult<T>(response: unknown): T {
  if (response === null || typeof response !== "object" || !("result" in response)) {
    throw new Error(`runner response is missing its result envelope: ${JSON.stringify(response)}`);
  }
  return (response as { result: T }).result;
}
