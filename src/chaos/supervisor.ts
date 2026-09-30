import { spawnSync } from "node:child_process";

import { stripSupervisedIdentity } from "../supervised-identity.js";
import { type DurableJournal } from "./durable.js";

interface ModuleStatus {
  module: {
    module_id: string;
    state: string;
    enabled: boolean;
    live: boolean;
    health: string;
    last_probe_ms?: number;
  };
  health: null | {
    module_id: string;
    status: string;
    detail?: string;
    consecutive_failures: number;
    last_probe_ms: number;
  };
}

function readModuleStatus(ckPath: string, connectionFile: string, moduleId: string): ModuleStatus {
  const env = stripSupervisedIdentity({ ...process.env });
  const result = spawnSync(ckPath, ["--subc", connectionFile, "--json", "module", "status", moduleId], {
    env,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(
      `ck module status failed code=${result.status} signal=${result.signal ?? "none"}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
    );
  }
  return JSON.parse(result.stdout) as ModuleStatus;
}

export async function waitForSupervisorLifecycle(
  journal: DurableJournal,
  ckPath: string,
  connectionFile: string,
  moduleId: string,
  phase: "baseline" | "post-heal",
  expectedHealthStatus: "ok" | "unknown",
  timeoutMs: number,
): Promise<ModuleStatus> {
  const deadline = Date.now() + timeoutMs;
  let lastError = "no probe attempted";
  while (Date.now() < deadline) {
    try {
      const status = readModuleStatus(ckPath, connectionFile, moduleId);
      journal.append("SupervisorSnapshot", { phase, ...status });
      if (
        status.module.module_id === moduleId &&
        status.module.state === "running" &&
        status.module.enabled &&
        status.module.live &&
        status.health?.module_id === moduleId &&
        status.health.status === expectedHealthStatus
      ) {
        return status;
      }
      lastError = JSON.stringify(status);
    } catch (error) {
      lastError = (error as Error).message;
      journal.append("SupervisorProbeError", { phase, error: lastError });
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(
    `supervisor ${moduleId} did not reach running/live with health=${expectedHealthStatus} within ${timeoutMs}ms: ${lastError}`,
  );
}
