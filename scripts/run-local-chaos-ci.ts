import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { aftBin, ckBin, brocaContract, subcCoreBin } from "../src/bin.js";
import { writeDurableJson } from "../src/chaos/durable.js";
import {
  recordChaosPreflightFailure,
  runChaosPreflight,
  writeCampaignCoverage,
} from "../src/chaos/preflight.js";

const campaignRoot = process.env.CKE2E_CHAOS_SPECIMEN_DIR ??
  join(process.cwd(), "artifacts", "chaos", `ci-${process.pid}-${Date.now()}`);
const guardRoot = join(campaignRoot, "injection-guard");
const c03Root = join(campaignRoot, "C03");
mkdirSync(guardRoot, { recursive: true });
mkdirSync(c03Root, { recursive: true });

async function runLinuxTest(file: string, specimenRoot: string): Promise<number> {
  const child = Bun.spawn([process.execPath, "test", file], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      CKE2E_CHAOS: "1",
      CKE2E_CHAOS_SPECIMEN_DIR: specimenRoot,
    },
    stdin: "inherit",
    stdout: "inherit",
    stderr: "inherit",
  });
  return child.exited;
}

async function main(): Promise<number> {
  let exitCode = 1;
  let guardExitCode: number | undefined;
  let c03ExitCode: number | undefined;
  let failure: unknown;
  try {
    let runner: ReturnType<typeof brocaContract>;
    try {
      runner = brocaContract();
    } catch (error) {
      recordChaosPreflightFailure(campaignRoot, process.platform, error, { stage: "runner-contract" });
      throw error;
    }
    runChaosPreflight({
      specimenRoot: c03Root,
      platform: process.platform,
      binaries: {
        subcCore: subcCoreBin(),
        ck: ckBin(),
        aft: aftBin(),
        runnerModule: runner.moduleBin,
        runnerSession: runner.sessionBin,
      },
    });

    guardExitCode = await runLinuxTest("tests/chaos/injection-guard.linux.test.ts", guardRoot);
    c03ExitCode = await runLinuxTest("tests/chaos/local-c03.linux.test.ts", c03Root);
    exitCode = guardExitCode !== 0 ? guardExitCode : c03ExitCode;
    if (exitCode === 0) {
      const manifestPath = join(c03Root, "specimen-manifest.json");
      const guardPath = join(guardRoot, "injection-guard-conformance.json");
      if (!existsSync(manifestPath)) throw new Error("Linux C03 exited zero without a specimen-manifest.json");
      if (!existsSync(guardPath)) throw new Error("Linux guard tests exited zero without a conformance marker");
      const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
        terminalState?: string;
        checkers?: string[];
      };
      if (manifest.terminalState !== "Passed") {
        throw new Error(`Linux C03 manifest terminal state is ${String(manifest.terminalState)}, expected Passed`);
      }
      const expectedCheckers = ["ACT", "BYT", "DS", "DUR", "HH", "ISO", "REC", "SET"];
      if (JSON.stringify(manifest.checkers) !== JSON.stringify(expectedCheckers)) {
        throw new Error(`Linux C03 manifest checker set is ${JSON.stringify(manifest.checkers)}`);
      }
    }
  } catch (error) {
    failure = error;
    if (!existsSync(join(campaignRoot, "preflight-failure.json")) && !existsSync(join(c03Root, "preflight-failure.json"))) {
      writeDurableJson(join(campaignRoot, "harness-failure.json"), {
        status: "Failed",
        error: error instanceof Error ? { name: error.name, message: error.message, stack: error.stack } : String(error),
      });
    }
  }

  writeDurableJson(join(campaignRoot, "ci-result.json"), {
    exitCode,
    guardExitCode,
    c03ExitCode,
    completedAt: new Date().toISOString(),
    harnessError: failure instanceof Error ? failure.message : failure === undefined ? undefined : String(failure),
  });
  writeCampaignCoverage(campaignRoot);
  if (failure !== undefined) throw failure;
  return exitCode;
}

process.exit(await main());
