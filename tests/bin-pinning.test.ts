import { afterEach, expect, test } from "bun:test";
import { chmodSync, linkSync, lstatSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import { aftBin, brocaContract, callosumBin, ckBin, subcCoreBin, synapseBin, synapseLlamaWorkerBin } from "../src/bin.js";

const roots: string[] = [];
const overrides = [
  "SUBC_CORE_BIN",
  "CK_BIN",
  "AFT_BIN",
  "BROCA_RUN_BIN",
  "BROCA_MODULE_BIN",
  "BROCA_SESSION_BIN",
  "SYNAPSE_BIN",
  "SYNAPSE_LLAMA_WORKER_BIN",
  "CALLOSUM_BIN",
] as const;
const originalEnvironment = new Map(overrides.map((name) => [name, process.env[name]]));

afterEach(() => {
  for (const name of overrides) {
    const original = originalEnvironment.get(name);
    if (original === undefined) delete process.env[name];
    else process.env[name] = original;
  }
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function hardlinkedExecutable(root: string, name: string): string {
  const source = join(root, `${name}.source`);
  writeFileSync(source, `#!/bin/sh\nprintf '${name}\\n'\n`);
  chmodSync(source, 0o755);
  linkSync(source, join(root, `${name}.cargo-link`));
  expect(lstatSync(source).nlink).toBe(2);
  return source;
}

test("environment-selected binaries are snapshotted to stable single-link paths", () => {
  const root = mkdtempSync(join(tmpdir(), "cke2e-bin-pinning-"));
  roots.push(root);
  const sources = {
    subc: hardlinkedExecutable(root, "ck-subc"),
    ck: hardlinkedExecutable(root, "ck"),
    aft: hardlinkedExecutable(root, "aft"),
    brocaRun: hardlinkedExecutable(root, "broca-run"),
    brocaModule: hardlinkedExecutable(root, "ck-broca"),
    brocaSession: hardlinkedExecutable(root, "broca-session"),
    synapse: hardlinkedExecutable(root, "ck-synapse"),
    llama: hardlinkedExecutable(root, "ck-synapse-worker-llama"),
    // Named for the crate's [[bin]], not the deployed binary: the module is
    // callosum, the artifact cargo produces is still fed-module.
    callosum: hardlinkedExecutable(root, "fed-module"),
  };
  process.env.SUBC_CORE_BIN = sources.subc;
  process.env.CK_BIN = sources.ck;
  process.env.AFT_BIN = sources.aft;
  process.env.BROCA_RUN_BIN = sources.brocaRun;
  process.env.BROCA_MODULE_BIN = sources.brocaModule;
  process.env.BROCA_SESSION_BIN = sources.brocaSession;
  process.env.SYNAPSE_BIN = sources.synapse;
  process.env.SYNAPSE_LLAMA_WORKER_BIN = sources.llama;
  process.env.CALLOSUM_BIN = sources.callosum;

  const broca = brocaContract();
  const resolved = [
    [subcCoreBin(), sources.subc, "ck-subc"],
    [ckBin(), sources.ck, "ck"],
    [aftBin(), sources.aft, "aft"],
    [broca.runBin, sources.brocaRun, "broca-run"],
    [broca.moduleBin, sources.brocaModule, "ck-broca"],
    [broca.sessionBin, sources.brocaSession, "broca-session"],
    [synapseBin(), sources.synapse, "ck-synapse"],
    [synapseLlamaWorkerBin(), sources.llama, "ck-synapse-worker-llama"],
    [callosumBin(), sources.callosum, "fed-module"],
  ] as const;

  for (const [snapshot, source, expectedName] of resolved) {
    expect(snapshot).not.toBe(source);
    expect(basename(snapshot)).toBe(expectedName);
    expect(lstatSync(snapshot).nlink).toBe(1);
    expect(lstatSync(snapshot).mode & 0o111).not.toBe(0);
    expect(readFileSync(snapshot)).toEqual(readFileSync(source));
  }

  const pinnedSubc = subcCoreBin();
  const pinnedBytes = readFileSync(pinnedSubc);
  writeFileSync(sources.subc, "changed after snapshot");
  expect(subcCoreBin()).toBe(pinnedSubc);
  expect(readFileSync(pinnedSubc)).toEqual(pinnedBytes);
});
