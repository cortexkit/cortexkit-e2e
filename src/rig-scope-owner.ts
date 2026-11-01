// A rig's own scope owner. Since subc-protocol 0.34, a route's project folder comes only from
// the session scope it is opened under, and test rigs run without core, which owns scopes in
// production. Only a supervised module can own a scope (a test client's plain connection can't),
// so the rig launches this script as a reserved module. It syncs one scope whose workdir is the
// rig's folder. The scope lists the test client's connection as a carrier, a principal allowed
// to open routes under someone else's scope. Because every unsupervised local process has that
// same principal, the scope also requires a random 32-byte proof, which only the test process
// holds (Rig.scope).
import { createHash, randomBytes } from "node:crypto";
import { readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";

import {
  managementSurfaceManifest,
  type RouteScope,
  type ScopeRecord,
  SubcProvider,
  type SubcProviderConnectOptions,
} from "@cortexkit/subc-client";

export const RIG_SCOPE_OWNER_ID = "cke2e-scope-owner";

export interface RigScopeOwnerConfig {
  connectionFile: string;
  readyFile: string;
  record: ScopeRecord;
}

export function prepareRigScope(
  workdir: string,
  targets: string[],
  connectionFile: string,
  readyFile: string,
): { selector: RouteScope; config: RigScopeOwnerConfig } {
  const proof = randomBytes(32);
  return {
    selector: {
      owner: { kind: "reserved", module_id: RIG_SCOPE_OWNER_ID },
      ref: "rig",
      scopeEpoch: 1,
      bindProof: proof.toString("base64url"),
    },
    config: {
      connectionFile,
      readyFile,
      record: {
        scope_ref: "rig",
        scope_epoch: 1,
        kind: "head",
        workdir: realpathSync(workdir),
        bind_proof_sha256: createHash("sha256").update(proof).digest("hex"),
        carriers: [{ principal: { kind: "direct" }, targets }],
      },
    },
  };
}

type ScopeOwnerProvider = Pick<SubcProvider, "scopeSync" | "closed" | "close">;

export async function serveRigScope(
  config: RigScopeOwnerConfig,
  connect: (options: SubcProviderConnectOptions) => Promise<ScopeOwnerProvider> = (options) => SubcProvider.connect(options),
): Promise<void> {
  const provider = await connect({
    connectionFile: config.connectionFile,
    manifest: managementSurfaceManifest({ moduleId: RIG_SCOPE_OWNER_ID, operations: [] }),
    handler: async () => { throw new Error("rig scope owner has no management operations"); },
  });
  try {
    const reply = await provider.scopeSync(1, [config.record]);
    const result = reply.results[0];
    if (reply.results.length !== 1 || !result || result.outcome === "refused" ||
        result.ref !== config.record.scope_ref || result.scope_epoch !== config.record.scope_epoch) {
      throw new Error(`rig scope sync failed: ${JSON.stringify(reply)}`);
    }
    // Catalog registration precedes scope.sync; publish readiness only after the
    // daemon has accepted the scope, so the first test route cannot race the sync.
    writeFileSync(`${config.readyFile}.tmp`, JSON.stringify(result), { mode: 0o600 });
    renameSync(`${config.readyFile}.tmp`, config.readyFile);
    await provider.closed;
  } finally {
    await provider.close();
  }
}

if (import.meta.main) {
  try {
    const configFile = process.argv[2];
    if (!configFile) throw new Error("rig scope owner requires a configuration file");
    await serveRigScope(JSON.parse(readFileSync(configFile, "utf8")));
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  }
}
