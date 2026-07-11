// First contact: boot the REAL aft binary supervised by subc, then dump
// catalog.list to see whether AFT registers and exposes its tool manifest with
// real schemas + execution_mode. Run: bun scripts/discover-aft.ts
import { homedir } from "node:os";
import { join } from "node:path";

import { SubcClient } from "@cortexkit/subc-client";

import { Rig } from "../src/rig.js";

const AFT_BIN = process.env.AFT_BIN ?? join(homedir(), "Work/Projects/CortexKit/aft/target/debug/aft");

const rig = await Rig.start({
  tag: "discover-aft",
  modules: [{ moduleId: "aft", program: AFT_BIN }],
});
console.log(`[rig] daemon up, connection file: ${rig.connectionFile}`);

const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
try {
  // Poll catalog.list until aft registers (it spawns + handshakes async).
  let catalog: Awaited<ReturnType<typeof client.catalogList>> = [];
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    catalog = await client.catalogList();
    if (catalog.some((e) => e.module_id === "aft")) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  console.log(`[catalog] ${catalog.length} module(s): ${catalog.map((e) => e.module_id).join(", ")}`);
  console.log(JSON.stringify(catalog, null, 2));
} finally {
  client.close();
  await rig.stop();
}
