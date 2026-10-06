// The callosum module contract through the real production spine: real ck-subc
// daemon -> supervised callosum. Covers what the module owes the daemon --
// spawn, registration identity, managed storage, and the protection that stops
// another process claiming its identity.
//
// Deliberately NOT covered: federation transport between peers. Callosum's
// purpose is connecting separate CortexKit installations, and testing that
// needs two daemons and a network path between them, which belongs to the
// chaos suite (see docs/chaos-suite-design.md). Nothing below needs a peer, a
// rendezvous, or a second daemon.

import { mkdtempSync, existsSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, callosumBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { settleCleanup } from "./helpers/cleanup.js";

const CALLOSUM_BIN = callosumBin();
const SUBC_CORE_BIN = subcCoreBin();

// Production identity, mirrored exactly. The module id and its owned namespace
// come from the deployed subc.jsonc entry; testing anything else would prove
// registration over a configuration production does not use.
const MODULE_ID = "callosum";
const RESERVED_PREFIXES = ["fed:"] as const;
// The id callosum registers under when SUBC_MODULE_ID does NOT reach it: a constant
// in the callosum crate (crates/fed-module/src/main.rs).
//
// THIS USED TO BE "subc-federation", AND THE DIFFERENCE WAS THE ONLY REASON THE
// CATALOG TEST PROVED IDENTITY DELIVERY RATHER THAN MERE ADMISSION. Callosum
// deliberately aligned it with the deployed id (f25aa48): the managed store path
// derives from the id a module CLAIMS, so an unsupervised launch under the old
// name opened a DIFFERENT store, silently, while reporting healthy. Their change
// is right and it costs us the stronger assertion.
//
// So this suite is now ADMISSION ONLY, the engram/insula tier: a module that never
// received SUBC_MODULE_ID falls back to exactly the string the catalog assertion
// looks for. The not-equal guard below is retained deliberately -- it is what
// detected this demotion instead of letting the suite keep its old claim -- but it
// now asserts a property that is FALSE, so it is inverted: the ids are expected to
// MATCH, and the day they diverge again this suite regains delivery strength and
// the comment must be rewritten.
const COMPILED_DEFAULT_MODULE_ID = "callosum";

// How long to wait for a claiming process to exit before concluding it was
// admitted. A refusal arrives in tens of milliseconds, so this window is only
// ever spent in full by the admitted case -- which is why the tests that can hit
// it carry an explicit budget above Bun's 5s default.
const CLAIM_SETTLE_MS = 8_000;
const CLAIM_TEST_TIMEOUT_MS = 30_000;

const dependencies = [
  ["ck-callosum", CALLOSUM_BIN, binExists(CALLOSUM_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

const roots: string[] = [];

/**
 * A device keypair plus the smallest profile the module will load. Only
 * `device_key_path` is required (fed-core RawProfile); rendezvous and peers
 * default, an empty peer list runs no peer validation, and `listen_addr` has no
 * default, so no listener is bound.
 *
 * The profile must also keep callosum off the local network. Under ck-subc's
 * per-module macOS privacy (0.20.58), each module the rig supervises is its own
 * responsible process. This callosum runs from the pin cache, not from its
 * installed path, and macOS keys a Local Network grant on signing identifier
 * plus path, so any multicast or LAN traffic here would raise an unattended
 * Local Network prompt during a local run. Without a listener, callosum already
 * sends neither mDNS nor SSDP (cortexkit/callosum,
 * crates/fed-module/src/rdv_control.rs: mDNS needs `mdns_advertise` and a
 * listener; port mapping needs `wan_port_mapping`, a listener and a rendezvous
 * section). The two fields below pin that, so a future
 * default can't start LAN traffic. The profile is a closed struct
 * (deny_unknown_fields), so a renamed field fails the load loudly.
 */
function profileFor(label: string): string {
  const root = mkdtempSync(join(tmpdir(), `cke2e-callosum-${label}-`));
  roots.push(root);
  const keyPath = join(root, "device-key.json");
  const keygen = spawnSync(CALLOSUM_BIN, ["keygen", keyPath], { encoding: "utf8" });
  // status is null when the process was killed rather than exiting -- on macOS the
  // first exec of a freshly built binary can block for seconds in the system
  // security scan (see CONSTRAINTS #10657), which overruns the hook budget and
  // kills the spawn with empty stderr. Report that case as itself; a bare
  // "keygen failed:" with no message sends the reader after the module.
  if (keygen.status === null) {
    throw new Error(
      `callosum keygen was killed before exiting (signal ${String(keygen.signal)}). ` +
        `On macOS the first exec of a newly built binary can block in the security scan; ` +
        `run ${CALLOSUM_BIN} keygen once by hand to warm it.`,
    );
  }
  if (keygen.status !== 0) throw new Error(`callosum keygen exited ${keygen.status}: ${keygen.stderr}`);
  const profilePath = join(root, "profile.json");
  writeFileSync(
    profilePath,
    JSON.stringify({ device_key_path: keyPath, mdns_advertise: false, wan_port_mapping: false }, null, 2),
  );
  return profilePath;
}

/**
 * Connect a module process to the daemon directly, outside supervision, claiming
 * `moduleId`. Supervision cannot express this: the daemon sets SUBC_MODULE_ID
 * from the config entry key unconditionally, so a supervised module always
 * claims its configured name. Claiming a name the daemon did not spawn is
 * exactly the impersonation the reserved guard exists to refuse.
 */
async function claimIdentity(
  connectionFile: string,
  moduleId: string,
  profilePath: string,
): Promise<{ exitCode: number | null; stderr: string }> {
  const child = spawn(CALLOSUM_BIN, ["--subc", connectionFile], {
    env: { ...process.env, SUBC_MODULE_ID: moduleId, FED_PROFILE: profilePath },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr?.on("data", (chunk) => {
    stderr += String(chunk);
  });
  try {
    return await new Promise((resolve) => {
      // A refused HELLO makes the module exit; an accepted one leaves it running,
      // so the timeout IS the "it was admitted" branch rather than a failure.
      const timer = setTimeout(() => resolve({ exitCode: null, stderr }), CLAIM_SETTLE_MS);
      child.on("exit", (code) => {
        clearTimeout(timer);
        resolve({ exitCode: code, stderr });
      });
    });
  } finally {
    child.kill("SIGKILL");
  }
}

function gated(body: () => void): void {
  if (missing.length === 0) {
    describe("Callosum module contract", body);
    return;
  }
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  const name = `Callosum module contract [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  if (requireDependencies) {
    describe(name, () => {
      test("required dependencies are available", () => {
        throw new Error(`[callosum-contract] required dependencies missing: ${details}`);
      });
    });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[callosum-contract] skipping locally: ${name}`);
  describe.skip(name, body);
}

gated(() => {
  let rig: Rig;

  beforeAll(async () => {
    rig = await Rig.start({
      tag: "callosum-contract",
      modules: [
        {
          moduleId: MODULE_ID,
          program: CALLOSUM_BIN,
          env: { FED_PROFILE: profileFor("supervised") },
          reserved: true,
          reservedPrefixes: [...RESERVED_PREFIXES],
        },
      ],
    });
    // 30s, matching aft-contract's rig hook. Bun's 5s default is not enough: starting a rig
    // execs freshly-copied binaries (src/bin.ts pin() snapshots each one to a new inode), and
    // on macOS the first exec of a new inode pays a security-assessment cost -- measured at
    // 1.2-1.5s per exec for this 57MB module, several execs per rig start. That is under 5s
    // on a quiet machine and over it on a busy one, which is exactly the intermittency this
    // suite showed before the budget was raised.
  }, 30_000);

  afterAll(async () => {
    await settleCleanup([
      async () => {
        if (rig) await rig.stop();
      },
      () => {
        for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
      },
    ]);
  });

  test("registers under the configured id and is reachable in the catalog", async () => {
    // THE GUARD FIRED, AND THIS IS THE STATE IT WARNED ABOUT. It used to assert the
    // two ids DIFFER, which was what made this the only suite in the repository able
    // to prove SUBC_MODULE_ID delivery. Callosum aligned its compiled default with the
    // deployed id (f25aa48) for a good reason of their own -- the managed store path
    // derives from the CLAIMED id, so an unsupervised launch under the old name opened
    // a different store while reporting healthy.
    //
    // The assertion is inverted rather than deleted. Kept as an equality it still
    // fails loudly the day the two diverge again, which is when this suite would
    // silently REGAIN delivery strength and every comment here would become wrong in
    // the opposite direction.
    expect(
      COMPILED_DEFAULT_MODULE_ID,
      "callosum's compiled default no longer equals its configured id: this suite now proves SUBC_MODULE_ID delivery again and the admission-only comments above must be rewritten",
    ).toBe(MODULE_ID);

    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const catalog = await client.catalogList();
      const entry = catalog.find((module) => module.module_id === MODULE_ID);
      // The catalog reports the id the module CLAIMED in its HELLO, not the config key.
      // With the compiled default now EQUAL to the configured id, this proves ADMISSION
      // ONLY: a module that never received SUBC_MODULE_ID falls back to exactly the
      // string looked for here, so a pass cannot distinguish delivery from fallback.
      expect(entry, `catalog: ${catalog.map((module) => module.module_id).join(", ")}`).toBeDefined();
    } finally {
      client.close();
    }
  });

  test("opens the managed store the daemon assigned to its claimed id", async () => {
    // The module fails closed without a storage descriptor on HELLO_ACK, and the
    // daemon derives that descriptor's path from the claimed id. So the store
    // landing under MODULE_ID proves both that the descriptor arrived and that
    // it was keyed correctly -- a mis-set identity would open a DIFFERENT store,
    // which presents as an empty database rather than as a misconfiguration.
    //
    // Waited for rather than asserted once: the module REGISTERS before it awaits
    // the descriptor and opens the store, so the rig's registration gate does not
    // imply the file exists yet. Checking immediately is a race that passes on a
    // fast machine and fails on a slow one.
    const moduleStores = join(rig.dir, "data", "cortexkit");
    const store = join(moduleStores, MODULE_ID, "store.db");
    const deadline = Date.now() + 10_000;
    while (!existsSync(store) && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
    expect(existsSync(store), `stores present: ${readdirSync(moduleStores).join(", ")}`).toBe(true);
  }, { timeout: CLAIM_TEST_TIMEOUT_MS });

  test("refuses another process claiming its exact identity", async () => {
    const { exitCode, stderr } = await claimIdentity(rig.connectionFile, MODULE_ID, profileFor("impostor-exact"));
    expect(exitCode).toBe(1);
    expect(stderr).toContain("reserved_module");
    expect(stderr).toContain(`module_id '${MODULE_ID}' is reserved`);
  }, { timeout: CLAIM_TEST_TIMEOUT_MS });

  test("refuses another process claiming a name inside its namespace", async () => {
    // The wider half of the protection, and the reason a namespace is worth
    // reserving at all: one id protects one name, a prefix protects every name
    // under it.
    //
    // What this proves is the DAEMON's prefix guard, using the prefix production
    // configures for callosum. It does not prove anything about which names
    // callosum actually publishes -- that lives in their tree, and if they change
    // the prefix this test keeps passing while no longer mirroring production.
    const claimed = `${RESERVED_PREFIXES[0]}peerA:tool`;
    const { exitCode, stderr } = await claimIdentity(rig.connectionFile, claimed, profileFor("impostor-prefix"));
    expect(exitCode).toBe(1);
    expect(stderr).toContain("reserved_module");
    expect(stderr).toContain(`matches reserved prefix '${RESERVED_PREFIXES[0]}'`);
  }, { timeout: CLAIM_TEST_TIMEOUT_MS });

  test("still admits an unrelated identity outside the reserved namespace", async () => {
    // The direction that is easy to omit and expensive to get wrong. Without it,
    // a guard that over-matched -- reserving every id, or every id merely
    // resembling the prefix -- would satisfy both refusal tests above while
    // quietly locking out modules nobody intended to protect.
    const { exitCode, stderr } = await claimIdentity(rig.connectionFile, "callosum-unrelated", profileFor("unrelated"));
    expect(stderr).not.toContain("reserved_module");
    // Admitted, so it keeps running and is killed by the settle window rather than exiting.
    expect(exitCode).toBeNull();
  }, { timeout: CLAIM_TEST_TIMEOUT_MS });
});
