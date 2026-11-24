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

import { mkdirSync, mkdtempSync, existsSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";

import { binExists, callosumBin, ckAuthBin, claustrumBin } from "../src/bin.js";
import { Rig, type RigPaths, subcCoreBin, RIG_STOP_TIMEOUT_MS } from "../src/rig.js";
import { settleCleanup } from "./helpers/cleanup.js";

const CALLOSUM_BIN = callosumBin();
const SUBC_CORE_BIN = subcCoreBin();
const CLAUSTRUM_BIN = claustrumBin();
const CK_AUTH_BIN = ckAuthBin();

// Production identity, mirrored exactly. The module id and its owned namespace
// come from the deployed subc.jsonc entry; testing anything else would prove
// registration over a configuration production does not use.
const MODULE_ID = "callosum";
const RESERVED_PREFIXES = ["fed:"] as const;

// How long to wait for a claiming process to exit before concluding it was
// admitted. A refusal arrives in tens of milliseconds, so this window is only
// ever spent in full by the admitted case -- which is why the tests that can hit
// it carry an explicit budget above Bun's 5s default.
const CLAIM_SETTLE_MS = 8_000;
const CLAIM_TEST_TIMEOUT_MS = 30_000;

const dependencies = [
  ["ck-callosum", CALLOSUM_BIN, binExists(CALLOSUM_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
  ["ck-claustrum", CLAUSTRUM_BIN, binExists(CLAUSTRUM_BIN)],
  ["ck-auth", CK_AUTH_BIN, binExists(CK_AUTH_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

const roots: string[] = [];

/**
 * The smallest profile the module will load. Callosum keeps its device identity in the
 * credential vault, creating it there on first start, so `device_key_path` (still a
 * required member) is only where an old key file would be imported from: it points at a
 * file that doesn't exist, and nothing is written there. Rendezvous and peers default, an
 * empty peer list runs no peer validation, and `listen_addr` has no default, so no
 * listener is bound.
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
  rigPaths: RigPaths,
): Promise<{ exitCode: number | null; stderr: string }> {
  const child = spawn(CALLOSUM_BIN, ["--subc", connectionFile], {
    // The claimant runs outside supervision, so it doesn't get the rig's isolated folders from
    // the daemon. Without them it wrote its logs under the real ~/.local/share/cortexkit,
    // as folders named for the claimed ids.
    env: {
      ...process.env,
      SUBC_MODULE_ID: moduleId,
      FED_PROFILE: profilePath,
      HOME: rigPaths.home,
      XDG_CONFIG_HOME: rigPaths.configHome,
      XDG_DATA_HOME: rigPaths.dataHome,
      XDG_CACHE_HOME: rigPaths.cacheHome,
      XDG_RUNTIME_DIR: rigPaths.runtimeDir,
    },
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
  let rigPaths: RigPaths;

  beforeAll(async () => {
    const masterKey = join(mkdtempSync(join(tmpdir(), "cke2e-callosum-vault-key-")), "vault-master.key");
    roots.push(join(masterKey, ".."));
    rig = await Rig.start({
      tag: "callosum-contract",
      // Callosum serves only health.check until the vault answers, and creates its device
      // identity there on first start. The rig's own vault sits in the rig's data home,
      // bootstrapped empty; its master key sits outside the data dir, since claustrum
      // refuses a key stored beside the ciphertext it protects.
      beforeStart: (paths) => {
        rigPaths = paths;
        const { dataHome } = paths;
        const vaultDir = join(dataHome, "cortexkit", "claustrum");
        mkdirSync(vaultDir, { recursive: true });
        const bootstrap = spawnSync(CK_AUTH_BIN, ["--data-dir", vaultDir, "--key-path", masterKey, "bootstrap"], { encoding: "utf8", env: process.env });
        if (bootstrap.status !== 0) throw new Error(`ck-auth bootstrap failed (${bootstrap.error?.message ?? `exit ${bootstrap.status}`}): ${bootstrap.stderr}`);
      },
      modules: [
        {
          moduleId: "claustrum",
          program: CLAUSTRUM_BIN,
          reserved: true,
          env: { CK_MASTER_KEY_PATH: masterKey },
        },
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
  }, RIG_STOP_TIMEOUT_MS);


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
    const { exitCode, stderr } = await claimIdentity(rig.connectionFile, MODULE_ID, profileFor("impostor-exact"), rigPaths);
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
    const { exitCode, stderr } = await claimIdentity(rig.connectionFile, claimed, profileFor("impostor-prefix"), rigPaths);
    expect(exitCode).toBe(1);
    expect(stderr).toContain("reserved_module");
    expect(stderr).toContain(`matches reserved prefix '${RESERVED_PREFIXES[0]}'`);
  }, { timeout: CLAIM_TEST_TIMEOUT_MS });

  test("still admits an unrelated identity outside the reserved namespace", async () => {
    // The direction that is easy to omit and expensive to get wrong. Without it,
    // a guard that over-matched -- reserving every id, or every id merely
    // resembling the prefix -- would satisfy both refusal tests above while
    // quietly locking out modules nobody intended to protect.
    const { exitCode, stderr } = await claimIdentity(rig.connectionFile, "callosum-unrelated", profileFor("unrelated"), rigPaths);
    expect(stderr).not.toContain("reserved_module");
    // Admitted at HELLO. Against a daemon without federated scopes it then keeps running and is
    // killed by the settle window. Against one with them, callosum next syncs the scopes it owns,
    // and the daemon refuses that from a process it didn't launch (scope_sync_not_authority),
    // so callosum exits. That refusal comes after registration, so it also proves admission.
    if (exitCode !== null) {
      expect(stderr, `the unrelated claim exited ${exitCode} for a reason other than the scope sync`).toContain(
        "scope_sync_not_authority",
      );
    }
  }, { timeout: CLAIM_TEST_TIMEOUT_MS });
});
