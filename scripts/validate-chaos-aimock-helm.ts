import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const chart = resolve(import.meta.dir, "../charts/chaos-aimock");
const valuesFile = process.env.AIMOCK_HELM_VALUES;
const helm = spawnSync("helm", ["version", "--short"], { encoding: "utf8" });

// A missing helm used to exit 0 with a message. That is the worst shape a validator can
// take: wired into a pipeline on a machine without helm, it would report success having
// rendered nothing, and the green result would be indistinguishable from a real one. An
// absent tool means this check could not run, which is a failure to validate rather than a
// validation that passed, so it exits non-zero and says what to install.
const errorCode = helm.error && "code" in helm.error ? helm.error.code : undefined;
if (errorCode === "ENOENT") {
  console.error("helm is not installed, so the chart was never linted or rendered; install helm to run this check");
  process.exit(3);
}
if (helm.status !== 0) {
  console.error(helm.stderr || "helm version failed");
  process.exit(helm.status ?? 1);
}
if (!valuesFile || !existsSync(valuesFile)) {
  console.error("AIMOCK_HELM_VALUES must name an authenticated values file when Helm is installed");
  process.exit(2);
}

for (const args of [
  ["lint", chart, "--values", valuesFile],
  ["template", "chaos-aimock", chart, "--values", valuesFile],
]) {
  const result = spawnSync("helm", args, { stdio: "inherit" });
  if (result.status !== 0) process.exit(result.status ?? 1);
}
