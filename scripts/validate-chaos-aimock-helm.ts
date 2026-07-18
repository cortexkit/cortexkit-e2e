import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const chart = resolve(import.meta.dir, "../charts/chaos-aimock");
const valuesFile = process.env.AIMOCK_HELM_VALUES;
const helm = spawnSync("helm", ["version", "--short"], { encoding: "utf8" });

const errorCode = helm.error && "code" in helm.error ? helm.error.code : undefined;
if (errorCode === "ENOENT") {
  console.log("helm unavailable; skipped Helm lint/template validation");
  process.exit(0);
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
