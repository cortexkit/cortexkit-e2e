import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import assert from "node:assert/strict";
import { test } from "bun:test";
import Ajv from "ajv";
import { parseAllDocuments, parse } from "yaml";

const root = resolve(import.meta.dir, "../..");
const chart = resolve(root, "charts/chaos-aimock");
const templateDir = resolve(chart, "templates");
const release = "test";
const digest = `sha256:${"a".repeat(64)}`;

type AnyRecord = Record<string, any>;

const validValues: AnyRecord = {
  images: {
    bun: { repository: "registry.example/cortexkit/aimock-bun", digest },
    authority: { repository: "registry.example/cortexkit/aimock-authority", digest },
    authorityRunInit: { repository: "registry.example/cortexkit/authority-run-init", digest },
  },
  artifacts: {
    authorityRunInitDigest: digest,
  },
};

function valueAt(values: AnyRecord, expression: string): unknown {
  const path = expression.trim().replace(/^\./, "").split(".");
  const root = path[0] ?? "";
  let current: unknown = root === "Release" ? { Name: release, Namespace: "chaos" } : values;
  if (root === "Release" || root === "Values") path.shift();
  for (const segment of path) {
    if (typeof current !== "object" || current === null || !(segment in current)) {
      throw new Error(`missing template value: ${expression}`);
    }
    current = (current as AnyRecord)[segment];
  }
  return current;
}

function renderTemplate(source: string, values: AnyRecord): string {
  return source.replace(/{{-?\s*([\s\S]*?)\s*-?}}/g, (_whole, rawExpression: string) => {
    const expression = rawExpression.trim();
    const required = expression.match(/^required\s+"([^"]+)"\s+(\.[A-Za-z0-9_.]+)$/);
    if (required) {
      const requiredPath = required[2];
      assert.ok(requiredPath);
      const value = valueAt(values, requiredPath);
      if (value === undefined || value === null || value === "") throw new Error(required[1]);
      return String(value);
    }
    return String(valueAt(values, expression));
  });
}

function renderedDocuments(values: AnyRecord = validValues): AnyRecord[] {
  const documents: AnyRecord[] = [];
  for (const file of readdirSync(templateDir).filter((entry) => entry.endsWith(".yaml")).sort()) {
    const rendered = renderTemplate(readFileSync(resolve(templateDir, file), "utf8"), values);
    assert.equal(rendered.includes("{{"), false, `${file} retained a template expression`);
    for (const document of parseAllDocuments(rendered)) {
      if (document.contents !== null) documents.push(document.toJS() as AnyRecord);
    }
  }
  return documents;
}

function byKind(documents: AnyRecord[], kind: string): AnyRecord[] {
  return documents.filter((document) => document.kind === kind);
}

function only(documents: AnyRecord[], kind: string): AnyRecord {
  const matches = byKind(documents, kind);
  assert.equal(matches.length, 1, `expected one ${kind}`);
  const match = matches[0];
  assert.ok(match);
  return match;
}

function names(documents: AnyRecord[], kind: string): string[] {
  return byKind(documents, kind).map((document) => document.metadata.name).sort();
}

function mountNames(container: AnyRecord): string[] {
  return (container.volumeMounts ?? []).map((mount: AnyRecord) => mount.name).sort();
}

function assertSecureTopology(documents: AnyRecord[]): void {
  assert.deepEqual(
    documents.map((document) => document.kind).sort(),
    [
      "Deployment",
      "NetworkPolicy",
      "NetworkPolicy",
      "NetworkPolicy",
      "PersistentVolumeClaim",
      "Role",
      "RoleBinding",
      "Service",
      "Service",
      "ServiceAccount",
    ],
  );

  const deployment = only(documents, "Deployment");
  const pod = deployment.spec.template.spec;
  assert.equal(deployment.spec.replicas, 1);
  assert.equal(deployment.spec.strategy.type, "Recreate");
  assert.equal(pod.shareProcessNamespace, false);
  assert.equal(pod.automountServiceAccountToken, false);
  assert.equal(pod.hostNetwork, false);
  assert.equal(pod.hostPID, false);
  assert.equal(pod.hostIPC, false);
  assert.equal("supplementalGroups" in pod, false);
  assert.equal("fsGroup" in (pod.securityContext ?? {}), false);

  assert.deepEqual(pod.initContainers.map((container: AnyRecord) => container.name), ["authority-run-init"]);
  assert.deepEqual(pod.containers.map((container: AnyRecord) => container.name), ["bun-listener", "authority-sidecar"]);

  const bun = pod.containers[0] as AnyRecord;
  const sidecar = pod.containers[1] as AnyRecord;
  const init = pod.initContainers[0] as AnyRecord;

  for (const container of [bun, sidecar]) {
    assert.equal(container.securityContext.runAsNonRoot, true);
    assert.equal(container.securityContext.allowPrivilegeEscalation, false);
    assert.equal(container.securityContext.readOnlyRootFilesystem, true);
    assert.deepEqual(container.securityContext.capabilities.drop, ["ALL"]);
    assert.equal(container.securityContext.capabilities.add, undefined);
    assert.deepEqual(container.securityContext.seccompProfile, {
      type: "Localhost",
      localhostProfile: "cortexkit-chaos-aimock-production.json",
    });
    assert.match(container.image, /^registry\.example\/cortexkit\/.+@sha256:[0-9a-f]{64}$/);
    assert.equal("env" in container, false);
  }
  assert.equal("ports" in sidecar, false);
  assert.equal("ports" in init, false);
  assert.equal(bun.securityContext.runAsUser, 65531);
  assert.equal(bun.securityContext.runAsGroup, 65531);
  assert.equal(sidecar.securityContext.runAsUser, 65532);
  assert.equal(sidecar.securityContext.runAsGroup, 65532);
  assert.deepEqual(mountNames(bun), ["authority-run"]);
  assert.equal(bun.volumeMounts[0].readOnly, true);
  assert.deepEqual(mountNames(sidecar), ["active-campaign", "aimock-store", "authority-run", "runner-authority"]);
  assert.equal(bun.ports.length, 2);
  assert.deepEqual(bun.ports.map((port: AnyRecord) => port.containerPort).sort(), [7445, 8080]);

  assert.equal(init.securityContext.runAsUser, 0);
  assert.equal(init.securityContext.runAsGroup, 0);
  assert.equal(init.securityContext.runAsNonRoot, false);
  assert.equal(init.securityContext.allowPrivilegeEscalation, false);
  assert.equal(init.securityContext.readOnlyRootFilesystem, true);
  assert.deepEqual(init.securityContext.capabilities, { drop: ["ALL"], add: ["CHOWN"] });
  assert.deepEqual(init.securityContext.seccompProfile, {
    type: "Localhost",
    localhostProfile: "cortexkit-chaos-aimock-authority-run-init.json",
  });
  assert.deepEqual(init.command, ["/usr/local/bin/cortexkit-authority-run-init"]);
  assert.equal("args" in init, false);
  assert.equal("env" in init, false);
  assert.match(init.image, /^registry\.example\/cortexkit\/.+@sha256:[0-9a-f]{64}$/);
  assert.deepEqual(mountNames(init), ["authority-run"]);

  const volumes = Object.fromEntries(pod.volumes.map((volume: AnyRecord) => [volume.name, volume]));
  assert.deepEqual(Object.keys(volumes).sort(), ["active-campaign", "aimock-store", "authority-run", "runner-authority"]);
  assert.deepEqual(volumes["authority-run"], { name: "authority-run", emptyDir: {} });
  assert.deepEqual(volumes["aimock-store"].persistentVolumeClaim, {
    claimName: "test-chaos-aimock-store",
  });
  assert.deepEqual(volumes["active-campaign"].hostPath, {
    path: "/var/lib/cortexkit-chaos/active-campaign.json",
    type: "File",
  });
  assert.deepEqual(volumes["runner-authority"].hostPath, {
    path: "/run/cortexkit-chaos/runner-authority.sock",
    type: "Socket",
  });
  assert.equal(sidecar.volumeMounts.find((mount: AnyRecord) => mount.name === "authority-run").readOnly, false);
  assert.equal(sidecar.volumeMounts.find((mount: AnyRecord) => mount.name === "active-campaign").readOnly, true);
  assert.equal(sidecar.volumeMounts.find((mount: AnyRecord) => mount.name === "runner-authority").readOnly, true);
  assert.equal(sidecar.volumeMounts.find((mount: AnyRecord) => mount.name === "aimock-store").mountPath, "/var/lib/cortexkit/chaos-aimock");
  assert.equal(sidecar.volumeMounts.find((mount: AnyRecord) => mount.name === "active-campaign").mountPath, "/var/lib/cortexkit-chaos/active-campaign.json");
  assert.equal(sidecar.volumeMounts.find((mount: AnyRecord) => mount.name === "runner-authority").mountPath, "/run/cortexkit-chaos/runner-authority.sock");
  assert.equal("hostPath" in volumes["authority-run"], false);

  const readinessPaths = [
    "/run/cortexkit/chaos-aimock/authority-ready.json",
    "/run/cortexkit/chaos-aimock/recovery-receipt.json",
  ];
  for (const probe of [bun.readinessProbe, bun.startupProbe, sidecar.readinessProbe, sidecar.livenessProbe]) {
    assert.equal(probe.exec.command.at(-2), readinessPaths[0]);
    assert.equal(probe.exec.command.at(-1), readinessPaths[1]);
  }
  assert.equal(deployment.spec.template.metadata.annotations["chaos.cortexkit.dev/readiness-contract"], "AuthorityReady-and-exact-recovery-receipt");
  assert.equal(deployment.spec.template.metadata.annotations["chaos.cortexkit.dev/authority-run-init-binary"], `cortexkit-authority-run-init@${digest}`);

  const pvc = only(documents, "PersistentVolumeClaim");
  assert.deepEqual(pvc.spec.accessModes, ["ReadWriteOnce"]);
  assert.equal(pvc.spec.volumeMode, "Filesystem");
  assert.deepEqual(pvc.spec.resources.requests, { storage: "1Gi" });
  assert.equal(byKind(documents, "PersistentVolumeClaim").length, 1);

  const serviceNames = names(documents, "Service");
  assert.deepEqual(serviceNames, ["chaos-aimock-control", "chaos-aimock-data"]);
  for (const service of byKind(documents, "Service")) {
    assert.equal(service.spec.type, "ClusterIP");
    assert.deepEqual(service.spec.selector, {
      "app.kubernetes.io/name": "chaos-aimock",
      "app.kubernetes.io/instance": release,
      "chaos.cortexkit.dev/role": "chaos-aimock",
      "chaos.cortexkit.dev/security-profile": "process-deterministic",
      "chaos.cortexkit.dev/network-class": "aimock-only",
    });
    assert.equal(service.spec.ports.length, 1);
    assert.ok([7445, 8080].includes(service.spec.ports[0].port));
  }

  const serviceAccount = only(documents, "ServiceAccount");
  assert.equal(serviceAccount.automountServiceAccountToken, false);
  const role = only(documents, "Role");
  assert.deepEqual(role.rules, []);
  const roleBinding = only(documents, "RoleBinding");
  assert.deepEqual(roleBinding.subjects, [{ kind: "ServiceAccount", name: "test-chaos-aimock" }]);
  assert.equal(byKind(documents, "ClusterRole").length, 0);
  assert.equal(byKind(documents, "ClusterRoleBinding").length, 0);

  const policies = byKind(documents, "NetworkPolicy");
  const ingressDeny = policies.find((policy) => policy.metadata.name.endsWith("default-deny-ingress")) as AnyRecord;
  const egressDeny = policies.find((policy) => policy.metadata.name.endsWith("default-deny-egress")) as AnyRecord;
  const admitted = policies.find((policy) => policy.metadata.name.endsWith("admitted-ingress")) as AnyRecord;
  assert.deepEqual(ingressDeny.spec, { podSelector: {}, policyTypes: ["Ingress"] });
  assert.deepEqual(egressDeny.spec, { podSelector: {}, policyTypes: ["Egress"] });
  assert.deepEqual(admitted.spec.policyTypes, ["Ingress"]);
  assert.equal("egress" in admitted.spec, false);
  assert.equal(admitted.spec.ingress.length, 2);
  assert.deepEqual(admitted.spec.ingress.map((rule: AnyRecord) => rule.ports.map((port: AnyRecord) => port.port)), [[7445], [8080]]);
  for (const rule of admitted.spec.ingress) {
    for (const source of rule.from) {
      assert.equal("namespaceSelector" in source, false);
      assert.deepEqual(Object.keys(source.podSelector.matchLabels).sort(), [
        "app.kubernetes.io/name",
        "chaos.cortexkit.dev/network-class",
        "chaos.cortexkit.dev/role",
        "chaos.cortexkit.dev/security-profile",
      ]);
    }
  }
}

function cloneDocuments(documents: AnyRecord[]): AnyRecord[] {
  return structuredClone(documents);
}

function rejectsMutation(documents: AnyRecord[], mutate: (copy: AnyRecord[]) => void): void {
  const copy = cloneDocuments(documents);
  mutate(copy);
  assert.throws(() => assertSecureTopology(copy));
}

test("chaos-aimock renders an immutable two-container security boundary", () => {
  const documents = renderedDocuments();
  assertSecureTopology(documents);
});

test("missing authenticated image digests fail deterministic rendering", () => {
  const missing = structuredClone(validValues);
  missing.images.authority.digest = "";
  assert.throws(() => renderedDocuments(missing), /images\.authority\.digest is required/);
});

test("hostile topology mutations are rejected", () => {
  const documents = renderedDocuments();
  rejectsMutation(documents, (copy) => {
    const pod = only(copy, "Deployment").spec.template.spec;
    pod.containers[0].volumeMounts.push({ name: "aimock-store", mountPath: "/var/lib/cortexkit/chaos-aimock" });
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.containers[0].securityContext.runAsUser = 65532;
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.containers[1].securityContext.runAsGroup = 65531;
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.shareProcessNamespace = true;
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.containers[0].securityContext.capabilities.add = ["SYS_PTRACE"];
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.containers[1].securityContext.seccompProfile.localhostProfile = "unconfined.json";
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.automountServiceAccountToken = true;
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.containers[0].ports.push({ name: "extra", containerPort: 9000 });
  });
  rejectsMutation(documents, (copy) => {
    copy.push({ apiVersion: "v1", kind: "Service", metadata: { name: "target-control" }, spec: {} });
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.containers[0].volumeMounts.push({ name: "runner-authority", mountPath: "/run/cortexkit-chaos/runner-authority.sock" });
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.containers[0].volumeMounts.push({ name: "active-campaign", mountPath: "/var/lib/cortexkit-chaos/active-campaign.json" });
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.initContainers[0].args = ["--unsafe"];
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.initContainers[0].env = [{ name: "MODE", value: "unsafe" }];
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.initContainers[0].image = "registry.example/init:latest";
  });
  rejectsMutation(documents, (copy) => {
    only(copy, "Deployment").spec.template.spec.containers[0].readinessProbe.exec.command = ["/bin/true"];
  });
});

test("values schema permits only authenticated digest-pinned images", () => {
  const schema = JSON.parse(readFileSync(resolve(chart, "values.schema.json"), "utf8"));
  const validate = new Ajv({ allErrors: true }).compile(schema);
  assert.equal(validate(validValues), true);
  assert.equal(validate({ ...validValues, unexpected: true }), false);
  assert.equal(validate({ ...validValues, images: { ...validValues.images, bun: { repository: "registry.example/bun", digest: "latest" } } }), false);
});

test("seccomp and conformance definitions keep production and positive control separate", () => {
  const production = JSON.parse(readFileSync(resolve(chart, "seccomp/cortexkit-chaos-aimock-production.json"), "utf8"));
  const init = JSON.parse(readFileSync(resolve(chart, "seccomp/cortexkit-chaos-aimock-authority-run-init.json"), "utf8"));
  const permissive = JSON.parse(readFileSync(resolve(chart, "seccomp/cortexkit-chaos-aimock-conformance-permissive.json"), "utf8"));
  const denied = new Set(["ptrace", "process_vm_readv", "process_vm_writev", "mount", "umount2", "keyctl", "add_key", "request_key"]);
  const allowNames = (profile: AnyRecord) => new Set(profile.syscalls.filter((group: AnyRecord) => group.action === "SCMP_ACT_ALLOW").flatMap((group: AnyRecord) => group.names));
  for (const name of denied) assert.equal(allowNames(production).has(name), false, `${name} is allowed in production`);
  for (const name of denied) assert.equal(allowNames(init).has(name), false, `${name} is allowed in init`);
  assert.equal(allowNames(permissive).has("ptrace"), true);
  assert.equal(allowNames(permissive).has("process_vm_readv"), true);
  assert.equal(production.defaultAction, "SCMP_ACT_ERRNO");
  assert.equal(init.defaultAction, "SCMP_ACT_ERRNO");
  assert.deepEqual(new Set(production.architectures), new Set(["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"]));
  assert.deepEqual(new Set(init.architectures), new Set(["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"]));

  const conformance = parse(readFileSync(resolve(chart, "conformance/aimock-isolation-conformance.yaml"), "utf8")) as AnyRecord;
  assert.deepEqual(conformance.spec.architectures, ["linux/amd64", "linux/arm64"]);
  assert.equal(conformance.spec.resultPolicy.resultSource, "enrolled-host-witness");
  assert.deepEqual(conformance.spec.resultPolicy.results, []);
  assert.equal(conformance.spec.observations.some((observation: AnyRecord) => observation.id === "same-uid-positive-control"), true);
  assert.equal(conformance.spec.subject.productionSeccompProfile, "cortexkit-chaos-aimock-production.json");
  assert.equal(conformance.spec.subject.conformancePositiveControlProfile, "cortexkit-chaos-aimock-conformance-permissive.json");
});
