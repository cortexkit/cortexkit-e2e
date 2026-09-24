import { existsSync, readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import assert from "node:assert/strict";
import { test } from "bun:test";
import Ajv from "ajv";
import { parseAllDocuments, parse } from "yaml";

type Primitive = string | number | boolean | null;
type JsonValue = Primitive | JsonValue[] | { [key: string]: JsonValue };
type Values = { [key: string]: JsonValue };
type Manifest = { [key: string]: unknown };

const root = resolve(import.meta.dir, "../..");
const chart = resolve(root, "charts/chaos-aimock");
const templateDir = resolve(chart, "templates");
const release = "test";
const digest = `sha256:${"a".repeat(64)}`;
const uid = "123e4567-e89b-12d3-a456-426614174000";

const validValues: Values = {
  images: {
    bun: { repository: "registry.example/cortexkit/aimock-bun", digest },
    authority: { repository: "registry.example/cortexkit/aimock-authority", digest },
    authorityRunInit: { repository: "registry.example/cortexkit/authority-run-init", digest },
  },
  artifacts: {
    authorityRunInitDigest: digest,
    authorityRunInitSelfFilterDigest: digest,
  },
  admission: {
    securityProfile: "platform-real",
    networkClass: "federation-direct-aimock",
    networkContractSha256: digest,
    networkAdmissionSha256: digest,
  },
  storage: {
    storeClaimName: "runner-provisioned-aimock-store",
    pvcUid: uid,
    volumeHandle: "csi://runner/aimock-volume",
    volumeGeneration: "7",
    provisioningRecordDigest: digest,
    volumeEnrollmentHeadDigest: digest,
    activeMarkerDigest: digest,
  },
  listener: {
    tlsSecretName: "runner-provisioned-aimock-listener-tls",
  },
  placement: {
    nodeName: "runner-node-01",
    nodeUid: uid,
    architecture: "linux-amd64",
  },
  seccompProfiles: {
    linuxAmd64: { bunDigest: digest, authorityDigest: digest, authorityRunInitDigest: digest, runtimeConformanceDigest: digest },
    linuxArm64: { bunDigest: digest, authorityDigest: digest, authorityRunInitDigest: digest, runtimeConformanceDigest: digest },
  },
};

function record(value: unknown, description: string): Manifest {
  assert.equal(typeof value, "object", `${description} must be an object`);
  assert.notEqual(value, null, `${description} must not be null`);
  assert.equal(Array.isArray(value), false, `${description} must not be an array`);
  return value as Manifest;
}

function array(value: unknown, description: string): unknown[] {
  assert.equal(Array.isArray(value), true, `${description} must be an array`);
  return value as unknown[];
}

function text(value: unknown, description: string): string {
  assert.equal(typeof value, "string", `${description} must be a string`);
  return value as string;
}

function valueAt(values: Values, expression: string): JsonValue {
  const parts = expression.replace(/^\./, "").split(".");
  const rootPart = parts.shift();
  let current: JsonValue = rootPart === "Release" ? { Name: release, Namespace: "chaos" } : values;
  if (rootPart !== "Release" && rootPart !== "Values") {
    throw new Error(`unsupported template root: ${expression}`);
  }
  for (const part of parts) {
    if (typeof current !== "object" || current === null || Array.isArray(current) || !(part in current)) {
      throw new Error(`missing template value: ${expression}`);
    }
    current = current[part] as JsonValue;
  }
  return current;
}

// Renders the narrow subset of Helm templating this chart uses, so the manifests can be
// asserted without a helm binary. Anything outside that subset throws rather than being
// approximated: a renderer that quietly disagrees with helm would prove only that the
// chart matches this reimplementation. Whitespace-chomping markers are part of that
// contract — helm's {{- removes the preceding whitespace, this renderer does not, and the
// two produce different YAML structure, so a chomped expression is refused rather than
// mis-rendered. The chart uses none today; this keeps that true.
function renderSupportedTemplateSubset(source: string, values: Values): string {
  return source.replace(/{{(-?)\s*([\s\S]*?)\s*(-?)}}/g, (_whole: string, leftChomp: string, rawExpression: string, rightChomp: string) => {
    if (leftChomp === "-" || rightChomp === "-") {
      throw new Error(`whitespace chomping is not supported by this renderer: {{${leftChomp} ${rawExpression} ${rightChomp}}}`);
    }
    const expression = rawExpression.trim();
    const required = expression.match(/^required\s+"([^"]+)"\s+(\.[A-Za-z0-9_.]+)$/);
    if (required) {
      const requiredPath = required[2];
      assert.ok(requiredPath);
      let value: JsonValue;
      try {
        value = valueAt(values, requiredPath);
      } catch {
        throw new Error(required[1]);
      }
      if (value === "" || value === null || value === undefined) throw new Error(required[1]);
      return String(value);
    }
    if (!/^\.(Release|Values)\.[A-Za-z0-9_.]+$/.test(expression)) {
      throw new Error(`unsupported template expression: ${expression}`);
    }
    return String(valueAt(values, expression));
  });
}

function renderedDocuments(values: Values = validValues): Manifest[] {
  const documents: Manifest[] = [];
  for (const file of readdirSync(templateDir).filter((entry) => entry.endsWith(".yaml")).sort()) {
    const rendered = renderSupportedTemplateSubset(readFileSync(resolve(templateDir, file), "utf8"), values);
    assert.equal(rendered.includes("{{"), false, `${file} retained a template expression`);
    assert.equal(rendered.includes("authority-ready.json"), false, `${file} creates a readiness file`);
    assert.equal(rendered.includes("recovery-receipt.json"), false, `${file} creates a recovery file`);
    for (const document of parseAllDocuments(rendered)) {
      if (document.contents !== null) documents.push(record(document.toJS(), `${file} document`));
    }
  }
  return documents;
}

function byKind(documents: Manifest[], kind: string): Manifest[] {
  return documents.filter((document) => document.kind === kind);
}

function only(documents: Manifest[], kind: string): Manifest {
  const matches = byKind(documents, kind);
  assert.equal(matches.length, 1, `expected one ${kind}`);
  const match = matches[0];
  assert.ok(match);
  return match;
}

function spec(manifest: Manifest): Manifest {
  return record(manifest.spec, `${text(manifest.kind, "kind")} spec`);
}

function metadata(manifest: Manifest): Manifest {
  return record(manifest.metadata, "metadata");
}

function podSpec(deployment: Manifest): Manifest {
  return record(record(spec(deployment).template, "pod template").spec, "pod spec");
}

function named(items: unknown[], name: string): Manifest {
  const match = items.map((item) => record(item, `${name} item`)).find((item) => item.name === name);
  assert.ok(match, `missing ${name}`);
  return match;
}

function labels(manifest: Manifest): Manifest {
  return record(metadata(manifest).labels, "labels");
}

function requiredAdmissionLabels(target: Manifest): void {
  assert.equal(target["chaos.cortexkit.dev/security-profile"], validValues.admission && (validValues.admission as Values)["securityProfile"]);
  assert.equal(target["chaos.cortexkit.dev/network-class"], (validValues.admission as Values)["networkClass"]);
}

function assertSecureTopology(documents: Manifest[]): void {
  assert.equal(byKind(documents, "Deployment").length, 1);
  assert.equal(byKind(documents, "PersistentVolumeClaim").length, 0);
  assert.equal(byKind(documents, "NetworkPolicy").length, 0);
  assert.deepEqual(
    documents.map((document) => document.kind).sort(),
    ["Deployment", "Role", "RoleBinding", "Service", "Service", "ServiceAccount"],
  );

  const deployment = only(documents, "Deployment");
  const deploymentSpec = spec(deployment);
  const pod = podSpec(deployment);
  const podTemplate = record(deploymentSpec.template, "pod template");
  const podMetadata = metadata(podTemplate);
  const podAnnotations = record(podMetadata.annotations, "pod annotations");
  assert.equal(deploymentSpec.replicas, 1);
  assert.equal(record(deploymentSpec.strategy, "strategy").type, "Recreate");
  assert.equal(pod.shareProcessNamespace, false);
  assert.equal(pod.nodeName, "runner-node-01");
  assert.equal(pod.enableServiceLinks, false);
  assert.equal("affinity" in pod, false);
  assert.equal("nodeSelector" in pod, false);
  assert.equal(pod.automountServiceAccountToken, false);
  assert.equal(pod.hostNetwork, false);
  assert.equal(pod.hostPID, false);
  assert.equal(pod.hostIPC, false);
  const podSecurity = record(pod.securityContext, "pod security context");
  assert.deepEqual(podSecurity.supplementalGroups, []);
  assert.equal(podSecurity.supplementalGroupsPolicy, "Strict");
  assert.equal(pod.enableServiceLinks, false);
  assert.equal("fsGroup" in podSecurity, false);
  requiredAdmissionLabels(labels(deployment));
  requiredAdmissionLabels(labels(podTemplate));
  const deploymentAnnotations = record(metadata(deployment).annotations, "Deployment annotations");
  assert.equal(deploymentAnnotations["chaos.cortexkit.dev/placement-node-name"], "runner-node-01");
  assert.equal(deploymentAnnotations["chaos.cortexkit.dev/placement-node-uid"], uid);
  assert.equal(deploymentAnnotations["chaos.cortexkit.dev/placement-architecture"], "linux-amd64");
  for (const name of [
    "store-claim-name",
    "store-pvc-uid",
    "store-volume-handle",
    "store-volume-generation",
    "provisioning-record-sha256",
    "volume-enrollment-head-sha256",
    "active-marker-sha256",
    "network-contract-sha256",
    "network-admission-sha256",
    "authority-run-init-self-filter-sha256",
    "placement-node-name",
    "placement-node-uid",
    "placement-architecture",
  ]) {
    assert.equal(deploymentAnnotations[`chaos.cortexkit.dev/${name}`], podAnnotations[`chaos.cortexkit.dev/${name}`]);
  }

  const initContainers = array(pod.initContainers, "init containers").map((item) => record(item, "init container"));
  const containers = array(pod.containers, "containers").map((item) => record(item, "container"));
  assert.deepEqual(initContainers.map((item) => item.name), ["authority-run-init"]);
  assert.deepEqual(containers.map((item) => item.name), ["bun-listener", "authority-sidecar"]);
  const init = initContainers[0];
  const bun = containers[0];
  const sidecar = containers[1];
  assert.ok(init && bun && sidecar);

  for (const container of [bun, sidecar]) {
    const security = record(container.securityContext, `${String(container.name)} security`);
    assert.equal(security.runAsNonRoot, true);
    assert.equal(security.allowPrivilegeEscalation, false);
    assert.equal(security.readOnlyRootFilesystem, true);
    assert.deepEqual(record(security.capabilities, "capabilities").drop, ["ALL"]);
    assert.equal("add" in record(security.capabilities, "capabilities"), false);
    const seccomp = record(security.seccompProfile, "seccomp profile");
    assert.equal(seccomp.type, "Localhost");
    assert.equal(seccomp.localhostProfile, container.name === "bun-listener" ? "cortexkit-chaos-aimock-bun.json" : "cortexkit-chaos-aimock-authority.json");
    assert.match(text(container.image, "image"), /@sha256:[0-9a-f]{64}$/);
    assert.equal("env" in container, false);
  }
  assert.equal(record(bun.securityContext, "Bun security").runAsUser, 65531);
  assert.equal(record(bun.securityContext, "Bun security").runAsGroup, 65531);
  assert.equal(record(sidecar.securityContext, "sidecar security").runAsUser, 65532);
  assert.equal(record(sidecar.securityContext, "sidecar security").runAsGroup, 65532);
  assert.equal("ports" in sidecar, false);
  assert.deepEqual(array(bun.ports, "Bun ports").map((port) => record(port, "port").containerPort).sort(), [7445, 8080]);

  const initSecurity = record(init.securityContext, "init security");
  assert.equal(initSecurity.runAsUser, 0);
  assert.equal(initSecurity.runAsGroup, 0);
  assert.equal(initSecurity.runAsNonRoot, false);
  assert.equal(initSecurity.allowPrivilegeEscalation, false);
  assert.equal(initSecurity.readOnlyRootFilesystem, true);
  assert.deepEqual(record(initSecurity.capabilities, "init capabilities"), { drop: ["ALL"], add: ["CHOWN"] });
  assert.deepEqual(record(initSecurity.seccompProfile, "init seccomp profile"), {
    type: "Localhost",
    localhostProfile: "cortexkit-chaos-aimock-authority-run-init.json",
  });
  assert.deepEqual(array(init.command, "init command"), ["/usr/local/bin/cortexkit-authority-run-init"]);
  assert.equal("args" in init, false);
  assert.equal("env" in init, false);
  assert.match(text(init.image, "init image"), /@sha256:[0-9a-f]{64}$/);

  const mounts = (container: Manifest): Manifest[] => array(container.volumeMounts, `${String(container.name)} mounts`).map((mount) => record(mount, "volume mount"));
  const bunMounts = mounts(bun);
  const sidecarMounts = mounts(sidecar);
  const initMounts = mounts(init);
  assert.deepEqual(bunMounts.map((mount) => mount.name), ["authority-run", "listener-tls"]);
  assert.deepEqual(sidecarMounts.map((mount) => mount.name).sort(), ["active-campaign", "aimock-store", "authority-run", "runner-authority"]);
  assert.deepEqual(initMounts.map((mount) => mount.name), ["authority-run"]);
  assert.equal(bunMounts[0]?.readOnly, true);
  // The listener's own 7445 TLS Secret: read-only, outside authority-run (which stays unix-socket-only),
  // and mounted by no other container.
  const listenerTls = record(named(bunMounts, "listener-tls"), "listener TLS mount");
  assert.equal(listenerTls.readOnly, true);
  assert.equal(listenerTls.mountPath, "/etc/cortexkit/chaos-aimock-listener-tls");
  assert.equal(String(listenerTls.mountPath).startsWith("/run/cortexkit/chaos-aimock"), false);
  assert.equal(sidecarMounts.some((mount) => mount.name === "listener-tls"), false);
  assert.equal(initMounts.some((mount) => mount.name === "listener-tls"), false);
  assert.equal(record(named(sidecarMounts, "authority-run"), "authority-run mount").readOnly, false);
  assert.equal(record(named(sidecarMounts, "active-campaign"), "marker mount").readOnly, true);
  assert.equal(record(named(sidecarMounts, "runner-authority"), "runner mount").readOnly, true);
  assert.equal(record(named(sidecarMounts, "aimock-store"), "store mount").mountPath, "/var/lib/cortexkit/chaos-aimock");
  assert.equal(record(named(sidecarMounts, "active-campaign"), "marker mount").mountPath, "/var/lib/cortexkit-chaos/active-campaign.json");
  assert.equal(record(named(sidecarMounts, "runner-authority"), "runner mount").mountPath, "/run/cortexkit-chaos/runner-authority.sock");

  const volumes = array(pod.volumes, "pod volumes").map((volume) => record(volume, "volume"));
  assert.deepEqual(volumes.map((volume) => volume.name).sort(), ["active-campaign", "aimock-store", "authority-run", "listener-tls", "runner-authority"]);
  assert.deepEqual(record(named(volumes, "listener-tls"), "listener TLS volume").secret, { secretName: "runner-provisioned-aimock-listener-tls", defaultMode: 292 });
  assert.deepEqual(record(named(volumes, "authority-run"), "authority-run").emptyDir, {});
  assert.deepEqual(record(named(volumes, "aimock-store"), "store").persistentVolumeClaim, {
    claimName: "runner-provisioned-aimock-store",
  });
  assert.deepEqual(record(named(volumes, "active-campaign"), "marker").hostPath, {
    path: "/var/lib/cortexkit-chaos/active-campaign.json",
    type: "File",
  });
  assert.deepEqual(record(named(volumes, "runner-authority"), "runner socket").hostPath, {
    path: "/run/cortexkit-chaos/runner-authority.sock",
    type: "Socket",
  });

  const probes = [
    record(bun.readinessProbe, "Bun readiness"),
    record(sidecar.readinessProbe, "sidecar readiness"),
    record(sidecar.livenessProbe, "sidecar liveness"),
  ];
  const [bunReadiness, sidecarReadiness, sidecarLiveness] = probes;
  assert.ok(bunReadiness && sidecarReadiness && sidecarLiveness);
  // The listener must have no probe that restarts it: a restarted listener is a new process, and the signed
  // activation is bound to the exact listener process, so a restart forces a full pair replacement.
  assert.equal(bun.startupProbe, undefined);
  assert.equal(bun.livenessProbe, undefined);
  assert.deepEqual(array(record(bunReadiness.exec, "Bun readiness exec").command, "Bun readiness command"), ["/usr/local/bin/chaos-aimock-listener", "readiness"]);
  assert.deepEqual(array(record(sidecarReadiness.exec, "sidecar readiness exec").command, "sidecar readiness command"), ["/usr/local/bin/chaos-aimock-authority", "readiness"]);
  assert.deepEqual(array(record(sidecarLiveness.exec, "sidecar liveness exec").command, "sidecar liveness command"), ["/usr/local/bin/chaos-aimock-authority", "liveness"]);
  const annotations = podAnnotations;
  assert.equal(annotations["chaos.cortexkit.dev/authority-run-contents"], "unix-socket-only");
  assert.equal(annotations["chaos.cortexkit.dev/authority-run-socket"], "/run/cortexkit/chaos-aimock/authority.sock");
  assert.equal(annotations["chaos.cortexkit.dev/network-policies-required-before-admission"], "true");
  assert.equal(annotations["chaos.cortexkit.dev/store-claim-name"], "runner-provisioned-aimock-store");
  assert.equal(annotations["chaos.cortexkit.dev/store-pvc-uid"], uid);
  assert.equal(annotations["chaos.cortexkit.dev/store-volume-generation"], "7");
  assert.equal(annotations["chaos.cortexkit.dev/authority-run-init-self-filter-sha256"], digest);
  for (const architecture of ["amd64", "arm64"]) {
    for (const profile of ["bun", "authority", "init", "runtime-conformance"]) {
      assert.equal(annotations[`chaos.cortexkit.dev/seccomp-linux-${architecture}-${profile}-sha256`], digest);
    }
  }
  assert.equal(annotations["chaos.cortexkit.dev/seccomp-admission"], "runner-verifies-node-arch-basename-bytes-and-runtime-conformance");
  assert.equal(annotations["chaos.cortexkit.dev/seccomp-selected-architecture"], "linux-amd64");
  assert.equal(annotations["chaos.cortexkit.dev/placement-authority"], "runner-and-sidecar-verify-live-node-name-uid-boot-architecture");
  assert.equal(annotations["chaos.cortexkit.dev/node-name-is-not-authority"], "true");
  assert.equal(annotations["chaos.cortexkit.dev/authority-run-init-self-filter-contract"], "no_new_privs-then-TSYNC-before-chown-chmod");
  assert.equal(annotations["chaos.cortexkit.dev/kubernetes-profile-post-entry-exec"], "not-authority");
  assert.equal("authority-ready.json" in annotations, false);
  assert.equal("recovery-receipt.json" in annotations, false);

  const services = byKind(documents, "Service");
  assert.deepEqual(services.map((service) => metadata(service).name).sort(), ["chaos-aimock-control", "chaos-aimock-data"]);
  for (const service of services) {
    const serviceSpec = spec(service);
    assert.equal(serviceSpec.type, "ClusterIP");
    requiredAdmissionLabels(record(serviceSpec.selector, "service selector"));
    assert.deepEqual(array(serviceSpec.ports, "service ports").map((port) => record(port, "service port").port), [service.metadata && String(metadata(service).name).endsWith("data") ? 8080 : 7445]);
  }

  assert.equal(only(documents, "ServiceAccount").automountServiceAccountToken, false);
  assert.deepEqual(only(documents, "Role").rules, []);
  assert.equal(byKind(documents, "ClusterRole").length, 0);
  assert.equal(byKind(documents, "ClusterRoleBinding").length, 0);
}

function cloneDocuments(documents: Manifest[]): Manifest[] {
  return structuredClone(documents);
}

function rejectsMutation(documents: Manifest[], mutate: (copy: Manifest[]) => void): void {
  const copy = cloneDocuments(documents);
  mutate(copy);
  assert.throws(() => assertSecureTopology(copy));
}

test("chaos-aimock keeps the socket-only boundary and external admissions", () => {
  assertSecureTopology(renderedDocuments());
});

test("required authenticated identities fail closed", () => {
  const missing = structuredClone(validValues);
  delete (missing.storage as Values).volumeHandle;
  assert.throws(() => renderedDocuments(missing), /storage\.volumeHandle is required/);
  const missingPlacement = structuredClone(validValues);
  delete (missingPlacement.placement as Values).nodeUid;
  assert.throws(() => renderedDocuments(missingPlacement), /placement\.nodeUid is required/);
  const malformed = structuredClone(validValues);
  (malformed.storage as Values).volumeGeneration = "07";
  const missingProfileDigest = structuredClone(validValues);
  delete ((missingProfileDigest.seccompProfiles as Values).linuxArm64 as Values).authorityDigest;
  const schema = JSON.parse(readFileSync(resolve(chart, "values.schema.json"), "utf8")) as object;
  const validate = new Ajv({ allErrors: true }).compile(schema);
  assert.equal(validate(malformed), false);
  assert.equal(validate({ ...validValues, placement: { ...(validValues.placement as Values), architecture: "linux-s390x" } }), false);
  assert.equal(validate({ ...validValues, placement: { ...(validValues.placement as Values), nodeName: "Node_Name" } }), false);
  assert.equal(validate({ ...validValues, placement: { ...(validValues.placement as Values), nodeUid: "not-a-uuid" } }), false);
  assert.throws(() => renderedDocuments(missingProfileDigest), /seccompProfiles\.linuxArm64\.authorityDigest is required/);
});

test("hostile mutations cannot add files, policies, PVCs, or readiness bypasses", () => {
  const documents = renderedDocuments();
  rejectsMutation(documents, (copy) => {
    podSpec(only(copy, "Deployment")).nodeName = undefined;
  });
  rejectsMutation(documents, (copy) => {
    const deployment = only(copy, "Deployment");
    const template = record(spec(deployment).template, "template");
    record(metadata(template).annotations, "template annotations")["chaos.cortexkit.dev/placement-architecture"] = "linux-arm64";
  });
  rejectsMutation(documents, (copy) => {
    const deployment = only(copy, "Deployment");
    const template = record(spec(deployment).template, "template");
    record(metadata(template).annotations, "template annotations")["chaos.cortexkit.dev/seccomp-linux-amd64-bun-sha256"] = `sha256:${"b".repeat(64)}`;
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    const volume = named(array(pod.volumes, "volumes"), "authority-run");
    record(volume.emptyDir, "authority-run emptyDir")["extra-file"] = "recovery-receipt.json";
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    const bun = named(array(pod.containers, "containers"), "bun-listener");
    const readiness = record(record(bun.readinessProbe, "readiness").exec, "readiness exec").command as string[];
    readiness.push("/run/cortexkit/chaos-aimock/recovery-receipt.json");
  });
  rejectsMutation(documents, (copy) => copy.push({ kind: "PersistentVolumeClaim", metadata: { name: "unexpected" } }));
  rejectsMutation(documents, (copy) => copy.push({ kind: "NetworkPolicy", metadata: { name: "unexpected" } }));
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    const bun = named(array(pod.containers, "containers"), "bun-listener");
    array(bun.volumeMounts, "Bun mounts").push({ name: "aimock-store", mountPath: "/var/lib/cortexkit/chaos-aimock" });
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    const sidecar = named(array(pod.containers, "containers"), "authority-sidecar");
    array(sidecar.volumeMounts, "sidecar mounts").push({ name: "listener-tls", mountPath: "/etc/cortexkit/chaos-aimock-listener-tls", readOnly: true });
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    const bun = named(array(pod.containers, "containers"), "bun-listener");
    named(array(bun.volumeMounts, "Bun mounts"), "listener-tls").mountPath = "/run/cortexkit/chaos-aimock/tls";
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    const bun = named(array(pod.containers, "containers"), "bun-listener");
    named(array(bun.volumeMounts, "Bun mounts"), "listener-tls").readOnly = false;
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    const sidecar = named(array(pod.containers, "containers"), "authority-sidecar");
    const command = array(record(sidecar.readinessProbe, "sidecar readiness").exec && record(record(sidecar.readinessProbe, "sidecar readiness").exec, "exec").command, "command");
    command.push("/run/cortexkit/chaos-aimock/authority-ready.json");
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    record(named(array(pod.containers, "containers"), "bun-listener").securityContext, "Bun security").runAsUser = 65532;
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    record(named(array(pod.containers, "containers"), "authority-sidecar").securityContext, "sidecar security").runAsGroup = 65531;
  });
  rejectsMutation(documents, (copy) => {
    podSpec(only(copy, "Deployment")).shareProcessNamespace = true;
  });
  rejectsMutation(documents, (copy) => {
    record(podSpec(only(copy, "Deployment")).securityContext, "pod security").supplementalGroups = [65531];
  });
  rejectsMutation(documents, (copy) => {
    record(podSpec(only(copy, "Deployment")).securityContext, "pod security").supplementalGroupsPolicy = "Merge";
  });
  rejectsMutation(documents, (copy) => {
    podSpec(only(copy, "Deployment")).enableServiceLinks = true;
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    record(record(named(array(pod.containers, "containers"), "bun-listener").securityContext, "Bun security").capabilities, "Bun capabilities").add = ["SYS_PTRACE"];
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    record(record(named(array(pod.containers, "containers"), "authority-sidecar").securityContext, "sidecar security").seccompProfile, "sidecar seccomp").localhostProfile = "unconfined.json";
  });
  rejectsMutation(documents, (copy) => {
    podSpec(only(copy, "Deployment")).automountServiceAccountToken = true;
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    array(named(array(pod.containers, "containers"), "bun-listener").ports, "Bun ports").push({ name: "extra", containerPort: 9000 });
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    named(array(pod.initContainers, "init containers"), "authority-run-init").args = ["--unsafe"];
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    named(array(pod.initContainers, "init containers"), "authority-run-init").env = [{ name: "MODE", value: "unsafe" }];
  });
  rejectsMutation(documents, (copy) => {
    const pod = podSpec(only(copy, "Deployment"));
    named(array(pod.initContainers, "init containers"), "authority-run-init").image = "registry.example/init:latest";
  });
  rejectsMutation(documents, (copy) => {
    const deployment = only(copy, "Deployment");
    const template = record(spec(deployment).template, "template");
    metadata(template).labels = { "chaos.cortexkit.dev/security-profile": "process-deterministic" };
  });
});

test("selected architecture binds the corresponding staged profile digest", () => {
  const armValues = structuredClone(validValues);
  (armValues.placement as Values).architecture = "linux-arm64";
  const armDigest = `sha256:${"b".repeat(64)}`;
  ((armValues.seccompProfiles as Values).linuxArm64 as Values).bunDigest = armDigest;
  const deployment = only(renderedDocuments(armValues), "Deployment");
  const pod = podSpec(deployment);
  const annotations = record(metadata(record(spec(deployment).template, "template")).annotations, "pod annotations");
  assert.equal(pod.nodeName, "runner-node-01");
  assert.equal(annotations["chaos.cortexkit.dev/placement-architecture"], "linux-arm64");
  assert.equal(annotations["chaos.cortexkit.dev/seccomp-selected-architecture"], "linux-arm64");
  assert.equal(annotations["chaos.cortexkit.dev/seccomp-linux-arm64-bun-sha256"], armDigest);
});

test("values schema is closed and exact", () => {
  const schema = JSON.parse(readFileSync(resolve(chart, "values.schema.json"), "utf8")) as object;
  const validate = new Ajv({ allErrors: true }).compile(schema);
  assert.equal(validate(validValues), true);
  assert.equal(validate({ ...validValues, unexpected: true }), false);
  for (const securityProfile of ["process-deterministic", "storage-deterministic", "platform-real"]) {
    assert.equal(validate({ ...validValues, admission: { ...(validValues.admission as Values), securityProfile } }), true);
  }
  assert.equal(validate({ ...validValues, admission: { ...(validValues.admission as Values), securityProfile: "privileged" } }), false);
  for (const networkClass of ["federation-direct-only", "free-provider-observe"]) {
    assert.equal(validate({ ...validValues, admission: { ...(validValues.admission as Values), networkClass } }), false);
  }
  assert.equal(validate({ ...validValues, storage: { ...(validValues.storage as Values), activeMarkerDigest: "latest" } }), false);
  assert.equal(validate({ ...validValues, seccompProfiles: { ...(validValues.seccompProfiles as Values), linuxArm64: { ...(validValues.seccompProfiles as Values).linuxArm64 as Values, bunDigest: digest.slice(0, -1) } } }), false);
});

test("profile sources stay absent until measured dual-arch conformance", () => {
  const seccompRoot = resolve(chart, "seccomp");
  if (existsSync(seccompRoot)) {
    for (const architecture of ["linux-amd64", "linux-arm64"]) {
      const directory = resolve(seccompRoot, architecture);
      if (existsSync(directory)) assert.deepEqual(readdirSync(directory).filter((file) => file.endsWith(".json")), []);
    }
    assert.deepEqual(readdirSync(seccompRoot).filter((file) => file.endsWith(".json")), []);
  }
  const schema = JSON.parse(readFileSync(resolve(chart, "values.schema.json"), "utf8")) as object;
  const validate = new Ajv({ allErrors: true }).compile(schema);
  const missingRuntimeDigest = structuredClone(validValues);
  delete ((missingRuntimeDigest.seccompProfiles as Values).linuxAmd64 as Values).runtimeConformanceDigest;
  assert.equal(validate(missingRuntimeDigest), false);
  const conformance = parse(readFileSync(resolve(chart, "conformance/aimock-isolation-conformance.yaml"), "utf8")) as Manifest;
  const conformanceSpec = record(conformance.spec, "conformance spec");
  assert.equal(conformanceSpec.execution, "runner-consumed-plan");
  assert.deepEqual(conformanceSpec.placement, {
    nodeName: "authenticated-chart-input",
    nodeUid: "authenticated-chart-input",
    bootId: "runner-and-sidecar-live-node-attestation",
    architecture: "selected-node-runtime",
    authority: "nodeName-is-not-authority",
  });
  assert.deepEqual(record(conformanceSpec.resultPolicy, "result policy").results, []);
  const conformanceSubject = record(conformanceSpec.subject, "conformance subject");
  const basenames = record(conformanceSubject.productionProfileBasenames, "profile basenames");
  for (const architecture of ["linux-amd64", "linux-arm64"]) {
    assert.deepEqual(record(basenames[architecture], `${architecture} basenames`), {
      bun: "cortexkit-chaos-aimock-bun.json",
      authority: "cortexkit-chaos-aimock-authority.json",
      authorityRunInit: "cortexkit-chaos-aimock-authority-run-init.json",
    });
  }
  assert.deepEqual(conformanceSubject.digestRequirements, [
    "seccompProfiles.linuxAmd64.bunDigest",
    "seccompProfiles.linuxAmd64.authorityDigest",
    "seccompProfiles.linuxAmd64.authorityRunInitDigest",
    "seccompProfiles.linuxAmd64.runtimeConformanceDigest",
    "seccompProfiles.linuxArm64.bunDigest",
    "seccompProfiles.linuxArm64.authorityDigest",
    "seccompProfiles.linuxArm64.authorityRunInitDigest",
    "seccompProfiles.linuxArm64.runtimeConformanceDigest",
  ]);
  const selfFilter = record(conformanceSubject.authorityRunInitSelfFilter, "init self-filter");
  assert.equal(selfFilter.digestSource, "authenticated-chart-artifact");
  assert.equal(selfFilter.noNewPrivs, "required-before-filter-install");
  assert.equal(selfFilter.filterMode, "TSYNC");
  assert.deepEqual(selfFilter.installBefore, ["chown", "chmod"]);
  assert.equal(conformanceSubject.kubernetesProfilePostEntryExecAuthority, "none");
  assert.equal(readFileSync(resolve(chart, "conformance/README.md"), "utf8").includes("executable result"), false);
});
