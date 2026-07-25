import { readFileSync, writeFileSync } from "node:fs";

interface CapRow {
  readonly capId: string;
  readonly boundaryKind: "bytes" | "count";
  readonly accountingDomain: string;
  readonly inclusiveLimitBytes: number | null;
  readonly inclusiveCountRange: { readonly minimum: number; readonly maximum: number } | null;
  readonly proofMode: string;
  readonly designCitation: string;
}

interface Registration {
  readonly registrationId: string;
  readonly schemaId: string | null;
  readonly directCapId: string | null;
  readonly enclosingRoute: string;
  readonly encodedInnerRoutes: readonly { readonly routeKind: string; readonly logicalPath: string; readonly schemaId: string }[];
}

const caps = JSON.parse(readFileSync("docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json", "utf8")) as {
  readonly rows: readonly CapRow[];
  readonly requiredBoundaryProofs: Record<string, unknown>;
};
const catalog = JSON.parse(readFileSync("docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json", "utf8")) as {
  readonly dispatchRoutes: readonly { readonly dispatchKey: string; readonly registrationId: string }[];
  readonly registrations: readonly Registration[];
};

const registrationsById = new Map(catalog.registrations.map((registration) => [registration.registrationId, registration]));
const registrationsBySchema = new Map(
  catalog.registrations.filter((registration) => registration.schemaId !== null).map((registration) => [registration.schemaId!, registration]),
);
const dispatchEvidence = new Map<string, string[]>();
for (const route of catalog.dispatchRoutes) {
  const registration = registrationsById.get(route.registrationId);
  if (registration?.directCapId !== null && registration?.directCapId !== undefined) {
    const evidence = dispatchEvidence.get(registration.directCapId) ?? [];
    evidence.push(route.dispatchKey);
    dispatchEvidence.set(registration.directCapId, evidence);
  }
}
const innerEvidence = new Map<string, Array<{ readonly registrationId: string; readonly logicalPath: string; readonly routeKind: string; readonly childRegistrationId: string }>>();
for (const parent of catalog.registrations) {
  for (const route of parent.encodedInnerRoutes) {
    const child = registrationsBySchema.get(route.schemaId);
    if (child?.directCapId === null || child?.directCapId === undefined) continue;
    const evidence = innerEvidence.get(child.directCapId) ?? [];
    evidence.push({ registrationId: parent.registrationId, logicalPath: route.logicalPath, routeKind: route.routeKind, childRegistrationId: child.registrationId });
    innerEvidence.set(child.directCapId, evidence);
  }
}
const capLimits = new Map(caps.rows.filter((row) => row.inclusiveLimitBytes !== null).map((row) => [row.capId, row.inclusiveLimitBytes!]));
const dominatedByEnclosingCap = new Set([
  "cap.member.capability-manifest",
  "cap.raw-parser.existing-v1-default",
  "cap.inner.process-death-proof",
  "cap.inner.long-lived-enrollment-recipe",
]);
const dominatingRoutes = new Map<string, Array<{ readonly enclosingCapId: string; readonly enclosingLimit: number; readonly registrationId: string; readonly logicalPath: string; readonly routeKind: string }>>();
for (const [capId, routes] of innerEvidence) {
  const targetLimit = capLimits.get(capId);
  if (targetLimit === undefined) continue;
  for (const route of routes) {
    const parent = registrationsById.get(route.registrationId);
    if (parent?.directCapId === null || parent?.directCapId === undefined) continue;
    const enclosingLimit = capLimits.get(parent.directCapId);
    if (enclosingLimit === undefined || targetLimit < enclosingLimit) continue;
    const evidence = dominatingRoutes.get(capId) ?? [];
    evidence.push({ enclosingCapId: parent.directCapId, enclosingLimit, registrationId: route.registrationId, logicalPath: route.logicalPath, routeKind: route.routeKind });
    dominatingRoutes.set(capId, evidence);
  }
}
const proven = new Set([...dispatchEvidence.keys(), ...innerEvidence.keys()].filter((capId) => !dominatedByEnclosingCap.has(capId)));

const blockingSurfaceVocabulary = [
  "connection-accounting",
  "epoch-aggregate",
  "filesystem-scan",
  "frame-version-migration",
  "non-parser-local-surface",
  "frame-envelope-metadata",
  "enclosing-cap-dominates",
] as const;
type BlockingSurface = (typeof blockingSurfaceVocabulary)[number];

function blockingSurface(capId: string): BlockingSurface {
  if (dominatedByEnclosingCap.has(capId)) return "enclosing-cap-dominates";
  if (capId.startsWith("cap.scan.")) return "filesystem-scan";
  if (capId === "cap.metadata.bootstrap-frame") return "frame-envelope-metadata";
  if (capId === "cap.frame.bootstrap-v1-payload" || capId === "cap.frame.bootstrap-v2-payload") return "frame-version-migration";
  if (
    capId === "cap.inner.fence-record-ref" ||
    capId === "cap.inner.host-promotion-ledger-head" ||
    capId === "cap.inner.long-lived-enrollment-root" ||
    capId === "cap.inner.host-promotion-ledger-receipt" ||
    capId === "cap.local.active-campaign-marker" ||
    capId.startsWith("cap.outbound.")
  ) return "non-parser-local-surface";
  if (capId.startsWith("cap.count.")) return capId === "cap.count.connection-inbound-frames" ? "connection-accounting" : "epoch-aggregate";
  if (capId === "cap.transport-prefix" || capId === "cap.aggregate.bootstrap-v2" || capId === "cap.aggregate.refusal-wire" || capId.endsWith("-wire-maximum")) return "connection-accounting";
  if (capId.startsWith("cap.aggregate.")) return "epoch-aggregate";
  throw new Error(`no closed blocking surface for ${capId}`);
}

function boundaryValues(row: CapRow): number[] {
  if (row.boundaryKind === "bytes") {
    if (row.inclusiveLimitBytes === null) throw new Error(`${row.capId} has no byte limit`);
    return [row.inclusiveLimitBytes, row.inclusiveLimitBytes + 1];
  }
  if (row.inclusiveCountRange === null) throw new Error(`${row.capId} has no count range`);
  const { minimum, maximum } = row.inclusiveCountRange;
  return [...(minimum > 0 ? [minimum - 1] : []), minimum, maximum, maximum + 1];
}

const rows = caps.rows.map((row) => {
  const values = boundaryValues(row);
  const isProven = proven.has(row.capId);
  const base = {
    capId: row.capId,
    boundaryKind: row.boundaryKind,
    accountingDomain: row.accountingDomain,
    proofMode: row.proofMode,
    designCitation: row.designCitation,
    boundaryValues: values,
    vectorStatus: isProven ? "proven" : "deferred",
  } as Record<string, unknown>;
  if (isProven) {
    const inclusive = row.boundaryKind === "bytes" ? row.inclusiveLimitBytes! : row.inclusiveCountRange!.minimum;
    base.vectors = [
      { boundary: "inclusive-limit", observed: inclusive, expectedDisposition: "WithinCap", expectedErrorCode: null },
      {
        boundary: "upper-refusal",
        observed: values.at(-1),
        expectedDisposition: "Rejected",
        expectedErrorCode: innerEvidence.has(row.capId) && !dispatchEvidence.has(row.capId) ? "EncodedInnerCapExceeded" : "FramePayloadLimitExceeded",
      },
    ];
    base.routeEvidence = {
      dispatchKeys: (dispatchEvidence.get(row.capId) ?? []).sort(),
      encodedInnerRoutes: (innerEvidence.get(row.capId) ?? []).sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right))),
    };
  } else {
    base.blockingSurface = blockingSurface(row.capId);
    base.enclosingRoutes = catalog.registrations.filter((registration) => registration.directCapId === row.capId).map((registration) => registration.enclosingRoute).sort();
    base.vectors = [];
    if (dominatedByEnclosingCap.has(row.capId)) {
      base.dominatingRoutes = (dominatingRoutes.get(row.capId) ?? []).sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
      base.dominanceEvidence = { accountingDomain: row.accountingDomain, proofMode: row.proofMode };
    }
  }
  return base;
});

if (rows.length !== 104 || rows.filter((row) => row.vectorStatus === "proven").length !== 54 || rows.filter((row) => row.vectorStatus === "deferred").length !== 50) {
  throw new Error(`unexpected cap partition: ${rows.length} total, ${rows.filter((row) => row.vectorStatus === "proven").length} proven, ${rows.filter((row) => row.vectorStatus === "deferred").length} deferred`);
}

const output = {
  schemaVersion: "chaos.bootstrap-v2-cap-boundary-coverage/v1",
  tag: "BootstrapV2CapBoundaryCoverage",
  normativeSource: "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
  abiSource: "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
  rowCount: rows.length,
  provenCount: 54,
  deferredCount: 50,
  blockingSurfaceVocabulary,
  requiredBoundaryProofs: caps.requiredBoundaryProofs,
  rows,
};
writeFileSync("fixtures/chaos-wire/bootstrap-v2-cap-boundary-coverage.v1.json", `${JSON.stringify(output, null, 2)}\n`);
console.log(`wrote ${rows.length} rows: ${output.provenCount} proven, ${output.deferredCount} deferred`);
