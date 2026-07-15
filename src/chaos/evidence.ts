import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  statSync,
} from "node:fs";
import { join, normalize, relative, resolve } from "node:path";

import { canonicalJson, DurableJournal, fileSha256, sha256, writeDurableJson, type JsonRecord, type JournalRecord } from "./durable.js";

export type PredicateOperator = "eq" | "neq" | "present" | "absent" | "contains" | "gte" | "lte" | "oneOf" | "matches";

export interface BindingReference {
  binding: string;
}

export interface PredicateClause {
  path: string;
  op: PredicateOperator;
  value?: unknown | BindingReference;
}

export interface RecordPredicate {
  all: PredicateClause[];
}

export interface EvidenceSourceSpec {
  id: string;
  path: string;
  format: "jsonl" | "json";
  allowEmpty?: boolean;
}

export interface BindingResolverSpec {
  id: string;
  sourceId: string;
  predicate: RecordPredicate;
  selectPath: string;
}

export interface EvidenceAssertionSpec {
  id: string;
  checkerId?: string;
  sourceId: string;
  boundaryId?: string;
  predicate: RecordPredicate;
  exact?: number;
  min?: number;
  max?: number;
  reusable?: boolean;
}

export interface EvidenceOrderingAuthoritySpec {
  sourceId: string;
  predicate: RecordPredicate;
}

export interface EvidenceOrderingSpec {
  id: string;
  beforeAssertionId: string;
  afterAssertionId: string;
  checkerId?: string;
  authority?: EvidenceOrderingAuthoritySpec;
}

export interface ArtifactResolverSpec {
  id: string;
  sourceId: string;
  predicate: RecordPredicate;
  pathField: string;
  digestField: string;
  sizeField: string;
}

export interface EvidenceBoundarySpec {
  id: string;
  sourceId: string;
}

export interface RetainedFileSpec {
  id: string;
  path: string;
  required?: boolean;
}

export interface EvidenceTemplateSpec {
  campaignId: string;
  scenarioId: string;
  artifactPins: Record<string, string>;
  requiredCheckerIds: string[];
  sources: EvidenceSourceSpec[];
  boundaries?: EvidenceBoundarySpec[];
  bindings: BindingResolverSpec[];
  assertions: EvidenceAssertionSpec[];
  orderings?: EvidenceOrderingSpec[];
  artifacts?: ArtifactResolverSpec[];
  retainedFiles?: RetainedFileSpec[];
}

interface SourceBoundary {
  boundaryId: string;
  sourceId: string;
  sha256: string;
  size: number;
  recordCount: number;
}

interface AssertionRecordMatch {
  sourceId: string;
  ordinal: number;
  record: unknown;
}

interface ClosedSource {
  sourceId: string;
  relativePath: string;
  format: "jsonl" | "json";
  sha256: string;
  size: number;
  recordCount: number;
}

interface StableFileMetadata {
  dev: bigint;
  ino: bigint;
  size: bigint;
  mtimeNs: bigint;
  ctimeNs: bigint;
  mode: bigint;
  nlink: bigint;
}

interface ExactSourceSnapshot {
  bytes: Buffer;
  records: readonly unknown[];
  metadata: StableFileMetadata;
}

interface SealedSource {
  evidence: ClosedSource;
  snapshot: ExactSourceSnapshot;
}

interface CapturedBoundary {
  evidence: SourceBoundary;
  snapshot: ExactSourceSnapshot;
}

export const MAX_EVIDENCE_SOURCE_BYTES = 64 * 1024 * 1024;

const SUCCESS_TRANSITIONS: Record<string, string[]> = {
  Declared: ["PreflightPassed"],
  PreflightPassed: ["BaselineProven"],
  BaselineProven: ["FaultArmed"],
  FaultArmed: ["GateObserved"],
  GateObserved: ["PreFaultCaptured"],
  PreFaultCaptured: ["DurabilityBarrierAcknowledged"],
  DurabilityBarrierAcknowledged: ["InjectionGuardRequested"],
  InjectionGuardRequested: ["InjectionGuardProven"],
  InjectionGuardProven: ["InjectionRequested"],
  InjectionRequested: ["InjectionProven"],
  InjectionProven: ["InvariantsObserved"],
  InvariantsObserved: ["HealRequested"],
  HealRequested: ["HealProven"],
  HealProven: ["Reconciling"],
  Reconciling: ["PostHealProven"],
  PostHealProven: ["SpecimenFinalized"],
  SpecimenFinalized: ["Passed"],
  ViolationObserved: ["IsolationRequested"],
  IsolationRequested: ["IsolationProven", "QuarantineRequested"],
  IsolationProven: ["FailureSnapshotCaptured", "FailureSnapshotUnavailable"],
  FailureSnapshotCaptured: ["FailureHealRequested"],
  FailureSnapshotUnavailable: ["FailureHealRequested"],
  FailureHealRequested: ["FailureHealProven", "QuarantineRequested"],
  FailureHealProven: ["FailureSpecimenFinalized", "FailureSpecimenDegraded"],
  QuarantineRequested: ["QuarantineProven"],
  QuarantineProven: ["FailureSpecimenFinalized", "FailureSpecimenDegraded"],
  FailureSpecimenFinalized: ["Failed"],
  FailureSpecimenDegraded: ["Failed"],
  Passed: [],
  Failed: [],
};

function getPath(value: unknown, path: string): unknown {
  if (path === "$" || path.length === 0) return value;
  let current = value;
  for (const component of path.split(".")) {
    if (current === null || typeof current !== "object" || !(component in current)) return undefined;
    current = (current as Record<string, unknown>)[component];
  }
  return current;
}

function isBindingReference(value: unknown): value is BindingReference {
  return value !== null && typeof value === "object" && Object.keys(value).length === 1 && typeof (value as BindingReference).binding === "string";
}

function equals(left: unknown, right: unknown): boolean {
  try {
    return canonicalJson(left) === canonicalJson(right);
  } catch {
    return false;
  }
}

function matchesPredicate(record: unknown, predicate: RecordPredicate, bindings: Map<string, unknown>): boolean {
  return predicate.all.every((clause) => {
    const actual = getPath(record, clause.path);
    const expected = isBindingReference(clause.value) ? getPath(bindings.get(clause.value.binding.split(".")[0]!), clause.value.binding.split(".").slice(1).join(".")) : clause.value;
    switch (clause.op) {
      case "eq":
        return equals(actual, expected);
      case "neq":
        return !equals(actual, expected);
      case "present":
        return actual !== undefined;
      case "absent":
        return actual === undefined;
      case "contains":
        return typeof actual === "string"
          ? typeof expected === "string" && actual.includes(expected)
          : Array.isArray(actual) && actual.some((entry) => equals(entry, expected));
      case "gte":
        return typeof actual === "number" && typeof expected === "number" && actual >= expected;
      case "lte":
        return typeof actual === "number" && typeof expected === "number" && actual <= expected;
      case "oneOf":
        return Array.isArray(expected) && expected.some((entry) => equals(actual, entry));
      case "matches":
        return typeof actual === "string" && typeof expected === "string" && new RegExp(expected).test(actual);
    }
  });
}

const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function deepFreeze<T>(value: T, seen = new WeakSet<object>()): T {
  if (value === null || typeof value !== "object" || seen.has(value)) return value;
  seen.add(value);
  for (const child of Object.values(value as Record<string, unknown>)) deepFreeze(child, seen);
  return Object.freeze(value);
}

function templateBytes(template: EvidenceTemplateSpec): Buffer {
  return Buffer.from(`${JSON.stringify(template, null, 2)}\n`, "utf8");
}

function sameMetadata(left: StableFileMetadata, right: StableFileMetadata): boolean {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.size === right.size &&
    left.mtimeNs === right.mtimeNs &&
    left.ctimeNs === right.ctimeNs &&
    left.mode === right.mode &&
    left.nlink === right.nlink
  );
}

function metadataForFd(fd: number, label: string): StableFileMetadata {
  const stat = fstatSync(fd, { bigint: true });
  if (!stat.isFile()) throw new Error(`${label} is not a regular file`);
  return {
    dev: stat.dev,
    ino: stat.ino,
    size: stat.size,
    mtimeNs: stat.mtimeNs,
    ctimeNs: stat.ctimeNs,
    mode: stat.mode,
    nlink: stat.nlink,
  };
}

function parseSourceBytes(bytes: Buffer, format: EvidenceSourceSpec["format"], label: string): readonly unknown[] {
  let text: string;
  try {
    text = strictUtf8Decoder.decode(bytes);
  } catch {
    throw new Error(`${label} is not valid UTF-8`);
  }

  if (format === "json") {
    try {
      return deepFreeze([JSON.parse(text) as unknown]);
    } catch {
      throw new Error(`${label} is not valid JSON`);
    }
  }
  if (text.length === 0) return deepFreeze([]);
  if (!text.endsWith("\n")) throw new Error(`truncated JSONL source: ${label}`);
  const records = text
    .slice(0, -1)
    .split("\n")
    .map((line, index) => {
      if (line.length === 0) throw new Error(`invalid JSONL record ${index + 1}: ${label}`);
      let parsed: unknown;
      try {
        parsed = JSON.parse(line) as unknown;
      } catch {
        throw new Error(`invalid JSONL record ${index + 1}: ${label}`);
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error(`invalid JSONL record ${index + 1}: ${label}`);
      }
      const record = parsed as Partial<JournalRecord>;
      if (record.seq !== index + 1 || typeof record.at !== "string" || typeof record.kind !== "string" || record.kind.length === 0) {
        throw new Error(`invalid durable journal record ${index + 1}: ${label}`);
      }
      return parsed;
    });
  return deepFreeze(records);
}

function readExactSourceSnapshot(path: string, source: EvidenceSourceSpec): ExactSourceSnapshot {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    throw new Error(`cannot open evidence source ${source.id} without following links: ${(error as Error).message}`);
  }
  try {
    const before = metadataForFd(fd, `evidence source ${source.id}`);
    if (before.size > BigInt(MAX_EVIDENCE_SOURCE_BYTES)) {
      throw new Error(`evidence source ${source.id} size ${before.size} exceeds ${MAX_EVIDENCE_SOURCE_BYTES}`);
    }
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.byteLength) {
      const count = readSync(fd, bytes, offset, bytes.byteLength - offset, offset);
      if (count === 0) throw new Error(`evidence source ${source.id} ended during snapshot`);
      offset += count;
    }
    const after = metadataForFd(fd, `evidence source ${source.id}`);
    if (!sameMetadata(before, after)) throw new Error(`evidence source ${source.id} changed during snapshot`);
    return { bytes, records: parseSourceBytes(bytes, source.format, `evidence source ${source.id}`), metadata: after };
  } finally {
    closeSync(fd);
  }
}

function bounds(assertion: EvidenceAssertionSpec): { min: number; max: number } {
  if (assertion.exact !== undefined) return { min: assertion.exact, max: assertion.exact };
  return { min: assertion.min ?? 1, max: assertion.max ?? Number.POSITIVE_INFINITY };
}

function listFiles(root: string, current = ""): string[] {
  const directory = join(root, current);
  const files: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true }).sort((left, right) => left.name.localeCompare(right.name))) {
    const relativePath = current ? join(current, entry.name) : entry.name;
    if (entry.isSymbolicLink()) throw new Error(`specimen contains a symbolic link: ${relativePath}`);
    if (entry.isDirectory()) files.push(...listFiles(root, relativePath));
    else if (entry.isFile()) files.push(relativePath);
    else throw new Error(`specimen contains a non-regular file: ${relativePath}`);
  }
  return files;
}

export class ChaosEvidence {
  readonly evidenceScope = "local-posix-c03-only" as const;
  readonly root: string;
  readonly templateDigest: string;
  readonly scenario: DurableJournal;
  readonly actions: DurableJournal;
  readonly failure: DurableJournal;
  readonly sourceIntervals: DurableJournal;
  readonly bindings: DurableJournal;
  readonly assertions: DurableJournal;

  private readonly template: EvidenceTemplateSpec;
  private readonly sourceSpecs: Map<string, EvidenceSourceSpec>;
  private readonly closedSources = new Map<string, SealedSource>();
  private readonly capturedBoundaries = new Map<string, CapturedBoundary>();
  private state = "Declared";

  constructor(root: string, template: EvidenceTemplateSpec) {
    this.root = root;
    const immutableTemplate = deepFreeze(structuredClone(template) as EvidenceTemplateSpec);
    this.validateTemplate(immutableTemplate);
    this.template = immutableTemplate;
    this.sourceSpecs = new Map(immutableTemplate.sources.map((source) => [source.id, source]));
    mkdirSync(root, { recursive: true });
    writeDurableJson(join(root, "expected-evidence.json"), immutableTemplate);
    this.templateDigest = sha256(templateBytes(immutableTemplate));

    this.scenario = new DurableJournal(join(root, "scenario-states.jsonl"));
    this.failure = new DurableJournal(join(root, "failure-events.jsonl"));
    this.sourceIntervals = new DurableJournal(join(root, "source-intervals.jsonl"));
    this.bindings = new DurableJournal(join(root, "evidence-bindings.jsonl"));
    this.assertions = new DurableJournal(join(root, "assertion-consumption.jsonl"));
    const actionSource = this.sourceSpecs.get("actions");
    if (!actionSource || actionSource.format !== "jsonl") {
      throw new Error("evidence template must declare JSONL source 'actions'");
    }
    this.actions = new DurableJournal(join(root, actionSource.path));
    this.scenario.append("state", { state: "Declared", templateDigest: this.templateDigest });
  }

  get currentState(): string {
    return this.state;
  }

  sourcePath(sourceId: string): string {
    const source = this.sourceSpecs.get(sourceId);
    if (!source) throw new Error(`unknown evidence source: ${sourceId}`);
    return join(this.root, source.path);
  }

  openSourceJournal(sourceId: string): DurableJournal {
    const source = this.sourceSpecs.get(sourceId);
    if (!source) throw new Error(`unknown evidence source: ${sourceId}`);
    if (source.format !== "jsonl") throw new Error(`source ${sourceId} is not JSONL`);
    if (sourceId === "actions") throw new Error("use evidence.actions for the actions source");
    return new DurableJournal(join(this.root, source.path));
  }

  transition(next: string, fields: JsonRecord = {}): void {
    const allowed = SUCCESS_TRANSITIONS[this.state];
    if (!allowed) throw new Error(`unknown scenario state: ${this.state}`);
    const failureLatch = next === "ViolationObserved" && this.state !== "Passed" && this.state !== "Failed";
    if (!failureLatch && !allowed.includes(next)) {
      throw new Error(`illegal scenario transition: ${this.state} -> ${next}`);
    }
    this.scenario.append("state", { ...fields, previous: this.state, state: next });
    this.state = next;
  }

  sealAvailableSources(): { sealed: string[]; unavailable: Array<{ sourceId: string; error: string }> } {
    const sealed: string[] = [];
    const unavailable: Array<{ sourceId: string; error: string }> = [];
    for (const source of this.template.sources) {
      if (this.closedSources.has(source.id)) {
        sealed.push(source.id);
        continue;
      }
      try {
        const closed = this.sealSource(source.id);
        if (closed.recordCount === 0 && source.allowEmpty !== true) {
          throw new Error(`source ${source.id} has no records`);
        }
        sealed.push(source.id);
      } catch (error) {
        unavailable.push({ sourceId: source.id, error: (error as Error).message });
      }
    }
    return { sealed, unavailable };
  }

  captureBoundary(boundaryId: string): SourceBoundary {
    if (this.capturedBoundaries.has(boundaryId)) throw new Error(`evidence boundary already captured: ${boundaryId}`);
    const boundarySpec = this.template.boundaries?.find((candidate) => candidate.id === boundaryId);
    if (!boundarySpec) throw new Error(`unknown evidence boundary: ${boundaryId}`);
    const source = this.sourceSpecs.get(boundarySpec.sourceId)!;
    const snapshot = readExactSourceSnapshot(join(this.root, source.path), source);
    const boundary: SourceBoundary = {
      boundaryId,
      sourceId: source.id,
      sha256: sha256(snapshot.bytes),
      size: snapshot.bytes.byteLength,
      recordCount: snapshot.records.length,
    };
    this.sourceIntervals.append("SourceBoundaryCaptured", { ...boundary });
    this.capturedBoundaries.set(boundaryId, { evidence: boundary, snapshot });
    return boundary;
  }

  sealSource(sourceId: string): ClosedSource {
    if (this.closedSources.has(sourceId)) throw new Error(`evidence source already sealed: ${sourceId}`);
    const source = this.sourceSpecs.get(sourceId);
    if (!source) throw new Error(`unknown evidence source: ${sourceId}`);
    const snapshot = readExactSourceSnapshot(join(this.root, source.path), source);
    if (!source.allowEmpty && snapshot.records.length === 0) throw new Error(`evidence source is empty: ${sourceId}`);
    const closed: ClosedSource = {
      sourceId,
      relativePath: source.path,
      format: source.format,
      sha256: sha256(snapshot.bytes),
      size: snapshot.bytes.byteLength,
      recordCount: snapshot.records.length,
    };
    this.sourceIntervals.append("SourceClosed", { ...closed });
    this.closedSources.set(sourceId, { evidence: closed, snapshot });
    return closed;
  }

  finalize(): void {
    if (this.state !== "PostHealProven") {
      throw new Error(`cannot finalize evidence from scenario state ${this.state}`);
    }
    if (
      sha256(templateBytes(this.template)) !== this.templateDigest ||
      fileSha256(join(this.root, "expected-evidence.json")) !== this.templateDigest
    ) {
      throw new Error("evidence template changed after construction");
    }
    for (const source of this.template.sources) {
      const closed = this.closedSources.get(source.id);
      if (!closed) throw new Error(`unsealed evidence source: ${source.id}`);
      let current: ExactSourceSnapshot;
      try {
        current = readExactSourceSnapshot(join(this.root, source.path), source);
      } catch (error) {
        throw new Error(`evidence source changed after closure: ${source.id}: ${(error as Error).message}`);
      }
      if (
        !sameMetadata(current.metadata, closed.snapshot.metadata) ||
        sha256(current.bytes) !== closed.evidence.sha256 ||
        current.records.length !== closed.evidence.recordCount
      ) {
        throw new Error(`evidence source changed after closure: ${source.id}`);
      }
    }
    for (const boundarySpec of this.template.boundaries ?? []) {
      const boundary = this.capturedBoundaries.get(boundarySpec.id);
      if (!boundary) throw new Error(`uncaptured evidence boundary: ${boundarySpec.id}`);
      const closed = this.closedSources.get(boundary.evidence.sourceId)!;
      if (
        closed.snapshot.bytes.byteLength < boundary.evidence.size ||
        sha256(closed.snapshot.bytes.subarray(0, boundary.evidence.size)) !== boundary.evidence.sha256
      ) {
        throw new Error(`evidence source prefix changed after boundary ${boundary.evidence.boundaryId}`);
      }
    }

    const recordsBySource = new Map(
      this.template.sources.map((source) => [source.id, this.closedSources.get(source.id)!.snapshot.records]),
    );
    const resolvedBindings = new Map<string, unknown>();
    for (const resolver of this.template.bindings) {
      const records = recordsBySource.get(resolver.sourceId)!;
      const matches = records.filter((record) => matchesPredicate(record, resolver.predicate, resolvedBindings));
      if (matches.length !== 1) {
        throw new Error(`binding resolver ${resolver.id} matched ${matches.length} records, expected 1`);
      }
      const value = getPath(matches[0], resolver.selectPath);
      if (value === undefined) throw new Error(`binding resolver ${resolver.id} selected no value at ${resolver.selectPath}`);
      this.bindings.append("BindingResolved", {
        bindingId: resolver.id,
        sourceId: resolver.sourceId,
        selectPath: resolver.selectPath,
        value,
        valueDigest: sha256(canonicalJson(value)),
      });
      resolvedBindings.set(resolver.id, value);
    }

    const matchedByAssertion = new Map<string, number>();
    const recordsMatchedByAssertion = new Map<string, AssertionRecordMatch[]>();
    const matchedCheckers = new Set<string>();
    for (const source of this.template.sources) {
      const records = recordsBySource.get(source.id)!;
      const sourceAssertions = this.template.assertions.filter(
        (assertion) => assertion.sourceId === source.id && assertion.boundaryId === undefined,
      );
      records.forEach((record, index) => {
        const matches = sourceAssertions.filter((assertion) => matchesPredicate(record, assertion.predicate, resolvedBindings));
        if (matches.length === 0) {
          throw new Error(`unclassified evidence record ${source.id}#${index + 1}: ${canonicalJson(record)}`);
        }
        if (matches.length > 1 && !matches.every((assertion) => assertion.reusable === true)) {
          throw new Error(`multiply classified evidence record ${source.id}#${index + 1}: ${matches.map((match) => match.id).join(", ")}`);
        }
        for (const assertion of matches) {
          matchedByAssertion.set(assertion.id, (matchedByAssertion.get(assertion.id) ?? 0) + 1);
          const assertionMatches = recordsMatchedByAssertion.get(assertion.id) ?? [];
          assertionMatches.push({ sourceId: source.id, ordinal: index + 1, record });
          recordsMatchedByAssertion.set(assertion.id, assertionMatches);
          if (assertion.checkerId) matchedCheckers.add(assertion.checkerId);
          this.assertions.append("RecordConsumed", {
            assertionId: assertion.id,
            checkerId: assertion.checkerId ?? "CLASSIFY",
            sourceId: source.id,
            recordOrdinal: index + 1,
            recordDigest: sha256(canonicalJson(record)),
          });
        }
      });
    }

    for (const assertion of this.template.assertions.filter((candidate) => candidate.boundaryId !== undefined)) {
      const boundary = this.capturedBoundaries.get(assertion.boundaryId!)!;
      const records = boundary.snapshot.records;
      records.forEach((record, index) => {
        if (!matchesPredicate(record, assertion.predicate, resolvedBindings)) return;
        matchedByAssertion.set(assertion.id, (matchedByAssertion.get(assertion.id) ?? 0) + 1);
        const assertionMatches = recordsMatchedByAssertion.get(assertion.id) ?? [];
        assertionMatches.push({ sourceId: assertion.sourceId, ordinal: index + 1, record });
        recordsMatchedByAssertion.set(assertion.id, assertionMatches);
        if (assertion.checkerId) matchedCheckers.add(assertion.checkerId);
        this.assertions.append("BoundaryRecordConsumed", {
          assertionId: assertion.id,
          checkerId: assertion.checkerId ?? "CLASSIFY",
          sourceId: assertion.sourceId,
          boundaryId: assertion.boundaryId,
          recordOrdinal: index + 1,
          recordDigest: sha256(canonicalJson(record)),
        });
      });
    }

    for (const assertion of this.template.assertions) {
      const count = matchedByAssertion.get(assertion.id) ?? 0;
      const range = bounds(assertion);
      if (count < range.min || count > range.max) {
        throw new Error(`assertion ${assertion.id} matched ${count}, expected ${range.min}..${range.max}`);
      }
    }
    for (const ordering of this.template.orderings ?? []) {
      const beforeMatches = recordsMatchedByAssertion.get(ordering.beforeAssertionId) ?? [];
      const afterMatches = recordsMatchedByAssertion.get(ordering.afterAssertionId) ?? [];
      if (beforeMatches.length !== 1 || afterMatches.length !== 1) {
        throw new Error(
          `ordering ${ordering.id} requires one record per assertion, got ${beforeMatches.length} and ${afterMatches.length}`,
        );
      }
      const before = beforeMatches[0]!;
      const after = afterMatches[0]!;
      const crossSource = before.sourceId !== after.sourceId;
      const sameSourceOrdered = !crossSource && before.ordinal < after.ordinal;
      let authorityMatch: AssertionRecordMatch | undefined;
      if (crossSource && ordering.authority) {
        if (ordering.authority.sourceId === before.sourceId || ordering.authority.sourceId === after.sourceId) {
          throw new Error(`ordering ${ordering.id} authority must be a distinct ordering journal`);
        }
        const authorityRecords = recordsBySource.get(ordering.authority.sourceId)!;
        const matches = authorityRecords
          .map((record, index) => ({ sourceId: ordering.authority!.sourceId, ordinal: index + 1, record }))
          .filter(({ record }) => matchesPredicate(record, ordering.authority!.predicate, resolvedBindings));
        if (matches.length !== 1) {
          throw new Error(`ordering ${ordering.id} authority matched ${matches.length} records, expected 1`);
        }
        const candidate = matches[0]!;
        const expectedBefore = {
          sourceId: before.sourceId,
          ordinal: before.ordinal,
          digest: sha256(canonicalJson(before.record)),
        };
        const expectedAfter = {
          sourceId: after.sourceId,
          ordinal: after.ordinal,
          digest: sha256(canonicalJson(after.record)),
        };
        if (!equals(getPath(candidate.record, "before"), expectedBefore) || !equals(getPath(candidate.record, "after"), expectedAfter)) {
          throw new Error(`ordering ${ordering.id} authority does not bind the asserted record positions and digests`);
        }
        authorityMatch = candidate;
      }
      if (!sameSourceOrdered && !authorityMatch) {
        throw new Error(
          `ordering ${ordering.id} was not proven: ${before.sourceId}#${before.ordinal} !< ${after.sourceId}#${after.ordinal}; ` +
            "cross-source order requires an authoritative causal record",
        );
      }
      if (ordering.checkerId) matchedCheckers.add(ordering.checkerId);
      this.assertions.append("OrderingProven", {
        orderingId: ordering.id,
        checkerId: ordering.checkerId ?? "ORDER",
        beforeAssertionId: ordering.beforeAssertionId,
        beforeSourceId: before.sourceId,
        beforeOrdinal: before.ordinal,
        beforeDigest: sha256(canonicalJson(before.record)),
        afterAssertionId: ordering.afterAssertionId,
        afterSourceId: after.sourceId,
        afterOrdinal: after.ordinal,
        afterDigest: sha256(canonicalJson(after.record)),
        authoritySourceId: authorityMatch?.sourceId,
        authorityOrdinal: authorityMatch?.ordinal,
        authorityDigest: authorityMatch === undefined ? undefined : sha256(canonicalJson(authorityMatch.record)),
      });
    }
    for (const checkerId of this.template.requiredCheckerIds) {
      if (!matchedCheckers.has(checkerId)) throw new Error(`required checker has no consumed record: ${checkerId}`);
    }

    const artifactResults: JsonRecord[] = [];
    for (const artifact of this.template.artifacts ?? []) {
      const records = recordsBySource.get(artifact.sourceId)!;
      const matches = records.filter((record) => matchesPredicate(record, artifact.predicate, resolvedBindings));
      if (matches.length !== 1) throw new Error(`artifact resolver ${artifact.id} matched ${matches.length}, expected 1`);
      const relativePath = getPath(matches[0], artifact.pathField);
      const expectedDigest = getPath(matches[0], artifact.digestField);
      const expectedSize = getPath(matches[0], artifact.sizeField);
      if (typeof relativePath !== "string" || typeof expectedDigest !== "string" || typeof expectedSize !== "number") {
        throw new Error(`artifact resolver ${artifact.id} selected invalid metadata`);
      }
      const normalized = normalize(relativePath);
      const path = resolve(this.root, normalized);
      const relativeFromRoot = relative(resolve(this.root), path);
      if (relativeFromRoot.startsWith("..") || relativeFromRoot.startsWith("/")) {
        throw new Error(`artifact resolver ${artifact.id} escaped specimen root`);
      }
      if (!existsSync(path) || fileSha256(path) !== expectedDigest || statSync(path).size !== expectedSize) {
        throw new Error(`artifact ${artifact.id} does not match sealed metadata`);
      }
      artifactResults.push({ id: artifact.id, path: normalized, sha256: expectedDigest, size: expectedSize });
    }

    this.bindings.close();
    this.assertions.close();
    this.sourceIntervals.close();
    const scenarioPrefix = this.scenario.records();
    const preparedPath = join(this.root, "specimen-manifest.prepared.json");
    const preparedManifest = {
      evidenceScope: "local-posix-c03-only" as const,
      templateDigest: this.templateDigest,
      sourceIntervals: [...this.closedSources.values()].map(({ evidence }) => evidence),
      sourceBoundaries: [...this.capturedBoundaries.values()].map(({ evidence }) => evidence),
      bindingRoot: fileSha256(this.bindings.path),
      assertionRoot: fileSha256(this.assertions.path),
      scenarioPrefixRoot: sha256(canonicalJson(scenarioPrefix)),
      scenarioPrefixSeq: (scenarioPrefix.at(-1) as JournalRecord | undefined)?.seq ?? 0,
      checkers: [...matchedCheckers].sort(),
      artifacts: artifactResults,
    };
    writeDurableJson(preparedPath, preparedManifest);
    const preparedDigest = fileSha256(preparedPath);

    const coverage = new Map<string, { category: string; id: string }>();
    const claim = (path: string, category: string, id: string): void => {
      const normalized = normalize(path);
      const existing = coverage.get(normalized);
      if (existing) throw new Error(`specimen file ${normalized} is claimed by both ${existing.id} and ${id}`);
      coverage.set(normalized, { category, id });
    };
    for (const source of this.template.sources) claim(source.path, "source", source.id);
    for (const artifact of artifactResults) claim(artifact.path as string, "artifact", artifact.id as string);
    for (const retained of this.template.retainedFiles ?? []) {
      const path = join(this.root, retained.path);
      if (existsSync(path)) claim(retained.path, "retained", retained.id);
      else if (retained.required !== false) throw new Error(`required retained file is missing: ${retained.id}`);
    }
    for (const path of [
      "expected-evidence.json",
      "scenario-states.jsonl",
      "failure-events.jsonl",
      "source-intervals.jsonl",
      "evidence-bindings.jsonl",
      "assertion-consumption.jsonl",
      "specimen-manifest.prepared.json",
    ]) {
      claim(path, "evidence-internal", path);
    }

    const files = listFiles(this.root).filter((path) => path !== "specimen-manifest.json");
    const unaccounted = files.filter((path) => !coverage.has(path));
    if (unaccounted.length > 0) throw new Error(`unaccounted specimen files: ${unaccounted.join(", ")}`);
    const missing = [...coverage.keys()].filter((path) => !files.includes(path));
    if (missing.length > 0) throw new Error(`accounted specimen files are missing: ${missing.join(", ")}`);

    this.failure.close();
    this.transition("SpecimenFinalized", { preparedDigest });
    this.transition("Passed", { preparedDigest });
    this.scenario.close();
    const fileCoverage = files.map((path) => {
      const owner = coverage.get(path)!;
      const absolute = join(this.root, path);
      return { path, ...owner, sha256: fileSha256(absolute), size: statSync(absolute).size };
    });
    const finalScenario = this.scenario.records();
    writeDurableJson(join(this.root, "specimen-manifest.json"), {
      ...preparedManifest,
      preparedDigest,
      scenarioRoot: sha256(canonicalJson(finalScenario)),
      scenarioClosedSeq: (finalScenario.at(-1) as JournalRecord | undefined)?.seq ?? 0,
      terminalState: this.state,
      fileCoverage,
    });
  }

  finalizeFailure(error: unknown, degraded: boolean, details: JsonRecord): void {
    if (this.state !== "FailureHealProven" && this.state !== "QuarantineProven") {
      throw new Error(`cannot finalize failure from scenario state ${this.state}`);
    }
    if (
      sha256(templateBytes(this.template)) !== this.templateDigest ||
      fileSha256(join(this.root, "expected-evidence.json")) !== this.templateDigest
    ) {
      throw new Error("evidence template changed after construction");
    }
    this.failure.append("FailureSummary", {
      error: error instanceof Error ? { name: error.name, message: error.message, stack: error.stack } : String(error),
      lastState: this.state,
      details,
    });
    this.failure.close();
    const prepared = {
      templateDigest: this.templateDigest,
      failureRoot: fileSha256(this.failure.path),
      availableSourceIntervals: [...this.closedSources.values()].map(({ evidence }) => evidence),
      degraded,
      details,
    };
    const preparedPath = join(this.root, "failure-specimen-prepared.json");
    writeDurableJson(preparedPath, prepared);
    const preparedDigest = fileSha256(preparedPath);
    this.transition(degraded ? "FailureSpecimenDegraded" : "FailureSpecimenFinalized", { preparedDigest });
    this.transition("Failed", { preparedDigest });
    this.scenario.close();
    this.sourceIntervals.close();
    const finalScenario = DurableJournal.read(this.scenario.path);
    writeDurableJson(join(this.root, degraded ? "failure-specimen-degraded.json" : "failure-specimen.json"), {
      ...prepared,
      preparedDigest,
      scenarioRoot: sha256(canonicalJson(finalScenario)),
      sourceIntervalRoot: fileSha256(this.sourceIntervals.path),
      terminalState: this.state,
    });
  }

  close(): void {
    this.actions.close();
    this.failure.close();
    this.sourceIntervals.close();
    this.bindings.close();
    this.assertions.close();
    this.scenario.close();
  }

  specimenManifest(): unknown {
    return JSON.parse(readFileSync(join(this.root, "specimen-manifest.json"), "utf8"));
  }

  private validateTemplate(template: EvidenceTemplateSpec): void {
    const unique = (values: string[], label: string): void => {
      const duplicate = values.find((value, index) => values.indexOf(value) !== index);
      if (duplicate) throw new Error(`duplicate ${label}: ${duplicate}`);
    };
    unique(template.sources.map((source) => source.id), "source ID");
    unique((template.boundaries ?? []).map((boundary) => boundary.id), "boundary ID");
    unique(template.bindings.map((binding) => binding.id), "binding ID");
    unique(template.assertions.map((assertion) => assertion.id), "assertion ID");
    unique((template.orderings ?? []).map((ordering) => ordering.id), "ordering ID");
    unique(template.requiredCheckerIds, "checker ID");
    unique((template.artifacts ?? []).map((artifact) => artifact.id), "artifact ID");
    unique((template.retainedFiles ?? []).map((retained) => retained.id), "retained file ID");
    unique((template.retainedFiles ?? []).map((retained) => retained.path), "retained file path");

    const sourceIds = new Set(template.sources.map((source) => source.id));
    for (const source of template.sources) {
      if (source.path.startsWith("/") || normalize(source.path).startsWith("..")) {
        throw new Error(`evidence source escapes specimen root: ${source.id}`);
      }
    }
    for (const retained of template.retainedFiles ?? []) {
      if (retained.path.startsWith("/") || normalize(retained.path).startsWith("..")) {
        throw new Error(`retained file escapes specimen root: ${retained.id}`);
      }
    }
    const boundaryById = new Map((template.boundaries ?? []).map((boundary) => [boundary.id, boundary]));
    for (const boundary of template.boundaries ?? []) {
      if (!sourceIds.has(boundary.sourceId)) throw new Error(`boundary ${boundary.id} uses unknown source ${boundary.sourceId}`);
    }
    for (const binding of template.bindings) {
      if (!sourceIds.has(binding.sourceId)) throw new Error(`binding ${binding.id} uses unknown source ${binding.sourceId}`);
    }
    for (const assertion of template.assertions) {
      if (!sourceIds.has(assertion.sourceId)) throw new Error(`assertion ${assertion.id} uses unknown source ${assertion.sourceId}`);
      if (assertion.boundaryId && boundaryById.get(assertion.boundaryId)?.sourceId !== assertion.sourceId) {
        throw new Error(`assertion ${assertion.id} uses an unknown or different-source boundary ${assertion.boundaryId}`);
      }
      const range = bounds(assertion);
      if (range.min < 0 || range.max < range.min) throw new Error(`invalid assertion cardinality: ${assertion.id}`);
    }
    const assertionIds = new Set(template.assertions.map((assertion) => assertion.id));
    for (const ordering of template.orderings ?? []) {
      if (!assertionIds.has(ordering.beforeAssertionId) || !assertionIds.has(ordering.afterAssertionId)) {
        throw new Error(`ordering ${ordering.id} references an unknown assertion`);
      }
      if (ordering.beforeAssertionId === ordering.afterAssertionId) {
        throw new Error(`ordering ${ordering.id} must reference two different assertions`);
      }
      if (ordering.authority) {
        const authoritySource = template.sources.find((source) => source.id === ordering.authority!.sourceId);
        if (!authoritySource) throw new Error(`ordering ${ordering.id} uses unknown authority source ${ordering.authority.sourceId}`);
        if (authoritySource.format !== "jsonl") {
          throw new Error(`ordering ${ordering.id} authority source must be a durable JSONL journal`);
        }
      }
    }
    for (const artifact of template.artifacts ?? []) {
      if (!sourceIds.has(artifact.sourceId)) throw new Error(`artifact ${artifact.id} uses unknown source ${artifact.sourceId}`);
    }
    for (const checkerId of template.requiredCheckerIds) {
      const hasAssertion = template.assertions.some((assertion) => assertion.checkerId === checkerId);
      const hasOrdering = (template.orderings ?? []).some((ordering) => ordering.checkerId === checkerId);
      if (!hasAssertion && !hasOrdering) {
        throw new Error(`required checker has no compiled assertion or ordering: ${checkerId}`);
      }
    }
  }
}
