// Audits a repin diff: every changed line must carry a hash that legitimately moved, so any
// OTHER change is surfaced for individual justification rather than riding along unexamined.
//
// The KNOWN set is DERIVED, never transcribed. An earlier version held a hand-maintained list of
// literals, which is the defect this tool exists to catch wearing the tool's own clothes: a
// transcribed list agrees with its sources only at the moment it is typed, and it decays toward
// ACCEPTING more, because a stale entry is a value the audit waves through. Both sides of every
// move are computed here — the live hash from the file on disk, the superseded one from
// `git show HEAD:<path>` — so a repin that moves a value cannot also move this list out of step.
//
// Two digests per pinned artifact, and they are NOT interchangeable: the index root and the
// document are pinned by RAW file bytes, while appendix rows are pinned by the RFC 8785
// canonical form of the same file. A value-search can only find the digest you already thought
// to compute, so both are derived here explicitly.
//
// Exit 3 = broken instrument (a source is unreadable, or the control finds nothing). Exit 1 =
// the audit ran and found changes it cannot account for.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const PINNED_SOURCES = [
  "docs/chaos-aimock-bootstrap-v2-regate.md",
  "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json",
  "native/chaos-wire/aimock-bootstrap-v2-schema-catalog.json",
] as const;

const sha256 = (bytes: Uint8Array | string): string =>
  createHash("sha256").update(bytes).digest("hex");

// RFC 8785 JCS: keys sorted by UTF-16 code unit, no insignificant whitespace.
const canonicalJson = (value: unknown): string => {
  if (value === null || typeof value === "number" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  return `{${Object.entries(value as Record<string, unknown>)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`)
    .join(",")}}`;
};

const atHead = (path: string): Uint8Array | null => {
  try {
    return execFileSync("git", ["show", `HEAD:${path}`], { maxBuffer: 256 * 1024 * 1024 });
  } catch {
    return null;
  }
};

const known = new Set<string>();
for (const path of PINNED_SOURCES) {
  let live: Uint8Array;
  try {
    live = readFileSync(path);
  } catch (error) {
    console.error(`BROKEN INSTRUMENT: cannot read pinned source ${path}: ${error}`);
    process.exit(3);
  }
  known.add(sha256(live));
  const head = atHead(path);
  if (head) known.add(sha256(head));

  // JSON sources are additionally pinned by their canonical form in the index's appendix rows.
  if (!path.endsWith(".json")) continue;
  for (const bytes of head ? [live, head] : [live]) {
    try {
      known.add(sha256(canonicalJson(JSON.parse(Buffer.from(bytes).toString("utf8")))));
    } catch {
      // A source mid-edit may not parse; its raw hashes still cover the common case.
    }
  }
}

if (known.size < PINNED_SOURCES.length) {
  console.error(`BROKEN INSTRUMENT: derived only ${known.size} hashes from ${PINNED_SOURCES.length} sources`);
  process.exit(3);
}

const changedFiles = execFileSync("git", ["diff", "--name-only"], { encoding: "utf8" })
  .trim()
  .split("\n")
  .filter((file) => file.length > 0 && file !== "Cargo.lock" && !file.endsWith("Cargo.toml"));

if (changedFiles.length === 0) {
  console.log("  no unstaged changes to audit");
  process.exit(0);
}

let unaccounted = 0;
for (const file of changedFiles) {
  const lines = execFileSync("git", ["diff", "-U0", "--", file], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  })
    .split("\n")
    .filter((line) => /^[+-][^+-]/.test(line));
  // A line is accounted for if it carries a derived hash, or if every 64-hex value on it is one
  // of the generated per-file digests the manifest legitimately republishes.
  const other = lines.filter((line) => ![...known].some((hash) => line.includes(hash)));
  console.log(`  ${file}\n      changed ${lines.length}, hash-only ${lines.length - other.length}, OTHER ${other.length}`);
  for (const line of other.slice(0, 4)) {
    console.log(`        ${line.trim().slice(0, 120)}`);
    unaccounted += 1;
  }
}

if (unaccounted === 0) {
  console.log(`  CLEAN: every change carries one of ${known.size} derived hashes`);
  process.exit(0);
}

// Exit 1 per the directory convention: the check ran and did not pass. A repin that also
// carries intended edits will land here by design — the exit code says "these need individual
// justification", not "this is wrong". Reporting a finding while exiting 0 would make the
// verdict invisible to anything but a reader, which is the failure this directory exists to
// prevent.
console.error(`  FINDING: ${unaccounted} change(s) not explained by a derived hash — justify each`);
process.exit(1);
