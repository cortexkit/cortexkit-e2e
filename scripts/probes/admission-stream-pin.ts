// Derived-set check for the admission-stream path pin.
//
// The pin was applied twice from a remembered set and undercounted BOTH times, in the same
// direction: rows carrying `sourceId:"chaos-admission-authority"` were found by reading the
// ones already in view. This check derives the set instead, so a future row joining the family
// fails here rather than silently joining unpinned.
//
// The invariant: every WIRE-FORMAT row that locates into the admission stream carries the
// ledgerFile pin, except for the named Position value-equality join below. `fileId` does not
// confer the pin -- fileId's binding runs file -> digest, so a pointer carrying a fileId claims
// "the file I mean has this identity" without constraining where a verifier goes to find a
// match. Identity fields (device, inode, uid, gid) are exactly what a substitute file on an
// influenced machine can arrange, so fileId is anti-substitution only when the path that
// produced the descriptor is itself pinned.
//
// Exit 3 means the instrument is broken (design file missing, positive control absent) and no
// verdict was reached. Exit 1 means the check ran and the invariant is violated.

import { readFileSync } from "node:fs";

const DESIGN = "docs/chaos-aimock-bootstrap-v2-regate.md";
const SOURCE_ID = 'sourceId:"chaos-admission-authority"';
const PIN = 'ledgerFile:"admission-authority.v2.jsonl"';
const PINNED_PATH = "/var/lib/cortexkit-chaos/admission-authority.v2.jsonl";

// The one site that mentions the stream in prose rather than locating into it. The pin belongs
// where a verifier RESOLVES a file, not everywhere the stream is discussed -- pinning discussion
// sites would put one contract in two places and let them drift.
const PROSE_EXCEPTION = /^The non-restarting AdmissionAuthority process/;

const WIRE_ROW_EXCEPTIONS: Readonly<Record<string, string>> = {
  AdmissionAuthorityPositionV2:
    "anchored to frozen chaos.active-campaign-marker/v1 positions by full value equality; its enclosing Head, Receipt, and Pointer carry the pin",
};

let text: string;
try {
  text = readFileSync(DESIGN, "utf8");
} catch (error) {
  console.error(`BROKEN INSTRUMENT: cannot read ${DESIGN}: ${error}`);
  process.exit(3);
}

const lines = text.split("\n");

// Positive control: the instrument must be able to find something known present. Without this a
// pattern that matches nothing reports a clean run.
const controlHits = lines.filter((line) => line.includes(SOURCE_ID)).length;
if (controlHits === 0) {
  console.error(
    `BROKEN INSTRUMENT: zero occurrences of ${SOURCE_ID}. Either the design moved or the ` +
      `pattern is wrong; a zero here is not evidence of compliance.`,
  );
  process.exit(3);
}
if (!text.includes(PINNED_PATH)) {
  console.error(`BROKEN INSTRUMENT: the pinned absolute path is absent from ${DESIGN}.`);
  process.exit(3);
}

const wireRowsMissingPin: string[] = [];
const prose: string[] = [];
const seenWireExceptions = new Set<string>();
let pinned = 0;

lines.forEach((line, index) => {
  if (!line.includes(SOURCE_ID)) return;
  const isWireRow = line.startsWith("|");
  if (!isWireRow) {
    prose.push(`L${index + 1}`);
    if (!PROSE_EXCEPTION.test(line.trim())) {
      wireRowsMissingPin.push(
        `L${index + 1}: unrecognised prose site -- classify it as a locator or add it to the ` +
          `named exception with a reason`,
      );
    }
    return;
  }
  const name = /^\| `([A-Za-z0-9]+)`/.exec(line)?.[1] ?? "(unnamed row)";
  const exceptionReason = WIRE_ROW_EXCEPTIONS[name];
  if (exceptionReason !== undefined) {
    seenWireExceptions.add(name);
    if (line.includes(PIN)) {
      wireRowsMissingPin.push(`L${index + 1}: named exception ${name} unexpectedly carries the pin (${exceptionReason})`);
    }
    return;
  }
  if (line.includes(PIN)) {
    pinned += 1;
    return;
  }
  wireRowsMissingPin.push(`L${index + 1}: ${name} locates into the stream without the pin`);
});

for (const [name, reason] of Object.entries(WIRE_ROW_EXCEPTIONS)) {
  if (!seenWireExceptions.has(name)) {
    wireRowsMissingPin.push(`named wire exception ${name} was not found (${reason})`);
  }
}

console.log(
  `admission-stream pin: ${pinned} wire rows pinned, ${seenWireExceptions.size} named wire exception(s), ${prose.length} prose site(s)`,
);

if (wireRowsMissingPin.length > 0) {
  console.error("admission-stream pin FAILED:");
  for (const failure of wireRowsMissingPin) console.error(`  ${failure}`);
  process.exit(1);
}
