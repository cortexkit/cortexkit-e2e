import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const authorityDirectory = "native/chaos-wire/src/aimock_v3_authority";
const seals = new Set([
  "verified_runner_carrier_ref", "verified_admission_record_ref", "verified_pre_marker_authority",
  "verified_bounded_vectors", "verified_bootstrap_epoch", "verified_acceptance_artifacts", "projected_authority_anchors",
]);
function rustFiles(path: string): string[] {
  return readdirSync(path, { withFileTypes: true }).flatMap((entry) => entry.isDirectory() ? rustFiles(join(path, entry.name)) : entry.name.endsWith(".rs") ? [join(path, entry.name)] : []);
}

// The retained mutation matrices used one source buffer. Route that buffer to
// enumerated real files, with unambiguous separators that are never written to
// Rust source. Indentation restores the old lexical depth of extracted bodies;
// it does not change their tokens or construct a compiled replacement monolith.
export function authorityProbeSources(root: string): {
  bytes(): Promise<Uint8Array>;
  write(value: string | Uint8Array): Promise<void>;
} {
  const paths = [join(root, `${authorityDirectory}.rs`), ...rustFiles(join(root, authorityDirectory))].sort();
  const files = paths.map((path, index) => {
    const short = path.slice(join(root, authorityDirectory).length + 1, -3);
    const indent = path.includes("/tests/") || seals.has(short) ? "    " : "";
    return { path, indent, marker: `\n// authority-probe-source-${index}:${path.slice(root.length + 1)}\n` };
  });
  const encode = (text: string, indent: string): string => text.split("\n").map((line) => line ? indent + line : line).join("\n");
  const image = (): string => files.map((file) => file.marker + encode(readFileSync(file.path, "utf8"), file.indent)).join("");
  if (!image().includes("pub(super) struct VerifiedBootstrapEpoch {")) throw new Error("authority source positive control: real epoch declaration missing");
  return {
    async bytes() { return new TextEncoder().encode(image()); },
    async write(value) {
      const text = typeof value === "string" ? value : new TextDecoder().decode(value);
      const changes: { path: string; text: string }[] = [];
      for (let index = 0; index < files.length; index++) {
        const file = files[index];
        if (!file || text.split(file.marker).length !== 2) throw new Error("authority source routing marker missing or ambiguous");
        const start = text.indexOf(file.marker) + file.marker.length;
        const end = index + 1 < files.length ? text.indexOf(files[index + 1]?.marker ?? "<missing>", start) : text.length;
        if (end < start) throw new Error("authority source routing order changed");
        const body = text.slice(start, end).split("\n").map((line) => file.indent && line.startsWith(file.indent) ? line.slice(file.indent.length) : line).join("\n");
        if (body !== readFileSync(file.path, "utf8")) changes.push({ path: file.path, text: body });
      }
      for (const change of changes) writeFileSync(change.path, change.text);
    },
  };
}

// Multi-edit probes already identify a source per edit. Resolve former facade
// edits to the file containing the actual anchor; ambiguity is an instrument error.
export function authorityProbeEdit(root: string, pattern: string, replacement: string): { path: string; pattern: string; replacement: string } {
  const paths = [join(root, `${authorityDirectory}.rs`), ...rustFiles(join(root, authorityDirectory))];
  const candidates = paths.flatMap((path) => {
    const source = readFileSync(path, "utf8");
    if (source.split(pattern).length === 2) return [{ path, pattern, replacement }];
    const regex = pattern.trim().split(/\s+/).map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("\\s*");
    const matches = [...source.matchAll(new RegExp(regex, "g"))];
    return matches.length === 1 ? [{ path, pattern: matches[0]?.[0] ?? pattern, replacement }] : [];
  });
  if (candidates.length !== 1) throw new Error(`authority edit anchor has ${candidates.length} physical owners: ${pattern}`);
  const edit = candidates[0];
  if (!edit) throw new Error("authority edit resolution returned no owner");
  return edit;
}
