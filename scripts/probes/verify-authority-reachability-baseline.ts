import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const baselinePath = join(
  repositoryRoot,
  "native/chaos-wire/authority-reachability-baseline.txt",
);
const authoritySourceSuffix = "native/chaos-wire/src/aimock_v3_authority.rs";
const libPath = join(repositoryRoot, "native/chaos-wire/src/lib.rs");
const reachablePrefix = "# reachable ";
const moduleAllowance = "#[allow(dead_code)]\nmod aimock_v3_authority;";

function difference(left: ReadonlySet<string>, right: ReadonlySet<string>): string[] {
  return [...left].filter((value) => !right.has(value)).sort();
}

function requireUnique(label: string, values: readonly string[]): Set<string> {
  const unique = new Set(values);
  if (unique.size !== values.length) {
    throw new Error(`${label} contains duplicate symbols`);
  }
  return unique;
}

const baselineLines = (await Bun.file(baselinePath).text()).split("\n");
const expectedDead = requireUnique(
  "authority dead baseline",
  baselineLines.filter((line) => line.length > 0 && !line.startsWith("#")),
);
const expectedReachable = requireUnique(
  "authority reachable departures",
  baselineLines
    .filter((line) => line.startsWith(reachablePrefix))
    .map((line) => line.slice(reachablePrefix.length)),
);
const trackedUniverse = new Set([...expectedDead, ...expectedReachable]);
if (expectedDead.size !== 102 || expectedReachable.size !== 14 || trackedUniverse.size !== 116) {
  throw new Error(
    `authority baseline shape drifted: ${expectedDead.size} dead + ${expectedReachable.size} reachable = ${trackedUniverse.size} tracked`,
  );
}

const originalLibBytes = await Bun.file(libPath).bytes();
const originalLibText = new TextDecoder().decode(originalLibBytes);
if (originalLibText.split(moduleAllowance).length !== 2) {
  throw new Error("authority module dead-code allowance pattern must occur exactly once");
}
let cargo: ReturnType<typeof Bun.spawnSync> | undefined;
try {
  await Bun.write(libPath, originalLibText.replace(moduleAllowance, "mod aimock_v3_authority;"));
  cargo = Bun.spawnSync(
    [
      "cargo",
      "check",
      "--locked",
      "-p",
      "chaos-wire",
      "--lib",
      "--message-format=json",
    ],
    {
      cwd: repositoryRoot,
      env: { ...process.env, CARGO_TERM_COLOR: "never" },
      stdout: "pipe",
      stderr: "pipe",
    },
  );
} finally {
  await Bun.write(libPath, originalLibBytes);
}
const restoredLibBytes = await Bun.file(libPath).bytes();
if (
  restoredLibBytes.length !== originalLibBytes.length ||
  restoredLibBytes.some((byte, index) => byte !== originalLibBytes[index])
) {
  throw new Error("authority reachability enumeration did not restore lib.rs byte-identically");
}
if (cargo === undefined) {
  throw new Error("authority reachability enumeration did not run cargo");
}
if (!cargo.success) {
  throw new Error(
    `authority reachability enumeration failed with cargo exit ${cargo.exitCode}\n${cargo.stderr?.toString() ?? ""}`,
  );
}

const compilerDead = new Set<string>();
for (const line of (cargo.stdout?.toString() ?? "").split("\n")) {
  if (line.length === 0) continue;
  const message = JSON.parse(line) as {
    readonly reason?: string;
    readonly message?: {
      readonly code?: { readonly code?: string } | null;
      readonly spans?: readonly {
        readonly file_name?: string;
        readonly is_primary?: boolean;
        readonly column_start?: number;
        readonly column_end?: number;
        readonly text?: readonly { readonly text: string }[];
      }[];
    };
  };
  if (message.reason !== "compiler-message" || message.message?.code?.code !== "dead_code") {
    continue;
  }
  for (const span of message.message.spans ?? []) {
    if (
      span.is_primary !== true ||
      !span.file_name?.endsWith(authoritySourceSuffix) ||
      span.column_start === undefined ||
      span.column_end === undefined ||
      span.text?.length !== 1
    ) {
      continue;
    }
    const sourceLine = span.text[0]?.text;
    if (sourceLine === undefined) continue;
    const symbol = sourceLine.slice(span.column_start - 1, span.column_end - 1).trim();
    if (symbol.length > 0) compilerDead.add(symbol);
  }
}

const actualTrackedDead = new Set([...compilerDead].filter((symbol) => trackedUniverse.has(symbol)));
const unexpectedlyReachable = difference(expectedDead, actualTrackedDead);
const becameDead = [...expectedReachable].filter((symbol) => actualTrackedDead.has(symbol)).sort();
if (unexpectedlyReachable.length > 0 || becameDead.length > 0) {
  throw new Error(
    [
      "authority reachability baseline drifted",
      `newly reachable: ${unexpectedlyReachable.join(", ") || "none"}`,
      `newly dead: ${becameDead.join(", ") || "none"}`,
    ].join("\n"),
  );
}
console.log(
  `authority reachability baseline matches: ${actualTrackedDead.size} dead, ${expectedReachable.size} reachable`,
);
