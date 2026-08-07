import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as ts from "typescript";

// Two modes, because the seven rules are not all the same kind of thing.
//
// "campaign" runs all seven and answers a question about a FINISHED project:
// did the bootstrap-v2 contract-foundation campaign stay inside its declared
// scope? Rules 1, 2 and the lib.rs arm of rule 3 all compare the working tree
// against commits frozen when that campaign closed, so they report every commit
// made since as a violation. That is correct for their question and useless as a
// standing gate.
//
// "invariants" runs the subset that is permanently true of the shipped parser:
// its public API matches the pinned ABI, it has no unreachable code, it performs
// no I/O at runtime, the generators write only where they declare, and the
// capability rules are AST-based rather than text searches. Nothing else in the
// repository checks any of these, so this mode is what CI gates on.
//
// Rules 2 and 3-lib.rs look permanent because they pass today. They pass because
// nothing has touched Cargo.lock or the crate manifest since the campaign base
// (0 of the 64 commits since; 1 touched lib.rs), not because they hold in
// general -- appending a comment to Cargo.lock or adding an unrelated public
// function to lib.rs makes both fire.
type Mode = "campaign" | "invariants";

const SOURCE_BASELINE = "3cd333305918da3cffb5def7e10ea9756b589f72";
const CAMPAIGN_START = "f6b05ea135e3c3c2cecf6fd23c2ea74cf7419ab9";
const VERIFIER_PATH = "scripts/verify-chaos-aimock-bootstrap-v2-contract-foundation.ts";
const TS_RUNTIME_PATH = "src/chaos/aimock-bootstrap-v2-schema.ts";
const RUST_RUNTIME_PATH = "native/chaos-wire/src/aimock_bootstrap_v2.rs";
const RUST_LIB_PATH = "native/chaos-wire/src/lib.rs";
const CARGO_PATH = "native/chaos-wire/Cargo.toml";
const CARGO_LOCK_PATH = "Cargo.lock";

type Rule = 1 | 2 | 3 | 4 | 5 | 6 | 7;
type Failure = Readonly<{ rule: Rule; path: string; item: string; detail: string }>;
type Owner = "PreF0" | "F0" | "F1" | "F2";
type OwnedPath = Readonly<{ pattern: string; owner: Owner; count?: number }>;
type GitChange = Readonly<{ status: string; path: string }>;
type TsFunction = Readonly<{ id: string; name: string; node: ts.FunctionLikeDeclaration; exported: boolean }>;
type TsAnalysis = Readonly<{
  sourceFile: ts.SourceFile;
  checker: ts.TypeChecker;
  functions: readonly TsFunction[];
  functionBySymbol: ReadonlyMap<ts.Symbol, TsFunction>;
  edges: ReadonlyMap<string, ReadonlySet<string>>;
  unresolvedCalls: readonly Readonly<{ line: number; item: string }> [];
}>;
type RustFunction = Readonly<{ name: string; public: boolean }>;
type RustCall = Readonly<{ caller: string; kind: "path" | "method" | "macro" | "reference"; parts: readonly string[] }>;
type RustAnalysis = Readonly<{
  publicItems: readonly string[];
  publicUses: readonly string[];
  functions: readonly RustFunction[];
  calls: readonly RustCall[];
}>;

function failure(rule: Rule, path: string, item: string, detail: string): Failure {
  return { rule, path, item, detail };
}

function command(root: string, args: readonly string[]): string {
  return execFileSync("git", [...args], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

function commandBytes(root: string, args: readonly string[]): Buffer {
  return execFileSync("git", [...args], { cwd: root, encoding: "buffer", stdio: ["ignore", "pipe", "pipe"] });
}

function normalizeRepositoryPath(path: string): string {
  return path.replaceAll("\\", "/").replace(/^\.\//, "");
}

function rootFromArguments(): string {
  const rootFlag = process.argv.indexOf("--root");
  if (rootFlag >= 0) {
    const value = process.argv[rootFlag + 1];
    if (!value) throw new Error("--root requires a repository path");
    return resolve(value);
  }
  return resolve(dirname(fileURLToPath(import.meta.url)), "..");
}

function sourcePath(root: string, path: string): string {
  return resolve(root, path);
}

function gitFile(root: string, revision: string, path: string): Buffer {
  return commandBytes(root, ["show", `${revision}:${path}`]);
}

function diffChanges(root: string, base: string, candidate: string): readonly GitChange[] {
  const fields = commandBytes(root, ["diff", "--name-status", "-z", "--no-renames", base, candidate])
    .toString("utf8")
    .split("\0");
  const changes: GitChange[] = [];
  for (let index = 0; index + 1 < fields.length; index += 2) {
    const status = fields[index];
    const path = fields[index + 1];
    if (!status || !path) continue;
    changes.push({ status, path: normalizeRepositoryPath(path) });
  }
  return changes;
}

function treeModes(root: string, revision: string): ReadonlyMap<string, string> {
  const fields = commandBytes(root, ["ls-tree", "-r", "-z", revision]).toString("utf8").split("\0");
  const modes = new Map<string, string>();
  for (const field of fields) {
    if (!field) continue;
    const tab = field.indexOf("\t");
    if (tab < 0) throw new Error(`could not parse git tree record ${JSON.stringify(field)}`);
    const metadata = field.slice(0, tab).split(" ");
    const path = normalizeRepositoryPath(field.slice(tab + 1));
    const mode = metadata[0];
    if (!mode) throw new Error(`missing mode for ${path}`);
    modes.set(path, mode);
  }
  return modes;
}

function markdownSection(markdown: string, heading: string, nextHeadingPrefix: string): readonly string[] {
  const lines = markdown.split("\n");
  const start = lines.findIndex((line) => line.trim() === heading);
  if (start < 0) throw new Error(`missing required heading ${heading}`);
  const result: string[] = [];
  for (let index = start + 1; index < lines.length; index += 1) {
    const line = lines[index]!;
    if (line.startsWith(nextHeadingPrefix)) break;
    result.push(line);
  }
  return result;
}

function markdownPaths(lines: readonly string[]): readonly OwnedPath[] {
  const paths: OwnedPath[] = [];
  for (const line of lines) {
    const match = /^\s*-\s+`([^`]+)`(?:\s+\((\d+) paths\))?(?:\s+\([^)]*\))?\s*$/.exec(line);
    if (!match) continue;
    const pattern = match[1];
    if (!pattern) throw new Error(`empty markdown path in ${line}`);
    const count = match[2] === undefined ? undefined : Number(match[2]);
    if (count !== undefined && (!Number.isSafeInteger(count) || count <= 0)) throw new Error(`invalid markdown path count ${line}`);
    paths.push({ pattern, owner: "F2", count });
  }
  if (paths.length === 0) throw new Error("required markdown path list is empty");
  return paths;
}

function ownedDraftPaths(markdown: string, owner: Owner): readonly OwnedPath[] {
  const heading = `#### ${owner} owned paths`;
  const rows = markdownPaths(markdownSection(markdown, heading, "#### "));
  return rows.map((row) => ({ ...row, owner }));
}

function preF0Paths(markdown: string): readonly string[] {
  const rows = markdownPaths(markdownSection(markdown, "## Unchanged: the seven pre-F0 rows", "## "));
  const exact = rows.map((row) => row.pattern);
  if (exact.length !== 7 || exact.some((path) => path.endsWith("/**"))) {
    throw new Error("the amendment did not provide exactly seven concrete pre-F0 paths");
  }
  return exact;
}

function amendmentPaths(markdown: string): readonly OwnedPath[] {
  const rows = markdownPaths(markdownSection(markdown, "## Amended additions", "## Verification"));
  return rows.map((row) => ({ ...row, owner: "F2" }));
}

function matchesOwnedPath(path: string, owned: OwnedPath): boolean {
  if (!owned.pattern.endsWith("/**")) return path === owned.pattern;
  return path.startsWith(owned.pattern.slice(0, -2));
}

function checkInventory(root: string, candidate: string): readonly Failure[] {
  const draftPath = ".cortexkit/alfonso/drafts/2026-07-22-bootstrap-v2-contract-foundation.md";
  const amendmentPath = "docs/chaos-aimock-bootstrap-v2-ownership-amendment.md";
  try {
    const draft = readFileSync(sourcePath(root, draftPath), "utf8");
    const amendment = readFileSync(sourcePath(root, amendmentPath), "utf8");
    const expectedPreF0 = preF0Paths(amendment);
    const observedPreF0 = diffChanges(root, SOURCE_BASELINE, CAMPAIGN_START).map((change) => change.path).sort();
    if (observedPreF0.length !== 7 || observedPreF0.join("\n") !== [...expectedPreF0].sort().join("\n")) {
      return [failure(1, amendmentPath, "pre-F0 inventory", "SourceBaseline..CampaignStart is not the seven paths stated by the amendment")];
    }

    const owned: OwnedPath[] = [
      ...expectedPreF0.map((pattern) => ({ pattern, owner: "PreF0" as const })),
      ...ownedDraftPaths(draft, "F0"),
      ...ownedDraftPaths(draft, "F1"),
      ...ownedDraftPaths(draft, "F2"),
      ...amendmentPaths(amendment),
    ];
    const changes = diffChanges(root, SOURCE_BASELINE, candidate);
    if (changes.length === 0) return [failure(1, ".", "candidate inventory", "SourceBaseline..C is empty and cannot be evaluated")];
    const modes = treeModes(root, candidate);
    const failures: Failure[] = [];
    for (const change of changes) {
      if (change.status.startsWith("D")) {
        failures.push(failure(1, change.path, "deletion", "deletions are forbidden"));
        continue;
      }
      const owners = owned.filter((entry) => matchesOwnedPath(change.path, entry));
      if (owners.length === 0) {
        failures.push(failure(1, change.path, "unauthorized path", "the path is absent from pre-F0, slice, and amendment ownership sources"));
        continue;
      }
      const mode = modes.get(change.path);
      if (mode !== "100644" && mode !== "100755") {
        failures.push(failure(1, change.path, `mode ${mode ?? "missing"}`, "candidate mode is outside the closed inventory mode vocabulary"));
      }
    }
    for (const entry of amendmentPaths(amendment)) {
      if (entry.count === undefined) continue;
      const count = changes.filter((change) => !change.status.startsWith("D") && matchesOwnedPath(change.path, entry)).length;
      if (count !== entry.count) {
        failures.push(failure(1, entry.pattern, `expected ${entry.count} paths, found ${count}`, "the amendment's bounded glob is not exact"));
      }
    }
    return failures;
  } catch (error) {
    return [failure(1, draftPath, "inventory evaluation", error instanceof Error ? error.message : String(error))];
  }
}

type TomlAssignment = Readonly<{ table: string; key: string; value: string; line: number }>;
type TomlAst = Readonly<{ tables: readonly Readonly<{ name: string; array: boolean; line: number }>[]; assignments: readonly TomlAssignment[] }>;

function stripTomlComment(line: string): string {
  let quote: '"' | "'" | null = null;
  let escaped = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index]!;
    if (quote === '"' && escaped) {
      escaped = false;
      continue;
    }
    if (quote === '"' && character === "\\") {
      escaped = true;
      continue;
    }
    if (character === '"' || character === "'") {
      quote = quote === character ? null : quote ?? character;
      continue;
    }
    if (character === "#" && quote === null) return line.slice(0, index);
  }
  return line;
}

function tomlBalance(value: string): number {
  let balance = 0;
  let quote: '"' | "'" | null = null;
  let escaped = false;
  for (const character of value) {
    if (quote === '"' && escaped) {
      escaped = false;
      continue;
    }
    if (quote === '"' && character === "\\") {
      escaped = true;
      continue;
    }
    if (character === '"' || character === "'") {
      quote = quote === character ? null : quote ?? character;
      continue;
    }
    if (quote !== null) continue;
    if (character === "[" || character === "{") balance += 1;
    if (character === "]" || character === "}") balance -= 1;
  }
  if (quote !== null) return 1;
  return balance;
}

function parseCargoTomlAst(source: string, path: string): TomlAst {
  const tables: Array<{ name: string; array: boolean; line: number }> = [];
  const assignments: TomlAssignment[] = [];
  let table = "";
  let valueContinuation = 0;
  const lines = source.split("\n");
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const line = stripTomlComment(lines[lineIndex]!).trim();
    if (!line) continue;
    if (valueContinuation > 0) {
      valueContinuation += tomlBalance(line);
      if (valueContinuation < 0) throw new Error(`${path}:${lineIndex + 1}: malformed TOML value`);
      continue;
    }
    const tableMatch = /^(\[\[|\[)\s*([A-Za-z0-9_.-]+)\s*(\]\]|\])$/.exec(line);
    if (tableMatch) {
      const opening = tableMatch[1];
      const closing = tableMatch[3];
      if ((opening === "[[") !== (closing === "]]")) throw new Error(`${path}:${lineIndex + 1}: malformed TOML table`);
      const name = tableMatch[2];
      if (!name) throw new Error(`${path}:${lineIndex + 1}: empty TOML table`);
      table = name;
      tables.push({ name, array: opening === "[[", line: lineIndex + 1 });
      continue;
    }
    const assignmentMatch = /^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(line);
    if (!assignmentMatch) throw new Error(`${path}:${lineIndex + 1}: unsupported or invalid TOML syntax`);
    const key = assignmentMatch[1];
    const value = assignmentMatch[2];
    if (!key || value === undefined) throw new Error(`${path}:${lineIndex + 1}: malformed TOML assignment`);
    assignments.push({ table, key, value, line: lineIndex + 1 });
    valueContinuation = tomlBalance(value);
    if (valueContinuation < 0) throw new Error(`${path}:${lineIndex + 1}: malformed TOML value`);
  }
  if (valueContinuation !== 0) throw new Error(`${path}: unterminated TOML value`);
  return { tables, assignments };
}

function tomlDeclarationCounts(ast: TomlAst): ReadonlyMap<string, number> {
  const declarations = new Map<string, number>();
  const add = (key: string): void => {
    declarations.set(key, (declarations.get(key) ?? 0) + 1);
  };
  for (const table of ast.tables) {
    const root = table.name.split(".")[0];
    if (["bin", "example", "bench", "features", "workspace", "package", "target"].includes(root ?? "")) {
      add(`table:${table.array ? "array:" : ""}${table.name}`);
    }
  }
  for (const assignment of ast.assignments) {
    if (assignment.table === "package" && (assignment.key === "build" || assignment.key === "build-script")) {
      add(`assignment:package.${assignment.key}`);
    }
  }
  return declarations;
}

function cargoDependencies(ast: TomlAst): ReadonlyMap<string, string> {
  const dependencies = new Map<string, string>();
  for (const assignment of ast.assignments) {
    const isDependencyTable = assignment.table === "dependencies" || assignment.table === "dev-dependencies" || assignment.table.endsWith(".dependencies");
    if (!isDependencyTable) continue;
    const packageMatch = /package\s*=\s*"([A-Za-z0-9_-]+)"/.exec(assignment.value);
    const versionMatch = /version\s*=\s*"=([^"\s]+)"/.exec(assignment.value) ?? /^"=([^"\s]+)"$/.exec(assignment.value);
    const packageName = packageMatch?.[1] ?? assignment.key;
    dependencies.set(packageName, versionMatch?.[1] ?? `non-exact:${assignment.value}`);
  }
  return dependencies;
}

function cargoLockPackages(root: string): ReadonlySet<string> {
  const metadata = JSON.parse(execFileSync("cargo", ["metadata", "--locked", "--format-version", "1", "--manifest-path", CARGO_PATH], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] })) as {
    packages?: readonly { name?: string; version?: string }[];
  };
  if (!Array.isArray(metadata.packages)) throw new Error("cargo metadata did not return a package list");
  return new Set(metadata.packages.flatMap((pkg) => (typeof pkg.name === "string" && typeof pkg.version === "string" ? [`${pkg.name}@${pkg.version}`] : [])));
}

function checkCargo(root: string, candidate: string): readonly Failure[] {
  try {
    const baseline = parseCargoTomlAst(gitFile(root, SOURCE_BASELINE, CARGO_PATH).toString("utf8"), `${SOURCE_BASELINE}:${CARGO_PATH}`);
    const current = parseCargoTomlAst(readFileSync(sourcePath(root, CARGO_PATH), "utf8"), CARGO_PATH);
    const baselineDeclarations = tomlDeclarationCounts(baseline);
    const currentDeclarations = tomlDeclarationCounts(current);
    const failures: Failure[] = [];
    for (const [declaration, count] of currentDeclarations) {
      const priorCount = baselineDeclarations.get(declaration) ?? 0;
      for (let occurrence = priorCount; occurrence < count; occurrence += 1) {
        failures.push(failure(2, CARGO_PATH, declaration, "new Cargo declaration is forbidden"));
      }
    }
    const baselineLock = gitFile(root, SOURCE_BASELINE, CARGO_LOCK_PATH);
    const currentLock = readFileSync(sourcePath(root, CARGO_LOCK_PATH));
    if (!baselineLock.equals(currentLock)) failures.push(failure(2, CARGO_LOCK_PATH, "byte hash changed", "Cargo.lock must remain byte-identical to SourceBaseline"));

    const beforeDependencies = cargoDependencies(baseline);
    const currentDependencies = cargoDependencies(current);
    const lockPackages = cargoLockPackages(root);
    for (const [name, version] of currentDependencies) {
      if (beforeDependencies.get(name) === version) continue;
      if (!lockPackages.has(`${name}@${version}`)) {
        failures.push(failure(2, CARGO_PATH, `${name}@${version}`, "dependency does not resolve to an exact unchanged Cargo.lock package"));
      }
    }
    return failures;
  } catch (error) {
    return [failure(2, CARGO_PATH, "Cargo AST evaluation", error instanceof Error ? error.message : String(error))];
  }
}

function isExported(node: ts.Node): boolean {
  return ts.canHaveModifiers(node) && Boolean(ts.getModifiers(node)?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword));
}

function directExportNames(sourceFile: ts.SourceFile): readonly string[] {
  const names: string[] = [];
  for (const statement of sourceFile.statements) {
    if (ts.isExportDeclaration(statement)) {
      names.push(statement.exportClause ? "re-export" : "export-star");
      continue;
    }
    if (!isExported(statement)) continue;
    if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement) || ts.isEnumDeclaration(statement)) && statement.name) {
      names.push(statement.name.text);
      continue;
    }
    if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name)) names.push(declaration.name.text);
        else names.push("destructured-export");
      }
      continue;
    }
    names.push("unnamed-export");
  }
  return names.sort();
}

function resolveAlias(checker: ts.TypeChecker, symbol: ts.Symbol | undefined): ts.Symbol | undefined {
  if (!symbol) return undefined;
  return symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
}

function functionSymbol(checker: ts.TypeChecker, node: ts.FunctionLikeDeclaration): ts.Symbol | undefined {
  if (node.name && ts.isIdentifier(node.name)) return resolveAlias(checker, checker.getSymbolAtLocation(node.name));
  const parent = node.parent;
  if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return resolveAlias(checker, checker.getSymbolAtLocation(parent.name));
  return undefined;
}

function collectTsFunctions(sourceFile: ts.SourceFile, checker: ts.TypeChecker): readonly TsFunction[] {
  const functions: TsFunction[] = [];
  const seen = new Set<number>();
  const visit = (node: ts.Node): void => {
    const isFunction = ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node);
    if (isFunction && node.body && !seen.has(node.pos)) {
      seen.add(node.pos);
      const symbol = functionSymbol(checker, node);
      const name = node.name && ts.isIdentifier(node.name) ? node.name.text : symbol?.getName() ?? `<anonymous@${sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1}>`;
      const id = symbol ? `symbol:${checker.getFullyQualifiedName(symbol)}:${node.pos}` : `node:${node.pos}`;
      functions.push({ id, name, node, exported: isExported(node) || (ts.isVariableDeclaration(node.parent) && isExported(node.parent.parent.parent)) });
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return functions;
}

function callExpressionName(expression: ts.Expression): string {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) return expression.name.text;
  if (expression.kind === ts.SyntaxKind.SuperKeyword) return "super";
  return ts.SyntaxKind[expression.kind] ?? "unknown";
}

const PURE_TS_METHODS = new Set([
  "add", "call", "charCodeAt", "decode", "digest", "encode", "entries", "every", "filter", "find", "flat", "flatMap", "forEach", "from", "fromCharCode", "fromCodePoint", "get", "has", "includes", "isArray", "isFinite", "isInteger", "isSafeInteger", "join", "keys", "map", "match", "min", "parse", "parseInt", "push", "replaceAll", "set", "slice", "some", "sort", "split", "startsWith", "stringify", "test", "toString", "update", "values",
]);
const PURE_TS_IDENTIFIERS = new Set(["Array", "Boolean", "Error", "JSON", "Map", "Number", "Object", "RegExp", "Set", "String", "Symbol", "TextDecoder", "TextEncoder", "createHash", "isNaN"]);
const PURE_CALLBACK_HOSTS = new Set(["every", "filter", "flatMap", "forEach", "map", "reduce", "some", "sort"]);

function isAllowedTsExternalCall(checker: ts.TypeChecker, expression: ts.Expression): boolean {
  if (ts.isIdentifier(expression)) {
    const symbol = resolveAlias(checker, checker.getSymbolAtLocation(expression));
    return PURE_TS_IDENTIFIERS.has(expression.text) || symbol?.getName() === "createHash";
  }
  if (ts.isPropertyAccessExpression(expression)) return PURE_TS_METHODS.has(expression.name.text);
  if (expression.kind === ts.SyntaxKind.SuperKeyword) return true;
  return false;
}

function collectTsAnalysis(root: string): TsAnalysis {
  const path = sourcePath(root, TS_RUNTIME_PATH);
  if (!existsSync(path)) throw new Error(`${TS_RUNTIME_PATH} is absent`);
  const program = ts.createProgram([path], {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    strict: true,
    skipLibCheck: true,
    noEmit: true,
    types: ["node", "bun"],
  });
  const sourceFile = program.getSourceFile(path);
  if (!sourceFile) throw new Error(`TypeScript compiler did not load ${TS_RUNTIME_PATH}`);
  const parseDiagnostics = program.getSyntacticDiagnostics(sourceFile);
  if (parseDiagnostics.length > 0) throw new Error(ts.flattenDiagnosticMessageText(parseDiagnostics[0]!.messageText, "\n"));
  const checker = program.getTypeChecker();
  const functions = collectTsFunctions(sourceFile, checker);
  if (functions.length === 0) throw new Error("TypeScript runtime module has no functions");
  const functionBySymbol = new Map<ts.Symbol, TsFunction>();
  for (const item of functions) {
    const symbol = functionSymbol(checker, item.node);
    if (symbol) functionBySymbol.set(symbol, item);
  }
  const functionForNode = new Map<ts.Node, TsFunction>();
  for (const item of functions) functionForNode.set(item.node, item);
  const edges = new Map<string, Set<string>>();
  const unresolvedCalls: Array<{ line: number; item: string }> = [];
  const enclosingFunction = (node: ts.Node): TsFunction | undefined => {
    let current: ts.Node | undefined = node.parent;
    while (current) {
      const item = functionForNode.get(current);
      if (item) return item;
      current = current.parent;
    }
    return undefined;
  };
  const addEdge = (from: TsFunction, to: TsFunction): void => {
    const targets = edges.get(from.id) ?? new Set<string>();
    targets.add(to.id);
    edges.set(from.id, targets);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const caller = enclosingFunction(node);
      if (caller) {
        const callee = node.expression;
        if (ts.isElementAccessExpression(callee) || ts.isFunctionExpression(callee) || ts.isArrowFunction(callee) || ts.isConditionalExpression(callee)) {
          unresolvedCalls.push({ line: sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1, item: `dynamic call ${callExpressionName(callee)}` });
        } else {
          const lookup = ts.isPropertyAccessExpression(callee) ? callee.name : callee;
          const local = resolveAlias(checker, checker.getSymbolAtLocation(lookup));
          const target = local ? functionBySymbol.get(local) : undefined;
          if (target) addEdge(caller, target);
          else if (!isAllowedTsExternalCall(checker, callee)) {
            unresolvedCalls.push({ line: sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1, item: `unresolved call ${callExpressionName(callee)}` });
          }
        }
        if (ts.isPropertyAccessExpression(callee) && PURE_CALLBACK_HOSTS.has(callee.name.text)) {
          for (const argument of node.arguments) {
            if (!ts.isArrowFunction(argument) && !ts.isFunctionExpression(argument)) continue;
            const callback = functionForNode.get(argument);
            if (callback) addEdge(caller, callback);
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return { sourceFile, checker, functions, functionBySymbol, edges, unresolvedCalls };
}

function jsonRecord(value: unknown, field: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${field} must be an object`);
  return value as Record<string, unknown>;
}

function requiredString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) throw new Error(`${field} must be a non-empty string`);
  return value;
}

function requiredArray(value: unknown, field: string): readonly unknown[] {
  if (!Array.isArray(value) || value.length === 0) throw new Error(`${field} must be a non-empty array`);
  return value;
}

function signatureNames(value: unknown, field: string, signature: RegExp): readonly string[] {
  const names = requiredArray(value, field).map((entry, index) => {
    const text = requiredString(entry, `${field}[${index}]`);
    const match = signature.exec(text);
    if (!match?.[1]) throw new Error(`${field}[${index}] does not contain one unambiguous exported function name`);
    return match[1];
  });
  if (new Set(names).size !== names.length) throw new Error(`${field} contains duplicate function names`);
  return names;
}

function derivedParityAbi(root: string): Readonly<{ typescript: ReadonlySet<string>; rust: ReadonlySet<string> }> {
  const path = "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json";
  const abi = jsonRecord(JSON.parse(readFileSync(sourcePath(root, path), "utf8")) as unknown, path);
  const support = requiredArray(abi.supportTypeConcepts, "supportTypeConcepts");
  const typescriptSupport = support.map((entry, index) => requiredString(jsonRecord(entry, `supportTypeConcepts[${index}]`).typescriptName, `supportTypeConcepts[${index}].typescriptName`));
  const rustSupport = support.map((entry, index) => requiredString(jsonRecord(entry, `supportTypeConcepts[${index}]`).rustName, `supportTypeConcepts[${index}].rustName`));
  if (new Set(typescriptSupport).size !== typescriptSupport.length || new Set(rustSupport).size !== rustSupport.length) {
    throw new Error("supportTypeConcepts contains duplicate language names");
  }
  const resultTypes = jsonRecord(abi.resultTypes, "resultTypes");
  const resultTypeNames = Object.keys(resultTypes);
  if (resultTypeNames.length === 0 || resultTypeNames.some((name) => name.length === 0)) throw new Error("resultTypes must contain named result types");
  const parsedArtifactName = requiredString(jsonRecord(abi.parsedArtifactType, "parsedArtifactType").name, "parsedArtifactType.name");
  const sourceFormatName = requiredString(jsonRecord(abi.sourceFormatType, "sourceFormatType").name, "sourceFormatType.name");
  const typescript = new Set([
    ...signatureNames(abi.typescriptRuntimeFunctions, "typescriptRuntimeFunctions", /^export function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/),
    ...typescriptSupport,
    ...resultTypeNames,
    parsedArtifactName,
    sourceFormatName,
  ]);
  const rust = new Set([
    ...signatureNames(abi.rustRuntimeFunctions, "rustRuntimeFunctions", /^pub fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/),
    ...rustSupport,
  ]);
  if (typescript.size === 0 || rust.size === 0) throw new Error("derived ABI allowlists must not be empty");
  return { typescript, rust };
}

function checkExports(root: string, tsAnalysis: TsAnalysis, rustAnalysis: RustAnalysis, currentLib: RustAnalysis, baselineLib: RustAnalysis, mode: Mode): readonly Failure[] {
  const abiPath = "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json";
  let allowlists: Readonly<{ typescript: ReadonlySet<string>; rust: ReadonlySet<string> }>;
  try {
    allowlists = derivedParityAbi(root);
  } catch (error) {
    return [failure(3, abiPath, "ABI allowlist derivation", error instanceof Error ? error.message : String(error))];
  }
  const failures: Failure[] = [];
  const actualTs = directExportNames(tsAnalysis.sourceFile);
  for (const name of actualTs) {
    if (!allowlists.typescript.has(name)) failures.push(failure(3, TS_RUNTIME_PATH, name, "public TypeScript item or re-export is outside the normative parity ABI allowlist"));
  }
  for (const name of allowlists.typescript) {
    if (!actualTs.includes(name)) failures.push(failure(3, TS_RUNTIME_PATH, name, "required normative parity ABI export is absent"));
  }
  for (const item of rustAnalysis.publicItems) {
    if (!allowlists.rust.has(item)) failures.push(failure(3, RUST_RUNTIME_PATH, item, "public Rust item is outside the normative parity ABI allowlist"));
  }
  for (const item of allowlists.rust) {
    if (!rustAnalysis.publicItems.includes(item)) failures.push(failure(3, RUST_RUNTIME_PATH, item, "required normative parity ABI item is absent"));
  }
  // Campaign-scoped arm: any public item lib.rs gained since the campaign base,
  // regardless of what it is for. Excluded from invariants mode because an
  // unrelated future export is legitimate and would fail this comparison.
  if (mode === "campaign") {
    const addedLibItems = currentLib.publicItems.filter((item) => !baselineLib.publicItems.includes(item));
    for (const item of addedLibItems) {
      if (item !== "mod:aimock_bootstrap_v2") failures.push(failure(3, RUST_LIB_PATH, item, "lib.rs exposes an unapproved public item"));
    }
    const addedPublicUses = currentLib.publicUses.filter((item) => !baselineLib.publicUses.includes(item));
    for (const item of addedPublicUses) failures.push(failure(3, RUST_LIB_PATH, item, "lib.rs adds a public re-export"));
  }
  for (const statement of tsAnalysis.sourceFile.statements) {
    if (!ts.isImportDeclaration(statement)) continue;
    const module = ts.isStringLiteral(statement.moduleSpecifier) ? statement.moduleSpecifier.text : undefined;
    if (!module) failures.push(failure(3, TS_RUNTIME_PATH, "import", "TypeScript import has no string-literal module specifier"));
  }
  return failures;
}

function reachableFunctionIds(roots: readonly TsFunction[], edges: ReadonlyMap<string, ReadonlySet<string>>): ReadonlySet<string> {
  const visited = new Set<string>();
  const pending = roots.map((root) => root.id);
  while (pending.length > 0) {
    const id = pending.pop();
    if (!id || visited.has(id)) continue;
    visited.add(id);
    for (const target of edges.get(id) ?? []) pending.push(target);
  }
  return visited;
}

function checkTsReachability(tsAnalysis: TsAnalysis): readonly Failure[] {
  const failures: Failure[] = [];
  for (const unresolved of tsAnalysis.unresolvedCalls) {
    failures.push(failure(4, TS_RUNTIME_PATH, `line ${unresolved.line}: ${unresolved.item}`, "static call resolution is required"));
  }
  const entrypoints = new Set(["canonicalizeBootstrapV2ForParity", "parseBootstrapV2ArtifactForParity", "enforceBootstrapV2CapForParity"]);
  const roots = tsAnalysis.functions.filter((item) => entrypoints.has(item.name));
  if (roots.length !== 3) return [...failures, failure(4, TS_RUNTIME_PATH, "parity entrypoints", "could not resolve all three parity functions")];
  const reachable = reachableFunctionIds(roots, tsAnalysis.edges);
  for (const item of tsAnalysis.functions) {
    if (item.name.startsWith("<anonymous@")) continue;
    if (!reachable.has(item.id)) failures.push(failure(4, TS_RUNTIME_PATH, item.name, "runtime function is outside every parity call graph"));
  }
  return failures;
}

const FORBIDDEN_TS_MODULES = new Set([
  "child_process", "cluster", "dgram", "dns", "fs", "http", "https", "net", "os", "readline", "tls", "worker_threads",
  "node:child_process", "node:cluster", "node:dgram", "node:dns", "node:fs", "node:http", "node:https", "node:net", "node:os", "node:readline", "node:tls", "node:worker_threads",
]);
const FORBIDDEN_GLOBALS = new Set(["Bun", "Deno", "WebSocket", "Worker", "fetch", "process", "setInterval", "setTimeout"]);
const FORBIDDEN_NODE_CRYPTO_EXPORTS = new Set(["createPrivateKey", "createSign", "generateKeyPair", "generateKeyPairSync", "randomBytes", "randomUUID", "sign"]);
const FORBIDDEN_NODE_PROCESS_EXPORTS = new Set(["exec", "execFile", "fork", "spawn"]);
const FORBIDDEN_STORE_MUTATIONS = new Set(["append", "delete", "insert", "set", "write"]);

function leftmostIdentifier(expression: ts.Expression): ts.Identifier | undefined {
  if (ts.isIdentifier(expression)) return expression;
  if (ts.isPropertyAccessExpression(expression)) return leftmostIdentifier(expression.expression);
  if (ts.isCallExpression(expression)) return leftmostIdentifier(expression.expression);
  return undefined;
}

function resolvedCapabilityDeclaration(checker: ts.TypeChecker, node: ts.Identifier): Readonly<{ source: string; name: string }> | undefined {
  const symbol = resolveAlias(checker, checker.getSymbolAtLocation(node));
  const declaration = symbol?.declarations?.[0];
  if (!symbol || !declaration) return undefined;
  return { source: basename(declaration.getSourceFile().fileName), name: symbol.getName() };
}

function checkEffects(tsAnalysis: TsAnalysis): readonly Failure[] {
  const failures: Failure[] = [];
  const add = (node: ts.Node, item: string, detail: string): void => {
    const line = ts.getLineAndCharacterOfPosition(tsAnalysis.sourceFile, node.getStart(tsAnalysis.sourceFile)).line + 1;
    failures.push(failure(5, TS_RUNTIME_PATH, `line ${line}: ${item}`, detail));
  };
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      if (!ts.isStringLiteral(node.moduleSpecifier)) add(node, "non-literal import", "capability import cannot be resolved");
      else if (FORBIDDEN_TS_MODULES.has(node.moduleSpecifier.text)) add(node, `import ${node.moduleSpecifier.text}`, "forbidden effect capability import");
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const expression = node.expression;
      const root = leftmostIdentifier(expression);
      const rootSymbol = root ? resolveAlias(tsAnalysis.checker, tsAnalysis.checker.getSymbolAtLocation(root)) : undefined;
      if (root && (FORBIDDEN_GLOBALS.has(root.text) || rootSymbol?.getName() === "process")) add(node, root.text, "forbidden process, clock, or transport capability");
      if (ts.isPropertyAccessExpression(expression)) {
        const capability = ts.isIdentifier(expression.name) ? resolvedCapabilityDeclaration(tsAnalysis.checker, expression.name) : undefined;
        const receiverType = tsAnalysis.checker.getTypeAtLocation(expression.expression);
        const receiverName = receiverType.symbol?.getName();
        if (capability?.source === "crypto.d.ts" && FORBIDDEN_NODE_CRYPTO_EXPORTS.has(capability.name)) add(node, capability.name, "resolved Node crypto signing or randomness capability is forbidden");
        if (capability?.source === "child_process.d.ts" && FORBIDDEN_NODE_PROCESS_EXPORTS.has(capability.name)) add(node, capability.name, "resolved process-execution capability is forbidden");
        if ((receiverName === "Store" || receiverName === "Journal") && capability && FORBIDDEN_STORE_MUTATIONS.has(capability.name)) add(node, `${receiverName}.${capability.name}`, "resolved Store or journal mutation is forbidden");
      }
      if (ts.isIdentifier(expression) && expression.text === "Date") add(node, "Date", "clock access is forbidden");
    }
    ts.forEachChild(node, visit);
  };
  visit(tsAnalysis.sourceFile);
  return failures;
}

const SYN_ANALYZER_SOURCE = String.raw`
use std::env;
use std::fs;
use syn::visit::{self, Visit};
use syn::{Expr, ExprCall, ExprMethodCall, File, Item, ItemFn, ItemUse, Macro, Visibility};

#[derive(Clone)]
struct FunctionRow { name: String, public: bool }
#[derive(Clone)]
struct CallRow { caller: String, kind: String, parts: Vec<String> }
struct Collector { public_items: Vec<String>, public_uses: Vec<String>, functions: Vec<FunctionRow>, calls: Vec<CallRow>, stack: Vec<String> }
fn is_public(visibility: &Visibility) -> bool { matches!(visibility, Visibility::Public(_)) }
fn path_parts(path: &syn::Path) -> Vec<String> { path.segments.iter().map(|segment| segment.ident.to_string()).collect() }
fn use_root(tree: &syn::UseTree) -> String { match tree { syn::UseTree::Path(path) => path.ident.to_string(), syn::UseTree::Name(name) => name.ident.to_string(), syn::UseTree::Rename(rename) => rename.ident.to_string(), syn::UseTree::Glob(_) => "*".to_string(), syn::UseTree::Group(group) => group.items.first().map(use_root).unwrap_or_else(|| "<empty>".to_string()) } }
impl<'ast> Visit<'ast> for Collector {
  fn visit_item(&mut self, item: &'ast Item) {
    match item {
      Item::Enum(value) if is_public(&value.vis) => self.public_items.push(value.ident.to_string()),
      Item::Struct(value) if is_public(&value.vis) => self.public_items.push(value.ident.to_string()),
      Item::Type(value) if is_public(&value.vis) => self.public_items.push(value.ident.to_string()),
      Item::Mod(value) if is_public(&value.vis) => self.public_items.push(format!("mod:{}", value.ident)),
      _ => {}
    }
    visit::visit_item(self, item);
  }
  fn visit_item_fn(&mut self, item: &'ast ItemFn) {
    let name = item.sig.ident.to_string();
    if is_public(&item.vis) { self.public_items.push(name.clone()); }
    self.functions.push(FunctionRow { name: name.clone(), public: is_public(&item.vis) });
    self.stack.push(name);
    visit::visit_item_fn(self, item);
    self.stack.pop();
  }
  fn visit_item_use(&mut self, item: &'ast ItemUse) {
    if is_public(&item.vis) { self.public_uses.push(use_root(&item.tree)); }
    visit::visit_item_use(self, item);
  }
  fn visit_expr_call(&mut self, call: &'ast ExprCall) {
    if let Some(caller) = self.stack.last() {
      let parts = match call.func.as_ref() { Expr::Path(value) => path_parts(&value.path), _ => vec!["<dynamic>".to_string()] };
      self.calls.push(CallRow { caller: caller.clone(), kind: "path".to_string(), parts });
    }
    visit::visit_expr_call(self, call);
  }
  fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
    if let Some(caller) = self.stack.last() {
      self.calls.push(CallRow { caller: caller.clone(), kind: "method".to_string(), parts: vec![call.method.to_string()] });
      for argument in &call.args {
        if let Expr::Path(value) = argument { self.calls.push(CallRow { caller: caller.clone(), kind: "reference".to_string(), parts: path_parts(&value.path) }); }
      }
    }
    visit::visit_expr_method_call(self, call);
  }
  fn visit_macro(&mut self, value: &'ast Macro) {
    if let Some(caller) = self.stack.last() { self.calls.push(CallRow { caller: caller.clone(), kind: "macro".to_string(), parts: path_parts(&value.path) }); }
    visit::visit_macro(self, value);
  }
}
fn escape(value: &str) -> String { value.replace('\\', "\\\\").replace('"', "\\\"") }
fn strings(values: &[String]) -> String { format!("[{}]", values.iter().map(|value| format!("\"{}\"", escape(value))).collect::<Vec<_>>().join(",")) }
fn output(file: File) {
  let mut collector = Collector { public_items: Vec::new(), public_uses: Vec::new(), functions: Vec::new(), calls: Vec::new(), stack: Vec::new() };
  collector.visit_file(&file);
  let functions = collector.functions.iter().map(|value| format!("{{\"name\":\"{}\",\"public\":{}}}", escape(&value.name), value.public)).collect::<Vec<_>>().join(",");
  let calls = collector.calls.iter().map(|value| format!("{{\"caller\":\"{}\",\"kind\":\"{}\",\"parts\":{}}}", escape(&value.caller), escape(&value.kind), strings(&value.parts))).collect::<Vec<_>>().join(",");
  println!("{{\"publicItems\":{},\"publicUses\":{},\"functions\":[{}],\"calls\":[{}]}}", strings(&collector.public_items), strings(&collector.public_uses), functions, calls);
}
fn main() { let path = env::args().nth(1).expect("source path"); let source = fs::read_to_string(path).expect("read source"); output(syn::parse_file(&source).expect("syn parse")); }
`;

function rustAnalyzer(root: string, source: string, label: string): RustAnalysis {
  const temporary = mkdtempSync(join(tmpdir(), "chaos-bootstrap-v2-syn-"));
  try {
    writeFileSync(join(temporary, "Cargo.toml"), `[package]\nname = "chaos-bootstrap-v2-syn"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\nsyn = { version = "=2.0.118", features = ["full", "visit"] }\n`);
    writeFileSync(join(temporary, "src.rs"), SYN_ANALYZER_SOURCE);
    writeFileSync(join(temporary, label), source);
    writeFileSync(join(temporary, "Cargo.toml"), `[package]\nname = "chaos-bootstrap-v2-syn"\nversion = "0.0.0"\nedition = "2021"\n\n[[bin]]\nname = "chaos-bootstrap-v2-syn"\npath = "src.rs"\n\n[dependencies]\nsyn = { version = "=2.0.118", features = ["full", "visit"] }\n`);
    const result = spawnSync("cargo", ["run", "--quiet", "--offline", "--", label], { cwd: temporary, encoding: "utf8", maxBuffer: 4 * 1024 * 1024 });
    if (result.status !== 0) throw new Error(`syn analyzer failed: ${(result.stderr || result.stdout).trim()}`);
    const parsed = JSON.parse(result.stdout) as {
      publicItems?: unknown;
      publicUses?: unknown;
      functions?: unknown;
      calls?: unknown;
    };
    if (!Array.isArray(parsed.publicItems) || !Array.isArray(parsed.publicUses) || !Array.isArray(parsed.functions) || !Array.isArray(parsed.calls)) throw new Error("syn analyzer returned an incomplete AST report");
    const publicItems = parsed.publicItems.filter((value): value is string => typeof value === "string");
    const publicUses = parsed.publicUses.filter((value): value is string => typeof value === "string");
    const functions: RustFunction[] = [];
    for (const value of parsed.functions) {
      if (!value || typeof value !== "object" || typeof (value as { name?: unknown }).name !== "string" || typeof (value as { public?: unknown }).public !== "boolean") throw new Error("syn analyzer returned an invalid function row");
      functions.push({ name: (value as { name: string }).name, public: (value as { public: boolean }).public });
    }
    const calls: RustCall[] = [];
    for (const value of parsed.calls) {
      if (!value || typeof value !== "object") throw new Error("syn analyzer returned an invalid call row");
      const row = value as { caller?: unknown; kind?: unknown; parts?: unknown };
      if (typeof row.caller !== "string" || (row.kind !== "path" && row.kind !== "method" && row.kind !== "macro" && row.kind !== "reference") || !Array.isArray(row.parts) || !row.parts.every((part) => typeof part === "string")) throw new Error("syn analyzer returned an invalid call row");
      calls.push({ caller: row.caller, kind: row.kind, parts: row.parts });
    }
    return { publicItems: [...new Set(publicItems)].sort(), publicUses: [...new Set(publicUses)].sort(), functions, calls };
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}

function checkRustReachability(rust: RustAnalysis): readonly Failure[] {
  const failures: Failure[] = [];
  const functions = new Set(rust.functions.map((item) => item.name));
  const calledLocal = new Set<string>();
  const allowedMethods = new Set([
    "abs", "all", "and_then", "any", "as_array", "as_bool", "as_bytes", "as_f64", "as_i64", "as_object", "as_slice", "as_str", "as_u64", "chars", "clone", "cloned", "cmp", "collect", "contains", "contains_key", "count", "decode", "digest", "encode", "encode_utf16", "entry", "enumerate", "expect", "extend", "filter", "filter_map", "find", "fract", "get", "get_or_init", "into_bytes", "insert", "is_array", "is_ascii_digit", "is_ascii_hexdigit", "is_boolean", "is_empty", "is_finite", "is_null", "is_number", "is_object", "is_some", "is_some_and", "is_string", "is_valid", "iter", "keys", "len", "map", "map_err", "max", "min", "next", "ok", "or_else", "parse", "pointer", "push", "push_str", "remove", "skip", "sort", "sort_by", "starts_with", "strip_prefix", "then_with", "to_string", "to_vec", "take", "unwrap", "unwrap_or", "unwrap_or_default", "unwrap_or_else", "update", "values",
  ]);
  const allowedRoots = new Set(["char", "Some", "String", "Sha256", "Value", "Vec", "base64", "format", "HashMap", "HashSet", "i64", "jsonschema", "serde_json", "sha2", "std", "u16", "u64", "usize"]);
  const allowedMacros = new Set(["format", "include_str", "matches", "panic", "vec"]);
  for (const call of rust.calls) {
    if (call.kind === "reference") {
      if (call.parts.length === 1 && functions.has(call.parts[0]!)) calledLocal.add(call.parts[0]!);
      continue;
    }
    if (call.kind === "method") {
      const name = call.parts[0];
      if (!name || !allowedMethods.has(name)) failures.push(failure(4, RUST_RUNTIME_PATH, `${call.caller}.${name ?? "<missing>"}`, "syn could not resolve a pure static method call"));
      continue;
    }
    if (call.kind === "macro") {
      const name = call.parts.at(-1);
      if (!name || !allowedMacros.has(name)) failures.push(failure(4, RUST_RUNTIME_PATH, `${call.caller}!${name ?? "<missing>"}`, "macro-generated runtime call is outside the fixed pure allowlist"));
      continue;
    }
    const first = call.parts[0];
    const last = call.parts.at(-1);
    if (!first || !last || first === "<dynamic>") {
      failures.push(failure(4, RUST_RUNTIME_PATH, `${call.caller}: dynamic call`, "function-pointer or dynamic dispatch is forbidden"));
      continue;
    }
    if (call.parts.length === 1 && functions.has(first)) {
      calledLocal.add(first);
      continue;
    }
    if (!allowedRoots.has(first)) failures.push(failure(4, RUST_RUNTIME_PATH, `${call.caller}: ${call.parts.join("::")}`, "syn could not resolve an external call in the pure allowlist"));
  }
  const parityFunctions = new Set(["canonicalize_bootstrap_v2_for_parity", "parse_bootstrap_v2_artifact_for_parity", "enforce_bootstrap_v2_cap_for_parity"]);
  for (const item of rust.functions) {
    if (!parityFunctions.has(item.name) && !calledLocal.has(item.name)) {
      failures.push(failure(4, RUST_RUNTIME_PATH, item.name, "private Rust helper has no statically resolved caller"));
    }
  }
  return failures;
}

function checkRustEffects(rust: RustAnalysis): readonly Failure[] {
  const failures: Failure[] = [];
  const forbiddenRoots = new Set(["fs", "process", "net", "env", "thread", "time", "rand", "ring", "ed25519_dalek"]);
  const forbiddenMethods = new Set(["append", "bind", "connect", "create", "flush", "listen", "open", "read", "remove_file", "set", "sign", "write"]);
  for (const call of rust.calls) {
    if (call.kind === "path") {
      const root = call.parts[0];
      if (root && forbiddenRoots.has(root)) failures.push(failure(5, RUST_RUNTIME_PATH, `${call.caller}: ${call.parts.join("::")}`, "syn AST resolved a forbidden Rust capability"));
    }
    if (call.kind === "method") {
      const method = call.parts[0];
      if (method && forbiddenMethods.has(method)) failures.push(failure(5, RUST_RUNTIME_PATH, `${call.caller}.${method}`, "syn AST resolved a forbidden Rust effect method"));
    }
  }
  return failures;
}

function checkReachabilityAndEffects(root: string): Readonly<{ failures: readonly Failure[]; tsAnalysis: TsAnalysis; rustAnalysis: RustAnalysis; currentLib: RustAnalysis; baselineLib: RustAnalysis }> {
  const tsAnalysis = collectTsAnalysis(root);
  const rustSource = readFileSync(sourcePath(root, RUST_RUNTIME_PATH), "utf8");
  const rustLibSource = readFileSync(sourcePath(root, RUST_LIB_PATH), "utf8");
  const baselineLibSource = gitFile(root, SOURCE_BASELINE, RUST_LIB_PATH).toString("utf8");
  const rustAnalysis = rustAnalyzer(root, rustSource, "aimock_bootstrap_v2.rs");
  const currentLib = rustAnalyzer(root, rustLibSource, "current_lib.rs");
  const baselineLib = rustAnalyzer(root, baselineLibSource, "baseline_lib.rs");
  const failures = [...checkTsReachability(tsAnalysis), ...checkRustReachability(rustAnalysis), ...checkEffects(tsAnalysis), ...checkRustEffects(rustAnalysis)];
  return { failures, tsAnalysis, rustAnalysis, currentLib, baselineLib };
}

function staticWriteCalls(sourceFile: ts.SourceFile, checker: ts.TypeChecker): readonly Readonly<{ node: ts.CallExpression; name: string }> [] {
  const calls: Array<{ node: ts.CallExpression; name: string }> = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const expression = node.expression;
      const name = ts.isIdentifier(expression) ? expression.text : ts.isPropertyAccessExpression(expression) ? expression.name.text : "";
      const symbol = resolveAlias(checker, checker.getSymbolAtLocation(ts.isPropertyAccessExpression(expression) ? expression.name : expression));
      const declarationPath = symbol?.declarations?.[0]?.getSourceFile().fileName.replaceAll("\\", "/") ?? "";
      if (["appendFile", "appendFileSync", "mkdir", "mkdirSync", "rm", "rmSync", "unlink", "unlinkSync", "writeFile", "writeFileSync"].includes(name) && declarationPath.includes("@types/node")) calls.push({ node, name });
      if (name === "write" && ts.isPropertyAccessExpression(expression) && ts.isIdentifier(expression.expression) && (expression.expression.text === "Bun" || expression.expression.text === "Deno")) calls.push({ node, name: `${expression.expression.text}.write` });
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return calls;
}

function expressionUsesTemporaryPath(expression: ts.Expression): boolean {
  if (ts.isIdentifier(expression)) return expression.text.toLowerCase().includes("temp");
  if (ts.isCallExpression(expression)) return expression.arguments.some((argument) => expressionUsesTemporaryPath(argument));
  if (ts.isPropertyAccessExpression(expression)) return expressionUsesTemporaryPath(expression.expression);
  return false;
}

function checkMutationScope(root: string): readonly Failure[] {
  const failures: Failure[] = [];
  // R6 resolves write calls through the type checker and only counts one whose
  // symbol declaration lives in @types/node (staticWriteCalls). Those types are
  // resolved from the PROCESS WORKING DIRECTORY, not from --root, so running this
  // from a directory without node_modules yields zero writes everywhere and the
  // rule passes having inspected nothing. Measured with one variable changed:
  // same tree, same --root, cwd with node_modules PASSes a deliberate violation,
  // cwd without it reports the control below.
  let observedWrites = 0;
  const entrypoints = [
    "scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts",
    "scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts",
    "scripts/materialize-chaos-aimock-bootstrap-v2-frames.ts",
    "scripts/generate-chaos-aimock-bootstrap-v2-cap-coverage.ts",
    "scripts/verify-chaos-aimock-bootstrap-v2-opaque-external-bytes-rename.ts",
    VERIFIER_PATH,
  ];
  for (const path of entrypoints) {
    const absolute = sourcePath(root, path);
    if (!existsSync(absolute)) {
      failures.push(failure(6, path, "entrypoint absent", "a generator or verifier entrypoint could not be evaluated"));
      continue;
    }
    const sourceFile = ts.createSourceFile(absolute, readFileSync(absolute, "utf8"), ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
    const program = ts.createProgram([absolute], { module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler, target: ts.ScriptTarget.ES2022, skipLibCheck: true, types: ["node", "bun"] });
    const syntaxDiagnostics = program.getSyntacticDiagnostics();
    if (syntaxDiagnostics.length > 0) {
      failures.push(failure(6, path, "TypeScript parse", ts.flattenDiagnosticMessageText(syntaxDiagnostics[0]!.messageText, "\n")));
      continue;
    }
    const checked = program.getSourceFile(absolute);
    if (!checked) {
      failures.push(failure(6, path, "TypeScript program", "entrypoint could not be loaded for AST capability resolution"));
      continue;
    }
    const writes = staticWriteCalls(checked, program.getTypeChecker());
    observedWrites += writes.length;
    for (const write of writes) {
      const argument = write.node.arguments[0];
      if (!argument) {
        failures.push(failure(6, path, write.name, "write target is absent"));
        continue;
      }
      if (path === VERIFIER_PATH && !expressionUsesTemporaryPath(argument)) {
        failures.push(failure(6, path, write.name, "verifier may write only to a disposable temporary path"));
      }
    }
  }
  // Positive control: these entrypoints are generators, so at least one resolved
  // write must exist. Zero across all of them means resolution failed rather than
  // the code being clean -- the one outcome this rule cannot distinguish on its
  // own, and the one that silently turns it into a no-op.
  if (observedWrites === 0) {
    failures.push(failure(6, VERIFIER_PATH, "write detection", "no resolved filesystem write found in any generator entrypoint, so the rule inspected nothing -- run from a directory where @types/node resolves"));
  }
  return failures;
}

function checkAstImplementation(root: string): readonly Failure[] {
  const path = sourcePath(root, VERIFIER_PATH);
  try {
    const sourceFile = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
    const program = ts.createProgram([path], { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler, skipLibCheck: true, types: ["node", "bun"] });
    const parseDiagnostics = program.getSyntacticDiagnostics();
    if (parseDiagnostics.length > 0) throw new Error(ts.flattenDiagnosticMessageText(parseDiagnostics[0]!.messageText, "\n"));
    const checkedFunctions = new Set(["checkEffects", "checkTsReachability", "checkRustEffects", "checkRustReachability"]);
    const forbiddenTextSearchMethods = new Set(["includes", "indexOf", "match", "search", "test"]);
    const failures: Failure[] = [];
    const inspect = (node: ts.Node, active: boolean): void => {
      const entersCheckedFunction = ts.isFunctionDeclaration(node) && node.name !== undefined && checkedFunctions.has(node.name.text);
      const nowActive = active || entersCheckedFunction;
      if (nowActive && ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && forbiddenTextSearchMethods.has(node.expression.name.text)) {
        const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        failures.push(failure(7, VERIFIER_PATH, `line ${line}: ${node.expression.name.text}`, "capability rules must not use textual name searches"));
      }
      ts.forEachChild(node, (child) => inspect(child, nowActive));
    };
    inspect(sourceFile, false);
    return failures;
  } catch (error) {
    return [failure(7, VERIFIER_PATH, "AST implementation audit", error instanceof Error ? error.message : String(error))];
  }
}

function snapshot(root: string): string {
  const head = command(root, ["rev-parse", "HEAD"] ).trim();
  const tree = command(root, ["rev-parse", "HEAD^{tree}"]).trim();
  const status = command(root, ["status", "--porcelain=v1", "--untracked-files=all"]);
  return `${head}\n${tree}\n${status}`;
}

function report(failures: readonly Failure[], mode: Mode): void {
  // Name the rules actually evaluated. "PASS (rules 1-7)" from a run that
  // skipped three of them is the shape this whole split exists to avoid.
  const scope = mode === "campaign" ? "rules 1-7 checked" : "rules 3-7 checked; 1, 2 and the lib.rs arm of 3 are campaign-scoped";
  if (failures.length === 0) {
    console.log(`bootstrap-v2 contract foundation (${mode}): PASS (${scope})`);
    return;
  }
  for (const item of failures) console.error(`R${item.rule} ${item.path}: ${item.item} — ${item.detail}`);
  console.error(`bootstrap-v2 contract foundation (${mode}): FAIL (${failures.length} finding${failures.length === 1 ? "" : "s"}, ${scope})`);
}

function modeFromArguments(): Mode {
  const flag = process.argv.indexOf("--mode");
  if (flag < 0) return "campaign";
  const value = process.argv[flag + 1];
  if (value !== "campaign" && value !== "invariants") throw new Error("--mode requires 'campaign' or 'invariants'");
  return value;
}

async function main(): Promise<void> {
  const root = rootFromArguments();
  const mode = modeFromArguments();
  const before = snapshot(root);
  const failures: Failure[] = [];
  // Campaign mode additionally requires a clean tree up front, because its
  // question is about a specific candidate commit and a dirty tree means the
  // thing being judged is not the thing on disk. Invariants mode does not need
  // it: the non-mutation proof is the before/after comparison below, which holds
  // whatever the starting state, and demanding a clean tree would make the rule
  // unrunnable on work in progress -- which is how a check stops being run.
  if (mode === "campaign" && before.split("\n").slice(2).join("\n") !== "") {
    failures.push(failure(6, ".", "pre-run worktree mutation", "verifier requires a clean C snapshot before it can prove non-mutation"));
  }
  if (mode === "campaign") {
    let candidate = "";
    try {
      candidate = command(root, ["rev-parse", "HEAD"]).trim();
    } catch (error) {
      failures.push(failure(1, ".", "candidate commit", error instanceof Error ? error.message : String(error)));
    }
    if (candidate) failures.push(...checkInventory(root, candidate), ...checkCargo(root, candidate));
  }
  try {
    const analysis = checkReachabilityAndEffects(root);
    failures.push(...checkExports(root, analysis.tsAnalysis, analysis.rustAnalysis, analysis.currentLib, analysis.baselineLib, mode), ...analysis.failures);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    failures.push(failure(3, TS_RUNTIME_PATH, "AST analysis", detail), failure(4, RUST_RUNTIME_PATH, "AST analysis", detail), failure(5, TS_RUNTIME_PATH, "AST analysis", detail));
  }
  failures.push(...checkMutationScope(root), ...checkAstImplementation(root));
  const after = snapshot(root);
  if (after !== before) failures.push(failure(6, ".", "repository snapshot changed", "verifier or a child process mutated C during verification"));
  report(failures, mode);
  if (failures.length > 0) process.exitCode = 1;
}

void main().catch((error: unknown) => {
  const detail = error instanceof Error ? error.message : String(error);
  console.error(`R6 ${VERIFIER_PATH}: verifier execution — ${detail}`);
  process.exitCode = 1;
});
