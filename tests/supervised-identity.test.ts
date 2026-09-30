import { expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { stripSupervisedIdentity, SUPERVISED_IDENTITY_VARIABLES } from "../src/supervised-identity.js";

const ROOT = join(import.meta.dir, "..");

test("strips every supervised-identity variable, including the launch-nonce FD, and nothing else", () => {
  const env: Record<string, string | undefined> = {
    SUBC_MODULE_ID: "parent-module",
    SUBC_LAUNCH_NONCE: "nonce",
    SUBC_LAUNCH_NONCE_FD: "3",
    PATH: "/usr/bin",
    SUBC_PORT: "7000",
  };
  const returned = stripSupervisedIdentity(env);
  expect(returned).toBe(env);
  expect(env).toEqual({ PATH: "/usr/bin", SUBC_PORT: "7000" });
  expect([...SUPERVISED_IDENTITY_VARIABLES].sort()).toEqual(["SUBC_LAUNCH_NONCE", "SUBC_LAUNCH_NONCE_FD", "SUBC_MODULE_ID"]);
});

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...sourceFiles(path));
    else if (path.endsWith(".ts")) out.push(path);
  }
  return out;
}

// A second hand-written copy of the identity list is how a new identity variable gets stripped in
// one place and leaks in another, so every strip must go through src/supervised-identity.ts.
test("no source file strips a SUBC_ identity variable by hand", () => {
  // Only identity variables: other SUBC_ names (SUBC_CORE_BIN, SUBC_PORT) are harness settings.
  const handStrip = /delete\s+[\w.]*env(?:\.|\[\s*["'])(?:SUBC_MODULE_ID|SUBC_LAUNCH_NONCE)/;
  const files = ["src", "tests", "scripts"].flatMap((dir) => sourceFiles(join(ROOT, dir)));
  // Positive control: the scan must see files, including this one.
  expect(files.length).toBeGreaterThan(20);
  expect(files.some((file) => file.endsWith("supervised-identity.test.ts"))).toBe(true);
  expect(handStrip.test("delete process.env.SUBC_LAUNCH_NONCE_FD;")).toBe(true);
  expect(handStrip.test('delete env["SUBC_MODULE_ID"];')).toBe(true);
  expect(handStrip.test("delete process.env.SUBC_CORE_BIN;")).toBe(false);
  const offenders = files
    .filter((file) => !file.endsWith("supervised-identity.test.ts"))
    .filter((file) => handStrip.test(readFileSync(file, "utf8")))
    .map((file) => relative(ROOT, file));
  expect(offenders).toEqual([]);
});
