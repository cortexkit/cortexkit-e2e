import { execSync } from "node:child_process";
const KNOWN = [
  "d3de510b064676c4ec4cd9d23364266a2bd778c392f1f72f381ca0fcb5fdb4e8",
  "96a194dc7cc6ce00efb6730f7efba5a85bcc744e326724ad99c7ad899c5af995",
  "fd097fdc1211dcbf773ebb063f86990d4d4bfea8ab27f996c7c82e6a52129bec",
  "4ddf1562054b22503cf4b0b3aa41b68c76c43766ba66465b732efbb383f2cb7e",
];
const files = execSync("git diff --name-only").toString().trim().split("\n")
  .filter((f) => f !== "Cargo.lock" && !f.endsWith("Cargo.toml"));
let bad = 0;
for (const f of files) {
  const lines = execSync(`git diff -U0 -- ${f}`, { maxBuffer: 32 * 1024 * 1024 })
    .toString().split("\n").filter((l) => /^[+-][^+-]/.test(l));
  const other = lines.filter((l) => !KNOWN.some((h) => l.includes(h)));
  console.log(`  ${f}\n      changed ${lines.length}, hash-only ${lines.length - other.length}, OTHER ${other.length}`);
  for (const l of other.slice(0, 4)) { console.log("        " + l.trim().slice(0, 120)); bad++; }
}
console.log(bad === 0 ? "  CLEAN: every non-manifest change is one of the four hashes" : `  FINDING: ${bad} non-hash changes`);
