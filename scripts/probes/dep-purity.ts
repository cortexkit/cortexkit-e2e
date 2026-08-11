// Verifies the dependency commit is PURE: the crates are resolved into Cargo.lock but no
// source file references them. Written to a file rather than `bun -e` because the inline
// form needed nested quote escaping and failed to parse -- and a probe that fails to parse
// prints nothing, which reads as "no usages found", i.e. exactly the answer being sought.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const srcDir = "native/chaos-wire/src";
const sources = readdirSync(srcDir, { recursive: true })
  .filter((f) => String(f).endsWith(".rs"))
  .map((f) => readFileSync(join(srcDir, String(f)), "utf8"))
  .join("\n");

const p256Uses = (sources.match(/\bp256\s*::/g) ?? []).length;
const rsaUses = (sources.match(/\brsa\s*::/g) ?? []).length;
const p256Import = (sources.match(/use\s+p256\b/g) ?? []).length;
const rsaImport = (sources.match(/use\s+rsa\b/g) ?? []).length;

console.log(`  source references  p256:: ${p256Uses}  rsa:: ${rsaUses}`);
console.log(`  source imports     p256:  ${p256Import}  rsa:  ${rsaImport}`);

// Positive control: a crate that IS used must be found, otherwise the scan proves nothing.
const control = (sources.match(/\bed25519_dalek\s*::/g) ?? []).length;
console.log(`  CONTROL ed25519_dalek:: ${control} (must be > 0 or this scan is broken)`);

const lock = readFileSync("Cargo.lock", "utf8");
for (const name of ["p256", "rsa", "ecdsa", "primeorder", "num-bigint-dig"]) {
  const re = new RegExp(`name = "${name}"\\nversion = "([^"]+)"`);
  const m = lock.match(re);
  console.log(`  lock ${name.padEnd(16)} ${m ? m[1] : "ABSENT"}`);
}

if (control === 0) {
  console.log("  SCAN BROKEN - control found nothing");
  process.exit(3);
}
if (p256Uses + rsaUses + p256Import + rsaImport > 0) {
  console.log("  IMPURE - the dependency commit references the new crates");
  process.exit(4);
}
console.log("  PURE - deps resolved, no source references");
