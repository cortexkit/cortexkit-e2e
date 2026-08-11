import { execSync } from "node:child_process";
const KNOWN = [
  "dafcb1afa34e9fffe621d9c0585c2d1fb5b4ee4664f59b022ea3911413a4f9a9",
  "70d2f3d1ae5b64401354f2404607e8acc6f8c8b32300ed4b5e226d94cd83ea3d",
  "cbd15ad01f279b19a7059ac037734235472569bd4d98157eb5ec765d6c8c6568",
  "bd0164cfbb43b0bfea0444af2a39bb6b6058db480d0eb25a3558db516df373b6",
  "8b1d3a8e3bfefc6c40ad54875b71325a164e83e44e8711452b254d74eebe4374",
  "4bfd555d2dce6b809ef35fa311b54aac31b0b55a8977fb231c368b8d329d9de2",
  "4ddf1562054b22503cf4b0b3aa41b68c76c43766ba66465b732efbb383f2cb7e",
  "c0ea478ee9d2edc40199edb680d3aac02ec65c518b9f113bb5d93ff0572d32b1",
  "f852ee06c07743ce0afd6d7fbafc759bc9a99159a45dc3e3335368a6b6a9a1e1",
  "516da0b381c9",
  "d3de510b064676c4ec4cd9d23364266a2bd778c392f1f72f381ca0fcb5fdb4e8",
  "96a194dc7cc6ce00efb6730f7efba5a85bcc744e326724ad99c7ad899c5af995",
  "fd097fdc1211dcbf773ebb063f86990d4d4bfea8ab27f996c7c82e6a52129bec",
  "edf6fc85cda4901fd748ab3e87d9e570d4796dfd15237bcb464f016e1e270ea1",
  "7a147c6e074b22cff701a09cfe00f925b1bf5090f1d4ddfb9f2dda38aae2b619",
  "d2f17a6bf385678fd13a14cb037c054b4433787b097665af136e78a3de188828",
  "dc1dab29714a2f1c83643cdbf7e930f00d9375a7b22233f39ddcd60cca6e17e6",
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
