import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { checkoutOriginMatchesPin, type SourceFetchAliases } from "../../../src/chaos/checkout-origin-alias.js";

interface AliasCase {
  name: string;
  sourceRepository?: string;
  originUrl: string;
  observedGitSha?: string;
  aliases?: SourceFetchAliases;
  accepted: boolean;
}

// Rust's checkout_origin_alias_typescript_parity test reads these URL/HEAD decisions
// and chaos/source-fetch-aliases.json too, so neither language has a separate case list.
const vectors = JSON.parse(readFileSync(new URL("./checkout-origin-alias-cases.json", import.meta.url), "utf8")) as {
  repository: string; headSha: string; cases: AliasCase[];
};

test("fetch alias table contains only the exact Broca fetch relocation", () => {
  expect(JSON.parse(readFileSync(new URL("../../../chaos/source-fetch-aliases.json", import.meta.url), "utf8"))).toEqual({
    "https://github.com/cortexkit/broca": "https://github.com/cortexkit/broca-private",
  });
});

for (const entry of vectors.cases) {
  test(`checkout origin ${entry.name}`, () => {
    expect(checkoutOriginMatchesPin(vectors.repository, vectors.headSha, {
      sourceRepository: entry.sourceRepository ?? vectors.repository,
      originUrl: entry.originUrl,
      observedGitSha: entry.observedGitSha ?? vectors.headSha,
    }, entry.aliases)).toBe(entry.accepted);
  });
}
