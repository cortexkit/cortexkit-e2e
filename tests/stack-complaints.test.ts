import { expect, test } from "bun:test";

import { complaintsIn, isKnown } from "../stack/complaints.js";

test("a refused call is found while ordinary start-up refusals are not called a misunderstanding", () => {
  // Real lines: a call the other module does not have, and one made before the other was up.
  const found = complaintsIn("prefrontal", [
    "2026-12-22T16:49:04.874Z [prefrontal] WARN ck_prefrontal::receipts: project removal receipts unreadable code=unknown_method",
    "2026-12-22T16:49:09.881Z [prefrontal] WARN ck_prefrontal::receipts: project removal receipts unreadable code=unknown_method",
    "2026-12-22T16:49:04.100Z [prefrontal] WARN project_files_watch: route.open failed: unknown_module (module_id 'engram' is not registered)",
    "2026-12-22T16:49:05.000Z [prefrontal] INFO started",
  ]);
  expect(found.map(({ count, misunderstanding }) => [count, misunderstanding])).toEqual([
    [2, "unknown_method"],
    [1, undefined],
  ]);
});

test("repeats that differ only in time and counters are one complaint", () => {
  expect(complaintsIn("broca", [
    "2026-12-22T16:48:14.470Z WARN  broca.catalog: refresh failed; retrying in 5s: still downloading",
    "2026-12-22T16:48:22.470Z WARN  broca.catalog: refresh failed; retrying in 80s: still downloading",
  ])).toHaveLength(1);
});

test("a known complaint is excused only for the module it names", () => {
  const text = 'ERROR astrocyte.pricing: catalog discovery refused (check the producer\'s protocol version) code: "catalog_first_release_pending"';
  const [own] = complaintsIn("astrocyte", [text]);
  const [other] = complaintsIn("striatum", [text]);
  expect([isKnown(own!), isKnown(other!)]).toEqual([true, false]);
});
