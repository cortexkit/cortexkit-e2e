// Stand-in for a test process that dies while its rig is running. It starts a Rig with one
// module, prints what the rig launched as a single JSON line on stdout, and then waits
// forever. The caller SIGKILLs this process, so Rig.stop never runs and the rig is orphaned.
//
// Usage: bun tests/fixtures/orphan-rig-owner.ts <tag> <module program>

import { Rig } from "../../src/rig.js";

const [tag, program] = process.argv.slice(2);
if (!tag || !program) throw new Error("usage: orphan-rig-owner.ts <tag> <module program>");

const rig = await Rig.start({ tag, modules: [{ moduleId: "aft", program }] });
process.stdout.write(
  `${JSON.stringify({
    dir: rig.dir,
    daemonPid: rig.daemonPid,
    daemonGroup: rig.processGroupId,
    groups: rig.processGroups(),
  })}\n`,
);
// The rig's daemon stderr pipe already keeps the event loop alive; the interval makes the
// wait explicit rather than an accident of that pipe.
setInterval(() => {}, 1 << 30);
