import { stripAmbientGitConfig } from "../src/ambient-git-config.js";
import { stripSupervisedIdentity } from "../src/supervised-identity.js";

// The isolated rig must start from no supervised identity; see src/supervised-identity.ts.
stripSupervisedIdentity(process.env);
// Remove git config injected through the environment (an agent shell points
// core.hooksPath at shared repository hooks), so git commands in test fixtures don't
// run those hooks. Children spawned through Bun.spawn must also be given
// `env: process.env`; src/ambient-git-config.ts explains why.
stripAmbientGitConfig(process.env);
