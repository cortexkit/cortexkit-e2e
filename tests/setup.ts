import { stripSupervisedIdentity } from "../src/supervised-identity.js";

// The isolated rig must start from no supervised identity; see src/supervised-identity.ts.
stripSupervisedIdentity(process.env);
