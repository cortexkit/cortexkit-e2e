// cortexkit-e2e is an external client harness, even when its agent is itself running under a
// supervised CortexKit module. Letting that ambient identity reach the clients and daemons this
// harness starts would impersonate the parent module with a nonce from another daemon, so every
// process the harness spawns starts from no supervised identity.
//
// The daemon delivers a module's launch nonce two ways: the SUBC_LAUNCH_NONCE copy, and a pipe
// named by SUBC_LAUNCH_NONCE_FD (subconscious 0.20.44). A child that inherits the FD variable reads
// the parent's nonce from that pipe, or from whatever else the number names, so it is stripped
// with the rest. Keep this the only list: a variable added to one copy of a list and not another
// is how an ambient identity leaks back in.
export const SUPERVISED_IDENTITY_VARIABLES = ["SUBC_MODULE_ID", "SUBC_LAUNCH_NONCE", "SUBC_LAUNCH_NONCE_FD"] as const;

/** Removes every supervised-identity variable from `env` in place and returns it. */
export function stripSupervisedIdentity<T extends Record<string, string | undefined>>(env: T): T {
  for (const name of SUPERVISED_IDENTITY_VARIABLES) delete env[name];
  return env;
}
