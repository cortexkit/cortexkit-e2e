// cortexkit-e2e is an external client harness, even when its agent is itself running under a
// supervised CortexKit module. Letting that ambient identity reach clients would impersonate the
// parent module with a nonce from another daemon, so the isolated rig must start from no identity.
delete process.env.SUBC_MODULE_ID;
delete process.env.SUBC_LAUNCH_NONCE;
