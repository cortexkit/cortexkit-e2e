// Open a route, retrying on a transient route.bind timeout.
//
// subc-core gives a supervised module ~2s to ack route.bind, and that ack waits
// on AFT's configure (callgraph warm-build + index/model). On a cold or loaded
// AFT that can exceed 2s, so the daemon returns a `module_timeout` even though
// the bind would succeed moments later. A real consumer (e.g. llmr-run's
// warm_bind) retries rather than treating the first timeout as fatal; the e2e
// does the same so cold-configure latency never reads as a test failure.

import { type BindIdentity, type ConfigTier, type RouteTarget, SubcClient, SubcError } from "@cortexkit/subc-client";

export async function routeOpenWithRetry(
  client: SubcClient,
  target: RouteTarget,
  identity: BindIdentity,
  config: ConfigTier[] = [],
  opts: { attempts?: number; delayMs?: number } = {},
): Promise<number> {
  const attempts = opts.attempts ?? 8;
  const delayMs = opts.delayMs ?? 400;
  let lastErr: unknown;
  for (let i = 0; i < attempts; i++) {
    try {
      return await client.routeOpen(target, identity, config);
    } catch (err) {
      // Only a bind-relay timeout is retryable; any other rejection is real.
      if (err instanceof SubcError && err.code === "module_timeout") {
        lastErr = err;
        await new Promise((r) => setTimeout(r, delayMs));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}
