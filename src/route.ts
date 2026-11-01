// Open a route to a supervised module, retrying refusals that clear on their own.
//
// The daemon (ck-subc, from the subconscious repository) can refuse a route.open
// even though the module is registered. It answers `module_timeout` when the module
// is slow to accept the new route (AFT, for example, builds its code index first),
// and `module_warming` while the module has told the daemon it isn't ready yet.
// Both pass within seconds, so a real client retries them until a deadline, and
// the e2e does the same.
//
// The list of retryable codes comes from the client library
// (`isRetryableRouteOpenCode`), not from this file. The daemon and every client
// library share one table of which refusals are retryable, and a copy kept here
// would miss any code added later. This file used to retry only `module_timeout`,
// so it failed on the first `module_warming` once modules started reporting
// readiness.

import {
  type BindIdentity,
  isRetryableRouteOpenCode,
  type RouteOpenOptions,
  type RouteTarget,
  SubcClient,
  SubcError,
} from "@cortexkit/subc-client";

export async function routeOpenWithRetry(
  client: SubcClient,
  target: RouteTarget,
  identity: BindIdentity,
  opts: RouteOpenOptions & { deadlineMs?: number; delayMs?: number } = {},
): Promise<Awaited<ReturnType<SubcClient["routeOpen"]>>> {
  // A cold module's warm-up (index build, model load) can take tens of seconds on a
  // loaded machine. The deadline bounds that; a refusal that is not transient fails
  // at once.
  const deadline = Date.now() + (opts.deadlineMs ?? 60_000);
  const delayMs = opts.delayMs ?? 400;
  const { deadlineMs: _deadlineMs, delayMs: _delayMs, ...routeOptions } = opts;
  for (;;) {
    try {
      return await client.routeOpen(target, identity, routeOptions);
    } catch (err) {
      if (!(err instanceof SubcError) || !isRetryableRouteOpenCode(err.code)) throw err;
      if (Date.now() + delayMs >= deadline) throw err;
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
}
