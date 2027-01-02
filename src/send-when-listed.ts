/**
 * Send to broca, and send the same request again while broca has no model list it may use, or
 * while routing can't choose an account yet.
 *
 * Since 0.4.302 broca refuses every message until fusiform has given it a list with a confirmed
 * trust record. It asks fusiform at its start and then only every few seconds, so in a rig, where
 * both start together, the first message can come too early. Routing is the same: until it has
 * loaded the model list and the vault's keys it refuses with the retryable code
 * `account_selection_unavailable`. Both refusals mean that nothing was sent. Any other error is
 * thrown at once.
 */
export async function sendWhenListed<T>(send: () => Promise<T>, timeoutMs = 60_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      return await send();
    } catch (error) {
      const tooEarly = /could not start a run for your message right now|model list could not be checked|account_selection_unavailable/.test(String(error));
      if (!tooEarly || Date.now() >= deadline) throw error;
      await Bun.sleep(500);
    }
  }
}
