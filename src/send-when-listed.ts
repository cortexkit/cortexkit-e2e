/**
 * Send to broca, and send the same request again while broca has no model list it may use.
 *
 * Since 0.4.302 broca refuses every message until fusiform has given it a list with a confirmed
 * trust record. It asks fusiform at its start and then only every few seconds, so in a rig, where
 * both start together, the first message can come too early. The refusal means that nothing was
 * sent. Any other error is thrown at once.
 */
export async function sendWhenListed<T>(send: () => Promise<T>, timeoutMs = 60_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      return await send();
    } catch (error) {
      const tooEarly = /could not start a run for your message right now|model list could not be checked/.test(String(error));
      if (!tooEarly || Date.now() >= deadline) throw error;
      await Bun.sleep(500);
    }
  }
}
