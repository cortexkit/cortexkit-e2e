export function unwrapRunnerResult<T>(response: unknown): T {
  if (response === null || typeof response !== "object" || !("result" in response)) {
    throw new Error(`runner response is missing its result envelope: ${JSON.stringify(response)}`);
  }
  return (response as { result: T }).result;
}
