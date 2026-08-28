// Bounds a spawned child so a hang fails the suite instead of stalling it. The value is sized from
// measurement rather than intuition: the dominant cost here is a `bun` process launch plus module
// resolution -- 1270-1416ms on a fast development machine for the provenance module -- and both terms
// scale directly with CPU speed. At the original 5000ms that left roughly 3.5x headroom, which a
// 2-vCPU CI runner exhausts: a docs-only commit went red at exactly this bound while the same test
// passed 3/3 locally, and the identical work completed in 2036ms here.
//
// This is NOT a masked hang, and the distinction is the reason the number moved at all. A hang would
// consume any bound; this work COMPLETES, and only the budget was wrong. The bound stays far below
// the callers' own Bun test timeouts (20_000ms), so a genuine hang is still caught here, by this
// error, naming the label -- which is what makes the failure diagnosable rather than a bare timeout
// from the test runner.
const processTimeoutMs = 30_000;

export async function bounded<T>(promise: Promise<T>, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${processTimeoutMs}ms`)), processTimeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export async function readChildLine(stream: ReadableStream<Uint8Array>, label: string): Promise<string> {
  const reader = stream.getReader();
  let bytes = Buffer.alloc(0);
  try {
    for (;;) {
      const next = await bounded(reader.read(), label);
      if (next.done) throw new Error(`${label} exited before producing a complete line`);
      bytes = Buffer.concat([bytes, Buffer.from(next.value)]);
      const newline = bytes.indexOf(0x0a);
      if (newline >= 0) return bytes.subarray(0, newline).toString("utf8");
    }
  } finally {
    reader.releaseLock();
  }
}

export async function runIsolatedJson(script: string, label: string, env: Record<string, string>): Promise<Record<string, unknown>> {
  const child = Bun.spawn([process.execPath, "-e", script], { env: { ...process.env, ...env }, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
  const stdout = new Response(child.stdout).text();
  const stderr = new Response(child.stderr).text();
  let exitCode: number;
  try {
    exitCode = await bounded(child.exited, label);
  } catch (error) {
    child.kill("SIGKILL");
    await bounded(child.exited, `${label} cleanup`);
    throw error;
  }
  const [output, diagnostic] = await Promise.all([stdout, stderr]);
  if (exitCode !== 0) throw new Error(`${label} exited ${exitCode}: ${diagnostic}`);
  return JSON.parse(output.trim()) as Record<string, unknown>;
}
