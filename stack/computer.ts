/** Commands on the test computer, as the test's own user or as the test user that owns the stack. */

/** The Linux user the stack is installed for. */
export const USER = process.env.CK_STACK_USER ?? "cktest";

export interface Result { exitCode: number; output: string }

export function shell(command: string, user?: string): Result {
  const env = 'export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus; cd ~;';
  const args = user ? ["sudo", "-n", "-u", user, "-H", "bash", "-c", `${env} ${command}`] : ["bash", "-c", command];
  // From /: sudo refuses to start in a folder the other user can't read.
  const result = Bun.spawnSync(args, { cwd: "/", env: process.env, stdout: "pipe", stderr: "pipe" });
  return { exitCode: result.exitCode, output: result.stdout.toString() + result.stderr.toString() };
}

export function must(command: string, user?: string): string {
  const result = shell(command, user);
  if (result.exitCode !== 0) throw new Error(`exit ${result.exitCode}: ${command}\n${result.output.slice(-3000)}`);
  return result.output;
}
