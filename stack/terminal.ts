/** Commands of the test user that insist on a real terminal and wait for a person's answers. */
import { USER } from "./computer.js";

const WAIT_MS = 60_000;

/** A running command, with what it has printed so far. */
export class Terminal {
  private output = "";
  private readonly process;

  constructor(command: string) {
    // `script` gives the command a real terminal.
    const inner = `export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus; cd ~; script -qec '${command}' /dev/null`;
    this.process = Bun.spawn(["sudo", "-n", "-u", USER, "-H", "bash", "-c", inner], { cwd: "/", env: process.env, stdin: "pipe", stdout: "pipe", stderr: "inherit" });
    void this.read();
  }

  private async read(): Promise<void> {
    const decoder = new TextDecoder();
    for await (const chunk of this.process.stdout) this.output += decoder.decode(chunk);
  }

  async waitFor(pattern: RegExp): Promise<RegExpMatchArray> {
    const started = Date.now();
    for (;;) {
      const match = this.output.match(pattern);
      if (match) return match;
      if (this.process.exitCode !== null || Date.now() - started > WAIT_MS) throw new Error(`the terminal never showed ${pattern}:\n${this.withoutSecrets()}`);
      await Bun.sleep(200);
    }
  }

  type(line: string): void {
    this.process.stdin.write(`${line}\n`);
    void this.process.stdin.flush();
  }

  async end(): Promise<void> {
    const exitCode = await Promise.race([this.process.exited, Bun.sleep(WAIT_MS).then(() => "still running" as const)]);
    if (exitCode !== 0) throw new Error(`the command ended with ${exitCode}:\n${this.withoutSecrets()}`);
  }

  /** The links sign somebody in and the codes pair a device, so both stay out of every log. */
  private withoutSecrets(): string {
    return this.output.replaceAll(/https:\S+/g, "<link>").replaceAll(/ckpair:\S+/g, "<code>");
  }
}
