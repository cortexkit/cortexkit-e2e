/**
 * Signs the test computer in to the tests' own CortexKit account with its passkey, and removes the
 * computer from the account again. Real account service, real browser; the passkey arrives on
 * standard input of the run and is never written to a file.
 */
import { must, USER } from "./computer.js";
import { Browser, type Passkey } from "./browser.js";

export interface TestAccount { id: string; passkey: Passkey; chrome: string }

const WAIT_MS = 60_000;

/** A `ck account` command of the test user, with what it has printed so far. */
class Terminal {
  private output = "";
  private readonly process;

  constructor(command: string) {
    // `script` gives it a real terminal, which the account commands insist on.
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
      if (this.process.exitCode !== null || Date.now() - started > WAIT_MS) throw new Error(`the terminal never showed ${pattern}:\n${this.withoutLinks()}`);
      await Bun.sleep(200);
    }
  }

  async end(): Promise<void> {
    const exitCode = await Promise.race([this.process.exited, Bun.sleep(WAIT_MS).then(() => "still running" as const)]);
    if (exitCode !== 0) throw new Error(`the command ended with ${exitCode}:\n${this.withoutLinks()}`);
  }

  /** A link of these commands signs somebody in, so it stays out of every log. */
  private withoutLinks(): string {
    return this.output.replaceAll(/https:\S+/g, "<link>");
  }
}

async function withPasskey(account: TestAccount, command: string): Promise<void> {
  const terminal = new Terminal(command);
  const [link] = await terminal.waitFor(/https:\/\/[^\s"]+/);
  const browser = await Browser.open(account.chrome, account.passkey);
  try {
    await browser.goto(link);
    await browser.press("Use passkey");
    await browser.press("Confirm");
    await terminal.end();
  } finally {
    browser.close();
  }
}

export async function signIn(account: TestAccount): Promise<void> {
  await withPasskey(account, `./ck account login --pair --method passkey --no-browser --json --account ${account.id}`);
}

export async function removeThisComputer(account: TestAccount): Promise<void> {
  const { computer } = JSON.parse(must("./ck account status --json", USER)) as { computer: { key_id: string } };
  await withPasskey(account, `./ck account devices --no-browser remove ${computer.key_id}`);
}
