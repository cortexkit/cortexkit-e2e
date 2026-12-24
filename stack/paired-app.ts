/**
 * An Alfonso app without a screen: a device of its own that joins the account, pairs with the test
 * computer and calls its modules, as a customer's desktop or phone does. The program is
 * `fed-app-stdio` from cortexkit/callosum, which speaks JSON lines (its docs/development.md).
 */
import { must, USER } from "./computer.js";
import type { AppSignIn } from "./sign-in.js";
import { Terminal } from "./terminal.js";

type Json = Record<string, any>;

const RENDEZVOUS = "https://rdv.cortexkit.io";
const WAIT_MS = 120_000;

interface Pending { resolve: (ok: Json) => void; reject: (error: Error) => void; onEvent: (event: Json) => void }

const spawnApp = (command: string[]) => Bun.spawn(command, { env: process.env, stdin: "pipe", stdout: "pipe", stderr: "ignore" });

/**
 * Where the test user's Connected Devices listens. A pairing code never names the computer's own
 * loopback address, and this app runs on that computer. The port isn't always the usual 7841:
 * another user of the same computer may have it.
 */
function computerAddress(): string {
  const port = must("ss -ltnHp", USER).split("\n").find((line) => line.includes('"ck-callosum"'))?.match(/:(\d+)\s/)?.[1];
  if (!port) throw new Error("Connected Devices isn't listening for devices");
  return `127.0.0.1:${port}`;
}

export class PairedApp {
  /** What the computer is told to pair, because phones and desktop apps get different operations. */
  protected readonly deviceClass: "app" | "phone" = "app";
  private nextId = 1;
  protected publicKey = "";
  private readonly pending = new Map<number, Pending>();
  protected process!: ReturnType<typeof spawnApp>;

  constructor(command: string[]) {
    this.start(command);
  }

  protected start(command: string[]): void {
    this.process = spawnApp(command);
    void this.read();
  }

  private async read(): Promise<void> {
    const decoder = new TextDecoder();
    let rest = "";
    for await (const chunk of this.process.stdout) {
      const lines = (rest + decoder.decode(chunk, { stream: true })).split("\n");
      rest = lines.pop()!;
      for (const line of lines.filter(Boolean)) this.receive(JSON.parse(line) as Json);
    }
    for (const waiting of this.pending.values()) waiting.reject(new Error("the app ended"));
  }

  private receive(line: Json): void {
    const waiting = this.pending.get(line.id as number);
    if (!waiting) return;
    if (line.event) return waiting.onEvent(line.event as Json);
    this.pending.delete(line.id as number);
    if (line.error) waiting.reject(Object.assign(new Error(JSON.stringify(line.error)), { refusal: line.error as Json }));
    else waiting.resolve(line.ok as Json);
  }

  protected request(op: string, members: Json, onEvent: (event: Json) => void = () => {}): { id: number; done: Promise<Json> } {
    const id = this.nextId++;
    const answer = new Promise<Json>((resolve, reject) => this.pending.set(id, { resolve, reject, onEvent }));
    this.process.stdin.write(`${JSON.stringify({ id, op, ...members })}\n`);
    void this.process.stdin.flush();
    const late = Bun.sleep(WAIT_MS).then(() => { throw new Error(`the app had no answer to "${op}" after ${WAIT_MS / 1000} s`); });
    return { id, done: Promise.race([answer, late]) };
  }

  async join(accountId: string, signIn: AppSignIn): Promise<void> {
    const ok = await this.request("join", {
      control_url: RENDEZVOUS, account_id: accountId, account_token: signIn.token, device_name: "Test app",
      ...(signIn.context ? { signin_context: signIn.context } : {}),
    }).done;
    this.publicKey = ok.public_key as string;
  }

  /** Pairs with the test computer the way a person does: copy its code, read the words, type them, confirm. */
  async pair(password: string): Promise<void> {
    const computer = new Terminal(`./ck callosum pair --qr --class ${this.deviceClass}`);
    const [code] = await computer.waitFor(/ckpair:1\/\S+/);
    const address = computerAddress();
    let showWords: (words: string) => void;
    const words = new Promise<string>((resolve) => { showWords = resolve; });
    const ask = () => this.request("pair", { code, addresses: [address] }, (event) => { if (event.words) showWords((event.words as string[]).join(" ")); });
    let pairing = ask();
    const typed = async (): Promise<string> => {
      for (const started = Date.now(); ;) {
        const refusal = await Promise.race([words.then(() => undefined), pairing.done.then(() => ({ code: "ended" }), (error: { refusal?: Json }) => error.refusal ?? { code: String(error) })]);
        if (!refusal) return words;
        // Right after joining, the account's device list is still on its way. The code stays good.
        if (refusal.code !== "not_ready" || Date.now() - started > 60_000) throw new Error(`pairing ended before it showed any words: ${JSON.stringify(refusal)}`);
        await Bun.sleep(500);
        pairing = ask();
      }
    };
    const [phrase] = await Promise.all([typed(), computer.waitFor(/Type the four words/)]);
    computer.type(phrase);
    // "Verify it's you", which on a computer without a screen is the account's password. The test daemon confirms by itself.
    const [asked] = await computer.waitFor(/Password[^\n]*:|Confirmed\./);
    if (asked !== "Confirmed.") computer.type(password);
    await computer.waitFor(/Confirmed\./);
    await this.request("pair_confirm", { pair: pairing.id, accepted: true }).done;
    await pairing.done;
    await computer.end();
  }

  /** What the computer offers this app, as "module method". */
  async offers(): Promise<string[]> {
    const { modules } = await this.request("catalog", {}).done;
    return (modules as Json[]).flatMap((m) => [...(m.operations as Json[]), ...(m.tools as Json[])].map((o) => `${m.module} ${o.name}`));
  }

  async call(module: string, method: string, params: Json): Promise<{ result?: Json; error?: Json }> {
    try {
      const { reply } = await this.request("call", { module, method, params, timeout_ms: WAIT_MS - 5_000 }).done;
      return { result: reply as Json };
    } catch (error) {
      return { error: (error as { refusal?: Json }).refusal ?? { message: String(error) } };
    }
  }

  /** Ends the app and removes it from the account; one process is one device. */
  async leave(signIn: () => Promise<AppSignIn>): Promise<void> {
    this.process.stdin.end();
    await this.process.exited;
    await this.removeFromAccount(signIn);
  }

  protected async removeFromAccount(signIn: () => Promise<AppSignIn>): Promise<void> {
    if (!this.publicKey) return;
    // The command takes the account's token only from a file.
    const { token } = await signIn();
    must(`umask 077; printf %s '${token}' > app-token`, USER);
    try {
      const terminal = new Terminal(`./ck callosum devices remove ${this.publicKey} --account-file app-token`);
      const [code] = await terminal.waitFor(/\b\d{4}-\d{4}-\d{4}\b/);
      terminal.type(code);
      await terminal.end();
    } finally {
      must("rm -f app-token", USER);
    }
  }
}
