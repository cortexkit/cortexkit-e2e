/**
 * A headless Chrome with one passkey in it, driven over its debugging connection. It holds only
 * what the sign-in needs, so the suite gets by without a browser library.
 */
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** What the account service's own tests store for a passkey; Chrome takes these fields as they are. */
export interface Passkey { rpId: string; credentialId: string; privateKey: string; userHandle: string }

const WAIT_MS = 30_000;

export class Browser {
  private nextId = 1;
  private readonly waiting = new Map<number, { resolve: (value: any) => void; reject: (error: Error) => void }>();

  private constructor(private readonly chrome: Bun.Subprocess, private readonly profile: string, private readonly socket: WebSocket) {
    socket.addEventListener("message", ({ data }) => {
      const message = JSON.parse(String(data)) as { id?: number; result?: unknown; error?: { message: string } };
      const call = message.id === undefined ? undefined : this.waiting.get(message.id);
      if (!call) return;
      this.waiting.delete(message.id!);
      if (message.error) call.reject(new Error(message.error.message));
      else call.resolve(message.result);
    });
  }

  static async open(program: string, passkey: Passkey): Promise<Browser> {
    const profile = mkdtempSync(join(tmpdir(), "ck-stack-chrome-"));
    // Chrome picks a free port and writes it into its own folder. With a fixed port, a Chrome left
    // over from an earlier run would answer in place of this one.
    const chrome = Bun.spawn([program, "--headless=new", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"],
      { env: process.env, stdout: "ignore", stderr: "ignore" });
    const portFile = join(profile, "DevToolsActivePort");
    const started = Date.now();
    let url: string | undefined;
    while (!url) {
      const port = existsSync(portFile) ? readFileSync(portFile, "utf8").split("\n")[0] : "";
      const targets = (port ? await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json()).catch(() => []) : []) as { type: string; webSocketDebuggerUrl: string }[];
      url = targets.find((t) => t.type === "page")?.webSocketDebuggerUrl;
      if (!url && Date.now() - started > WAIT_MS) {
        chrome.kill();
        throw new Error("Chrome offered no page to control");
      }
      if (!url) await Bun.sleep(200);
    }
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      socket.addEventListener("open", resolve);
      socket.addEventListener("error", () => reject(new Error("Chrome refused the debugging connection")));
    });
    const browser = new Browser(chrome, profile, socket);
    await browser.send("Page.enable");
    await browser.send("WebAuthn.enable");
    const { authenticatorId } = await browser.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
    });
    // The service refuses a counter it has seen before, so the counter is the time.
    const credential = { ...passkey, isResidentCredential: true, signCount: Math.floor(Date.now() / 1000) };
    await browser.send("WebAuthn.addCredential", { authenticatorId, credential });
    return browser;
  }

  private send(method: string, params: object = {}): Promise<any> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }

  /** Runs JavaScript in the page. It counts as the person's own action, which a passkey needs. */
  async run<T>(expression: string): Promise<T | undefined> {
    const { result } = await this.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, userGesture: true });
    return result.value as T | undefined;
  }

  async goto(url: string): Promise<void> {
    await this.send("Page.navigate", { url });
  }

  text(): Promise<string | undefined> {
    return this.run<string>("document.body?.innerText ?? ''");
  }

  /** Waits for a button with this name and presses it. */
  async press(name: string): Promise<void> {
    const started = Date.now();
    const click = `(() => { const b = [...document.querySelectorAll("button, input[type=submit]")].find((e) => (e.innerText || e.value || "").trim() === ${JSON.stringify(name)}); b?.click(); return b !== undefined; })()`;
    while ((await this.run<boolean>(click)) !== true) {
      if (Date.now() - started > WAIT_MS) throw new Error(`no button "${name}" on this page:\n${await this.text()}`);
      await Bun.sleep(250);
    }
  }

  /** Waits until the page's text matches, and returns the match. */
  async waitFor(pattern: RegExp): Promise<RegExpMatchArray> {
    const started = Date.now();
    for (;;) {
      const text = (await this.text()) ?? "";
      const match = text.match(pattern);
      if (match) return match;
      if (Date.now() - started > WAIT_MS) throw new Error(`the page never showed ${pattern}:\n${text}`);
      await Bun.sleep(250);
    }
  }

  /** Waits until Chrome has ended, because it writes into its folder until then. */
  async close(): Promise<void> {
    this.socket.close();
    this.chrome.kill();
    await this.chrome.exited;
    rmSync(this.profile, { recursive: true, force: true });
  }
}
