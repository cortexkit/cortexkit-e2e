/**
 * Signs the test computer in to the tests' own CortexKit account with its passkey, and removes the
 * computer from the account again. Real account service, real browser; the passkey arrives on
 * standard input of the run and is never written to a file.
 */
import { must, USER } from "./computer.js";
import { Browser, type Passkey } from "./browser.js";
import { Terminal } from "./terminal.js";

export interface TestAccount { id: string; passkey: Passkey; chrome: string }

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
    await browser.close();
  }
}

export async function signIn(account: TestAccount): Promise<void> {
  await withPasskey(account, `./ck account login --pair --method passkey --no-browser --json --account ${account.id}`);
}

export interface AppSignIn { token: string; context?: string }

/** Signs in once for the app: a short-lived token, which a new device needs to join the account. */
export async function signInForApp(account: TestAccount): Promise<AppSignIn> {
  // The command writes the token only into a file.
  must("umask 077; rm -rf ~/app-token; mkdir ~/app-token", USER);
  try {
    const terminal = new Terminal("./ck account human-token --method passkey --no-browser --output app-token/token --signin-context-output app-token/context");
    const [link] = await terminal.waitFor(/https:\/\/[^\s"]+/);
    const browser = await Browser.open(account.chrome, account.passkey);
    try {
      await browser.goto(link);
      await browser.press("Continue with passkey");
      const [code] = await browser.waitFor(/^\d{8}$/m);
      terminal.type(code);
      await terminal.end();
    } finally {
      await browser.close();
    }
    return { token: must("cat app-token/token", USER).trim(), context: must("cat app-token/context 2>/dev/null || true", USER).trim() || undefined };
  } finally {
    must("rm -rf ~/app-token", USER);
  }
}

/**
 * Takes the computer out of the account, so runs don't fill it up (50 devices at most). The
 * account and Connected Devices each keep a separate record of the computer, so both are removed.
 */
export async function removeThisComputer(): Promise<void> {
  const { computer } = JSON.parse(must("./ck account status --json", USER)) as { computer: { key_id: string } };
  await new Terminal(`./ck account devices remove ${computer.key_id}`).end();

  // The command wants the full public key, which only Connected Devices' own store shows.
  const read = `import os, sqlite3; print(sqlite3.connect("file:" + os.path.expanduser("~/.local/share/cortexkit/callosum/store.db") + "?mode=ro", uri=True).execute("SELECT public_key_hex FROM fed_identity").fetchone()[0])`;
  const key = must(`python3 -c '${read}'`, USER).trim();
  const terminal = new Terminal(`./ck callosum devices remove ${key}`);
  const [code] = await terminal.waitFor(/\b\d{4}-\d{4}-\d{4}\b/);
  terminal.type(code);
  await terminal.end();
}
