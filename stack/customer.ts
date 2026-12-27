/**
 * What must work on a new customer's computer without anybody setting it up. Each of these was, or
 * could have been, on in our own computers only because one of us once typed a command. So this
 * file never turns anything on: a check that needs a hand is a finding.
 */
import { createHash } from "node:crypto";

import { must, shell, USER } from "./computer.js";

type Json = Record<string, any>;
type Check = (what: string, ok: boolean, detail?: string) => void;

const json = (command: string): Json => {
  const { output } = shell(`${command} 2>/dev/null`, USER);
  try {
    return JSON.parse(output) as Json;
  } catch {
    return { unreadable: output.slice(0, 500) };
  }
};

/** Asks until `fine` accepts the answer, and returns the last answer if it never does. */
async function eventually(limitMs: number, ask: () => string, fine: (answer: string) => boolean): Promise<string | undefined> {
  for (const started = Date.now(); ;) {
    const answer = ask();
    if (fine(answer)) return undefined;
    if (Date.now() - started > limitMs) return answer || "no answer";
    await Bun.sleep(2_000);
  }
}

// These modules run other people's programs. The service gives such a module none of the permissions
// that its manifest declares, even when its own program comes from CortexKit.
const HOSTS_OTHER_CODE = ["thalamus-harness", "mcp-stdio-adapter"];

export async function newCustomer(check: Check, modules: string[]): Promise<void> {
  // The service ignores a module's declared permissions unless its record says `first_party`. The
  // message bus and other plumbing declare none, and then the service leaves `first_party` out.
  const nothing = createHash("sha256").update("{}").digest("hex");
  const unmarked = modules.filter((name) => {
    const { catalog } = json(`./ck module status ${name} --json`);
    if (catalog?.requested_declarations_digest === nothing) return false;
    if (HOSTS_OTHER_CODE.includes(name) && catalog?.hosts_third_party_code === true) return false;
    return !(catalog?.first_party && catalog.requested_declarations_digest === catalog.effective_declarations_digest);
  });
  check("every module that declares permissions is recognized as CortexKit's own", unmarked.length === 0, unmarked.join(", "));

  // Backup and Restore saves only the folders that have this list in them.
  const unsaved = must(`cd ~/.local/share/cortexkit && for store in */*.db; do folder=$(dirname "$store"); test -e "$folder/engram-catalog.json" || echo "$folder"; done | sort -u`, USER).trim();
  check("every module's data is on the list for backups", unsaved === "", unsaved);

  // Usage Limits called itself healthy while the vault refused it every sign-in.
  const refused = modules.flatMap((name) => shell(`./ck health ${name} --verbose`, USER).output.split("\n").filter((line) => /not[ _-](granted|permitted|authorized)|grant_absent|permission[ _]denied/i.test(line)).map((line) => `${name}: ${line.trim()}`));
  check("no module says that another one refuses it", refused.length === 0, refused.join("\n"));

  // Without these connections to the message bus, tool cards come late, and nothing else shows it.
  const chats = must("./ck health occipital --verbose", USER);
  check("Chat Views reads from the message bus", /^ *connected: enabled/m.test(chats) && /^ *readerAttached: enabled/m.test(chats));

  const cards = must("./ck health cingulate --verbose", USER);
  check("Approvals is connected to the message bus", /bus_connected: (1|enabled)/.test(cards));

  const { kinds = [] } = json("./ck projects kind list --json");
  check("the kinds of projects are offered", (kinds as Json[]).length > 0);
  const log = json("./ck projects log status --json");
  check("the registry of projects is written to the message hub", log.state === "enabled" && log.hubReady === true && log.lastError === null, log.lastError === null ? "" : JSON.stringify(log));

  const phone = must("./ck auth secret phone-gate status", USER);
  check("the Credential Vault takes approvals from this computer and the phone", !/\boff\b/.test(phone), phone);

  // A spending limit counts only calls through keys that are known to cost money.
  must("printf not-a-real-key > paid.txt && ./ck auth put --id apikey:mistral --payload-file paid.txt", USER);
  const unpaid = await eventually(60_000, () => JSON.stringify(json("./ck auth list --json")), (answer) => /apikey:mistral[^}]*metered_api|metered_api[^}]*apikey:mistral/.test(answer));
  check("a new key counts as pay per use, so a spending limit sees it", unpaid === undefined, unpaid?.slice(0, 600));
  must("./ck auth remove --id apikey:mistral; rm -f paid.txt", USER);

  // An invalid key is enough: the provider's refusal proves that Usage Limits could read it.
  must("printf not-a-real-key > limits.txt && ./ck auth put --id apikey:openrouter --payload-file limits.txt", USER);
  const missing = await eventually(120_000, () => JSON.stringify(json("./ck --json quota openrouter")), (answer) => /credential_(rejected|unusable)/.test(answer));
  check("Usage Limits sees a new key without being given access to it", missing === undefined, missing?.slice(0, 600));
  must("./ck auth remove --id apikey:openrouter; rm -f limits.txt", USER);
}
