/**
 * Alfonso for Android without its screens: a second device of the account, played through
 * `phone-probe` from cortexkit/alfonso-android, whose commands are what a person does on the phone.
 * No Android holds its keys, so it can't prove that it is the genuine app.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { must, USER } from "./computer.js";
import { PairedApp } from "./paired-app.js";
import type { AppSignIn } from "./sign-in.js";
import { MARK } from "./stand-in.js";

type Json = Record<string, any>;
type Check = (what: string, ok: boolean, detail?: string) => void;
/** Sends the Fonso a message and checks what it says. */
type Ask = (what: string, message: string, expected: (answer: string) => boolean, waitMs?: number) => Promise<void>;

export class Phone extends PairedApp {
  protected override readonly deviceClass = "phone";
  private readonly folder = mkdtempSync(join(tmpdir(), "ck-stack-phone-"));

  constructor(private readonly program: string) {
    super([program, "--log", "stack-phone.log"]);
  }

  private open(): Promise<Json> {
    return this.request("open", { folder: this.folder, check: "yes" }).done;
  }

  override async join(accountId: string, signIn: AppSignIn): Promise<void> {
    await this.open();
    await super.join(accountId, signIn);
  }

  /** What Android does to an app in the background, and the person opening it again. */
  async killAndOpen(): Promise<string> {
    this.process.kill("SIGKILL");
    await this.process.exited;
    this.start([this.program, "--log", "stack-phone.log"]);
    return (await this.open()).standing as string;
  }

  /** The page once `condition` holds. */
  async wait(page: string, condition: Json, limitMs = 90_000): Promise<Json> {
    return (await this.request("wait", { page, until: condition, timeout_ms: limitMs }).done).page as Json;
  }

  tap(op: "answer" | "decline", members: Json): Promise<Json> {
    return this.request(op, { ...members, timeout_ms: 90_000 }).done;
  }

  override async leave(signIn: () => Promise<AppSignIn>): Promise<void> {
    try {
      await this.request("leave", { timeout_ms: 30_000 }).done;
    } catch (error) {
      const refusal = (error as { refusal?: Json }).refusal;
      if (refusal?.code !== "not_confirmed") throw error;
      // The app can't take itself off the account yet, so the computer does it. The phone hears of it.
      await this.removeFromAccount(signIn);
      await this.request("leave", { timeout_ms: 60_000 }).done;
    }
    this.process.stdin.end();
    await this.process.exited;
  }
}

/** The first day as the person sees it on the phone. `fonso` is the name of a hired one that is idle. */
export async function onThePhone(check: Check, phone: Phone, fonso: string, ask: Ask): Promise<void> {
  const problem = async (part: () => Promise<unknown>): Promise<string> => part().then(() => "", (reason) => String(reason).slice(0, 1_500));
  const step = async (what: string, part: () => Promise<unknown>): Promise<void> => {
    const error = await problem(part);
    check(`phone: ${what}`, error === "", error);
  };
  const answerQuestion = async (): Promise<void> => {
    const { rows } = await phone.wait("bell", { questions: 1 });
    const row = (rows as Json[]).find((one) => one.kind === "question" && String(one.words).includes("page's title"));
    if (!row) throw new Error(`the question isn't in the bell: ${JSON.stringify(rows)}`);
    const { end } = await phone.tap("answer", { question: row.id, option: MARK.choice });
    if (end !== "answered") throw new Error(`the answer ended with ${end}`);
  };
  const saysTheAnswer = (answer: string): boolean => answer === `The person says: ${MARK.choice}`;

  await step("the home page shows the Fonso at rest", () => phone.wait("home", { fonso, is: "idle" }));
  await Promise.all([
    step("a question is answered from the phone", answerQuestion),
    ask("phone: the Fonso gets that answer", `${MARK.question}: please ask me something.`, saysTheAnswer),
  ]);

  await Promise.all([
    step("a question that was open while the computer restarted is answered afterwards", async () => {
      await phone.wait("bell", { questions: 1 });
      must("systemctl --user restart cortexkit-subc.service", USER);
      // Until the phone notices, its page is still the one from before the restart.
      await Bun.sleep(10_000);
      await answerQuestion();
    }),
    ask("phone: the Fonso gets that answer, too", `${MARK.question}: please ask me something.`, saysTheAnswer, 300_000),
  ]);

  must(`rm -f /var/tmp/${MARK.declined}`, USER);
  await Promise.all([
    step("an app that can't prove itself may decline a command but not allow it", async () => {
      const { rows } = await phone.wait("bell", { approvals: 1 });
      const card = (rows as Json[]).find((one) => one.kind === "approval");
      if (!card) throw new Error(`the approval isn't in the bell: ${JSON.stringify(rows)}`);
      const allowed = await problem(() => phone.tap("answer", { approval: card.id, option: "run_once" }));
      await phone.tap("decline", { approval: card.id });
      if (!/phone_not_accepted|nothing_approved/.test(allowed)) throw new Error(`allowing it ended with: ${allowed || "allowed"}`);
    }),
    ask("phone: the Fonso reads that the command was declined", `${MARK.declined}: please write a file in /var/tmp.`, (a) => a.includes("Sandbox escape declined")),
  ]);

  await step("the app comes back after Android has ended it", async () => {
    const standing = await phone.killAndOpen();
    if (standing !== "ready") throw new Error(`the phone is ${standing}`);
    await phone.wait("home", { fonso, is: "idle" });
  });
}
