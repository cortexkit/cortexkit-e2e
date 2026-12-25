/**
 * "Verify it's you" on a computer without a screen: the person types their account's password into
 * the terminal. A rented server's account usually has none, only a key and `sudo` without a
 * password, so somebody has to say that one is missing before the first question can't be answered.
 */
import { randomBytes } from "node:crypto";

import { must, USER } from "./computer.js";
import { Terminal } from "./terminal.js";

type Check = (what: string, ok: boolean, detail?: string) => void;

/** Sets the question up and returns the password that answers it. */
export async function setUpConfirmation(check: Check): Promise<string> {
  const advice = new RegExp(`has no password.*sudo passwd ${USER}`);
  check("Setup says that the account needs a password", advice.test(must("cat setup.log", USER)));

  const { said } = await new Terminal("./ck setup operator-prompt").converse([[/Choose an answer \[\d+\]: /, "1"]], 60_000);
  check("`ck setup operator-prompt` says that the account needs a password", advice.test(said), said);

  const password = randomBytes(12).toString("hex");
  must(`sudo chpasswd <<< '${USER}:${password}'`);
  const again = await new Terminal("./ck setup operator-prompt").converse([[/Choose an answer \[\d+\]: /, "1"], [/Password[^\n]*: ?/, password]], 60_000);
  check("with a password, the same command sets \"Verify it's you\" up", again.exitCode === 0 && /Verify it's you(: set up| is already set up)/.test(again.said), again.said);
  return password;
}
