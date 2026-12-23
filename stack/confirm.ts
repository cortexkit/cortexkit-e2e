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

  const setup = new Terminal("./ck setup operator-prompt");
  const said = await setup.whole();
  check("`ck setup operator-prompt` says that the account needs a password", advice.test(said), said);

  const password = randomBytes(12).toString("hex");
  must(`sudo chpasswd <<< '${USER}:${password}'`);
  return password;
}
