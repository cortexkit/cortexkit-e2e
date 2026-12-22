/**
 * Sends one request to a module and prints its answer as JSON. chat.ts runs it as the test user,
 * because only that user may connect to that user's daemon.
 *
 *   bun call.js <connection file> <harness> <session> <module> <method> <params JSON>
 *
 * With the harness that the test daemon was started with, the daemon presents the caller to the
 * module as the Alfonso app.
 */
import { SubcClient, SubcError } from "@cortexkit/subc-client";

const [connectionFile, harness, session, module, method, params] = process.argv.slice(2) as [string, string, string, string, string, string];
const client = await SubcClient.connect({ connectionFile });
try {
  const result = await client.call(module, method, JSON.parse(params), {
    identity: { project_root: process.env.HOME!, harness, session },
    timeoutMs: 120_000,
  });
  console.log(JSON.stringify({ result }));
} catch (error) {
  const refusal = error instanceof SubcError ? { code: error.code, detail: error.detail } : {};
  console.log(JSON.stringify({ error: { message: error instanceof Error ? error.message : String(error), ...refusal } }));
} finally {
  client.close();
}
