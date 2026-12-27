/**
 * Reads a chat as the apps do: Chat Views (occipital) serves it as one list of entries.
 * Its docs/chat-list.md describes them.
 */
type Json = Record<string, any>;
type Call = (module: string, method: string, params: Json) => Promise<Json>;

export interface Chat {
  entries: Json[];
  /** The chat's own state, or the refusal if it couldn't be read. For messages about a failed check. */
  state: unknown;
}

/** The newest entries in the order in which a person sees them; waiting messages have no place and come last. */
export async function readChat(call: Call, session: string, harness: string): Promise<Chat> {
  const answer = await call("occipital", "session.chat_read", { session, harness, count: 200 });
  const all = (answer.result?.entries ?? []) as Json[];
  const entries = all
    .filter((e) => e.kind !== "chat" && e.state !== "withdrawn")
    .sort((a, b) => (a.place ?? "~") < (b.place ?? "~") ? -1 : 1);
  return { entries, state: answer.result ? all.find((e) => e.kind === "chat")?.content : answer.error };
}

/** What the agent told the person after the message with that id. */
export function saidAfter(chat: Chat, clientMessageId: string): string[] {
  const asked = chat.entries.findIndex((e) => e.id === clientMessageId);
  return asked < 0 ? [] : chat.entries.slice(asked + 1).filter((e) => e.kind === "say").map((e) => String(e.content?.text));
}
