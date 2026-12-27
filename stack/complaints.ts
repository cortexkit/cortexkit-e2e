/**
 * What the modules' logs say about each other.
 *
 * Every module's own tests can be green while two modules disagree about the form of a call or
 * its answer, because each side's stand-in for the other shares the mistake. With all the real
 * modules running, the disagreement shows in a log, whichever pair it is.
 */

export interface Complaint {
  module: string;
  /** The line without its time, colours and changing numbers, so repeats count as one. */
  text: string;
  count: number;
  /** The words that show two modules misunderstanding each other, when there are any. */
  misunderstanding?: string;
}

/** A complaint that isn't a fault, or is one its owner knows about. */
export interface KnownComplaint {
  module: string;
  pattern: RegExp;
  why: string;
}

export const KNOWN_COMPLAINTS: readonly KnownComplaint[] = [
  {
    module: "astrocyte",
    pattern: /catalog discovery refused .*catalog_first_release_pending/,
    why: "Astrocyte doesn't know Fusiform's code for a first catalog that is still loading; it recovers. Reported 22 December 2026.",
  },
  {
    module: "aft",
    pattern: /data layer meaning fill failed .*The Local AI Engine isn't installed/,
    why: "A computer without a graphics card has no Local AI Engine, so there is nothing to fill. Reported 27 December 2026.",
  },
  {
    module: "prefrontal",
    pattern: /reclaim deferred: .*candidate refused: ResumeRetention/,
    why: "Prefrontal keeps a finished worker's folder for a while, so that the worker can go on in it. Reported 27 December 2026.",
  },
];

// Codes and words that a module uses when it can't make sense of what another one sent or asked.
// They are wrong at any time, also during the start, when refusals such as "not ready" are normal.
const MISUNDERSTANDING =
  /\b(?:unknown_(?:method|op|operation|field|variant|kind)|unknown (?:field|variant|method)|missing field|missing_field|invalid_(?:request|reply|response|params)|(?:reply|response|answer)_unreadable|unsupported_(?:version|protocol|schema)|check the producer's protocol version|deserializ\w*|could not (?:decode|parse)|failed to (?:decode|parse)|panicked)\b/i;

const LEVEL = /\b(?:WARN|ERROR|warning:|panicked)\b/;

export function normalize(line: string): string {
  return line
    .replace(/\x1b\[[0-9;]*m/g, "")
    .replace(/\b\d{4}-\d\d-\d\d[T ][\d:.]+Z?\s*/g, "")
    .replace(/\b(?:elapsed_ms|duration_ms|corr|connection_id|pid)=[\d.]+/g, (field) => `${field.split("=")[0]}=N`)
    .replace(/\b(attempt|release|in) \d+(?=[\s/s:]|$)/g, "$1 N")
    .trim();
}

/** The warnings and errors in one module's log lines. */
export function complaintsIn(module: string, lines: readonly string[]): Complaint[] {
  const byText = new Map<string, Complaint>();
  for (const line of lines) {
    if (!LEVEL.test(line)) continue;
    const text = normalize(line);
    const seen = byText.get(text);
    if (seen) seen.count += 1;
    else byText.set(text, { module, text, count: 1, misunderstanding: MISUNDERSTANDING.exec(text)?.[0] });
  }
  return [...byText.values()];
}

export function isKnown(complaint: Complaint, known: readonly KnownComplaint[] = KNOWN_COMPLAINTS): boolean {
  return known.some((entry) => entry.module === complaint.module && entry.pattern.test(complaint.text));
}
