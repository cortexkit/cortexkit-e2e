import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { mkdirSync } from "node:fs";
import { join, relative } from "node:path";

import { LLMock } from "@copilotkit/aimock";

import {
  canonicalJson,
  DurableJournal,
  sha256,
  writeDurableBytes,
  type JournalRecord,
  type JsonRecord,
} from "./durable.js";
import {
  isProcessDeathProof,
  MAX_PROCESS_EXECUTABLE_BYTES,
  type ProcessDeathProof,
  type ProcessIdentity,
} from "./linux-process.js";

export type EpisodeState =
  | "Armed"
  | "Matched"
  | "HandlerEntered"
  | "Held"
  | "Released"
  | "DeliveryStarted"
  | "DeliveryComplete"
  | "AbandonAuthorized"
  | "Abandoned"
  | "AbortAuthorized"
  | "AbortedBeforeDelivery"
  | "DeliveryAmbiguous"
  | "DeliveryFailedBeforeStart"
  | "Disarmed";

type EpisodeDecision = "release" | "abandon" | "abort";

export interface ChaosEpisodeSpec {
  actionId: string;
  episode: number;
  promptMarker: string;
  expectedTarget?: ProcessIdentity;
}

interface CapturedBytes extends JsonRecord {
  ordinal: number;
  path: string;
  sha256: string;
  size: number;
}

interface Episode {
  spec: ChaosEpisodeSpec;
  state: EpisodeState;
  response?: ServerResponse;
  actionIdentityDigest: string;
  requestDigest?: string;
  requestPath?: string;
  heldPromise: Promise<void>;
  resolveHeld: () => void;
  decisionPromise: Promise<EpisodeDecision>;
  resolveDecision: (decision: EpisodeDecision) => void;
  closePromise: Promise<void>;
  resolveClose: () => void;
  closeObserved: boolean;
  upstreamAbort?: AbortController;
}

const ALLOWED_TRANSITIONS: Record<EpisodeState, EpisodeState[]> = {
  Armed: ["Matched", "Disarmed"],
  Matched: ["HandlerEntered", "Disarmed"],
  HandlerEntered: ["Held", "Disarmed"],
  Held: ["Released", "AbandonAuthorized", "AbortAuthorized"],
  Released: ["DeliveryStarted", "DeliveryFailedBeforeStart"],
  DeliveryStarted: ["DeliveryComplete", "DeliveryAmbiguous"],
  DeliveryComplete: [],
  AbandonAuthorized: ["Abandoned"],
  Abandoned: [],
  AbortAuthorized: ["AbortedBeforeDelivery"],
  AbortedBeforeDelivery: [],
  DeliveryAmbiguous: [],
  DeliveryFailedBeforeStart: [],
  Disarmed: [],
};

const EPISODE_STATES = new Set<EpisodeState>(Object.keys(ALLOWED_TRANSITIONS) as EpisodeState[]);
const NON_STATE_JOURNAL_KINDS = new Set([
  "ClientClosedWhileHeld",
  "DuplicateRejected",
  "ProxyError",
  "UnarmedRequestRejected",
]);

const TERMINAL_STATES = new Set<EpisodeState>([
  "DeliveryComplete",
  "Abandoned",
  "AbortedBeforeDelivery",
  "DeliveryAmbiguous",
  "DeliveryFailedBeforeStart",
  "Disarmed",
]);

function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

async function readBody(request: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks);
}

function hasPromptWithoutToolResult(raw: Buffer, marker: string): boolean {
  try {
    const parsed = JSON.parse(raw.toString("utf8")) as { messages?: Array<{ role?: string; content?: unknown }> };
    const messages = parsed.messages ?? [];
    const matches = messages.some(
      (message) => message.role === "user" && typeof message.content === "string" && message.content.includes(marker),
    );
    return matches && !messages.some((message) => message.role === "tool");
  } catch {
    return false;
  }
}

const PROCESS_IDENTITY_KEYS = [
  "executable",
  "executableDevice",
  "executableInode",
  "executableSha256",
  "executableSize",
  "verifiedContainerId",
  "pid",
  "startTicks",
] as const;
const MAX_U64 = 18_446_744_073_709_551_615n;
const MAX_EXECUTABLE_DISPLAY_PATH_BYTES = 4_096 + Buffer.byteLength(" (deleted)", "utf8");

function isCanonicalUnsigned(value: unknown, allowZero: boolean): value is string {
  if (typeof value !== "string" || !/^(0|[1-9]\d*)$/.test(value) || value.length > 20) return false;
  const parsed = BigInt(value);
  return parsed <= MAX_U64 && (allowZero || parsed > 0n);
}

function parseProcessIdentity(value: unknown, recordSequence: number): ProcessIdentity | undefined {
  if (value === undefined) return undefined;
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`invalid expectedTarget at journal record ${recordSequence}`);
  }
  const candidate = value as Record<string, unknown>;
  const keys = Object.keys(candidate).sort();
  if (canonicalJson(keys) !== canonicalJson([...PROCESS_IDENTITY_KEYS].sort())) {
    throw new Error(`incomplete expectedTarget at journal record ${recordSequence}`);
  }
  const pathBytes = typeof candidate.executable === "string" ? Buffer.byteLength(candidate.executable, "utf8") : 0;
  if (
    !Number.isSafeInteger(candidate.pid) ||
    (candidate.pid as number) <= 0 ||
    (candidate.pid as number) > 2_147_483_647 ||
    !isCanonicalUnsigned(candidate.startTicks, false) ||
    !isCanonicalUnsigned(candidate.executableDevice, true) ||
    !isCanonicalUnsigned(candidate.executableInode, false) ||
    !Number.isSafeInteger(candidate.executableSize) ||
    (candidate.executableSize as number) < 0 ||
    (candidate.executableSize as number) > MAX_PROCESS_EXECUTABLE_BYTES ||
    typeof candidate.executable !== "string" ||
    !candidate.executable.startsWith("/") ||
    pathBytes === 0 ||
    pathBytes > MAX_EXECUTABLE_DISPLAY_PATH_BYTES ||
    candidate.executable.includes("\0") ||
    typeof candidate.executableSha256 !== "string" ||
    !/^[a-f0-9]{64}$/.test(candidate.executableSha256) ||
    (candidate.verifiedContainerId !== null &&
      (typeof candidate.verifiedContainerId !== "string" ||
        !/^(?:containerd|cri-o|docker):\/\/[a-f0-9]{64}$/.test(candidate.verifiedContainerId)))
  ) {
    throw new Error(`invalid expectedTarget at journal record ${recordSequence}`);
  }
  return candidate as unknown as ProcessIdentity;
}

function sameIdentity(left: ProcessIdentity, right: ProcessIdentity): boolean {
  return (
    left.pid === right.pid &&
    left.startTicks === right.startTicks &&
    left.executableDevice === right.executableDevice &&
    left.executableInode === right.executableInode &&
    left.executableSize === right.executableSize &&
    left.executableSha256 === right.executableSha256 &&
    left.verifiedContainerId === right.verifiedContainerId
  );
}

export class ChaosAimock {
  readonly journal: DurableJournal;
  readonly providerTraffic: DurableJournal;
  private readonly backend: LLMock;
  private readonly server: Server;
  private readonly episodes: Episode[] = [];
  private readonly handlerTasks = new Set<Promise<void>>();
  private requestCounter = 0;
  private responseCounter = 0;
  private stopped = false;
  private stopping = false;
  private stopTask?: Promise<void>;
  private boundUrl?: string;

  private constructor(
    private readonly specimenRoot: string,
    private readonly serviceRoot: string,
    private readonly promptMarker: string,
    backend: LLMock,
    server: Server,
  ) {
    this.backend = backend;
    this.server = server;
    mkdirSync(serviceRoot, { recursive: true });
    this.journal = new DurableJournal(join(serviceRoot, "aimock-episodes.jsonl"));
    this.providerTraffic = new DurableJournal(join(serviceRoot, "provider-traffic.jsonl"));
  }

  get url(): string {
    if (!this.boundUrl) throw new Error("chaos aimock has not bound its proxy port");
    return this.boundUrl;
  }

  static async start(specimenRoot: string, promptMarker: string, filePath: string): Promise<ChaosAimock> {
    const backend = new LLMock();
    backend.on({ userMessage: promptMarker, hasToolResult: true }, (request) => {
      const toolResult = [...request.messages].reverse().find((message) => message.role === "tool");
      return { content: `DONE[${promptMarker}] ${JSON.stringify(toolResult?.content ?? "")}` };
    });
    backend.on(
      { userMessage: promptMarker, hasToolResult: false },
      {
        toolCalls: [
          {
            id: `call_${sha256(promptMarker).slice(0, 12)}`,
            name: "read",
            arguments: { filePath },
          },
        ],
      },
    );
    await backend.start();

    let instance: ChaosAimock;
    const server = createServer((request, response) => {
      const task = instance
        .handle(request, response)
        .catch((error) => {
          instance.journal.append("ProxyError", { error: (error as Error).message });
          if (!response.headersSent) response.writeHead(502, { "content-type": "application/json" });
          if (!response.destroyed) response.end(JSON.stringify({ error: "chaos aimock proxy failed" }));
        })
        .finally(() => instance.handlerTasks.delete(task));
      instance.handlerTasks.add(task);
    });
    const serviceRoot = join(specimenRoot, "aimock");
    instance = new ChaosAimock(specimenRoot, serviceRoot, promptMarker, backend, server);
    try {
      instance.replayJournal();
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => {
          server.off("error", reject);
          resolve();
        });
      });
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("chaos aimock did not bind a TCP port");
      instance.boundUrl = `http://127.0.0.1:${address.port}`;
      return instance;
    } catch (error) {
      instance.providerTraffic.close();
      instance.journal.close();
      await backend.stop();
      throw error;
    }
  }

  private createEpisode(spec: ChaosEpisodeSpec, actionIdentityDigest?: string): Episode {
    const held = deferred<void>();
    const decision = deferred<EpisodeDecision>();
    const closed = deferred<void>();
    return {
      spec,
      state: "Armed",
      actionIdentityDigest: actionIdentityDigest ?? sha256(
        canonicalJson({ actionId: spec.actionId, episode: spec.episode, promptMarker: spec.promptMarker }),
      ),
      heldPromise: held.promise,
      resolveHeld: () => held.resolve(),
      decisionPromise: decision.promise,
      resolveDecision: decision.resolve,
      closePromise: closed.promise,
      resolveClose: () => closed.resolve(),
      closeObserved: false,
    };
  }

  private replayJournal(): void {
    const records = this.journal.records();
    for (const record of records) {
      if (!EPISODE_STATES.has(record.kind as EpisodeState)) {
        if (!NON_STATE_JOURNAL_KINDS.has(record.kind)) {
          throw new Error(`unknown chaos aimock journal record ${record.seq}: ${record.kind}`);
        }
        continue;
      }

      const state = record.kind as EpisodeState;
      const actionId = record.actionId;
      const episodeNumber = record.episode;
      const promptMarker = record.promptMarker;
      const digest = record.actionIdentityDigest;
      if (
        typeof actionId !== "string" ||
        !Number.isSafeInteger(episodeNumber) ||
        (episodeNumber as number) < 0 ||
        typeof promptMarker !== "string" ||
        typeof digest !== "string"
      ) {
        throw new Error(`invalid chaos aimock episode identity at journal record ${record.seq}`);
      }
      if (promptMarker !== this.promptMarker) {
        throw new Error(`chaos aimock journal marker mismatch at record ${record.seq}`);
      }
      const existing = this.episodes.find(
        (candidate) => candidate.spec.actionId === actionId && candidate.spec.episode === episodeNumber,
      );
      if (state === "Armed") {
        if (existing) throw new Error(`duplicate Armed history for ${actionId}/${episodeNumber}`);
        if (this.episodes.some((episode) => !TERMINAL_STATES.has(episode.state))) {
          throw new Error(`Armed history overlaps a nonterminal episode at record ${record.seq}`);
        }
        const spec: ChaosEpisodeSpec = {
          actionId,
          episode: episodeNumber as number,
          promptMarker,
          expectedTarget: parseProcessIdentity(record.expectedTarget, record.seq),
        };
        const expectedDigest = sha256(canonicalJson({ actionId, episode: episodeNumber, promptMarker }));
        if (digest !== expectedDigest || record.previous !== undefined) {
          throw new Error(`invalid Armed history for ${actionId}/${episodeNumber}`);
        }
        this.episodes.push(this.createEpisode(spec, digest));
        continue;
      }

      if (!existing) throw new Error(`transition ${state} has no Armed history at record ${record.seq}`);
      if (record.previous !== existing.state || !ALLOWED_TRANSITIONS[existing.state].includes(state)) {
        throw new Error(`illegal replay transition ${String(record.previous)} -> ${state} at record ${record.seq}`);
      }
      const replayedTarget = parseProcessIdentity(record.expectedTarget, record.seq);
      if (
        digest !== existing.actionIdentityDigest ||
        canonicalJson(replayedTarget ?? null) !== canonicalJson(existing.spec.expectedTarget ?? null)
      ) {
        throw new Error(`episode identity drift at journal record ${record.seq}`);
      }
      if (record.requestDigest !== undefined) {
        if (typeof record.requestDigest !== "string") {
          throw new Error(`invalid request digest at journal record ${record.seq}`);
        }
        if (existing.requestDigest !== undefined && existing.requestDigest !== record.requestDigest) {
          throw new Error(`request digest drift at journal record ${record.seq}`);
        }
        existing.requestDigest = record.requestDigest;
      }
      const requestPath = (record.request as { path?: unknown } | undefined)?.path;
      if (typeof requestPath === "string") existing.requestPath = requestPath;
      existing.state = state;
      if (state === "Held") existing.resolveHeld();
    }

    for (const episode of this.episodes) this.recoverEpisode(episode);
    const nonterminal = this.episodes.find((episode) => !TERMINAL_STATES.has(episode.state));
    if (nonterminal) {
      throw new Error(
        `startup recovery left episode ${nonterminal.spec.actionId}/${nonterminal.spec.episode} in ${nonterminal.state}`,
      );
    }
    this.restoreTrafficOrdinals(this.providerTraffic.records());
  }

  private recoverEpisode(episode: Episode): void {
    const reason = "startup recovery after orphan nonterminal episode";
    if (episode.state === "Armed" || episode.state === "Matched" || episode.state === "HandlerEntered") {
      this.transition(episode, "Disarmed", { reason });
    } else if (episode.state === "Held") {
      this.transition(episode, "AbortAuthorized", { reason });
      this.transition(episode, "AbortedBeforeDelivery", { reason });
    } else if (episode.state === "AbortAuthorized") {
      this.transition(episode, "AbortedBeforeDelivery", { reason });
    } else if (episode.state === "AbandonAuthorized") {
      this.transition(episode, "Abandoned", { reason });
    } else if (episode.state === "Released") {
      this.transition(episode, "DeliveryFailedBeforeStart", { reason });
    } else if (episode.state === "DeliveryStarted") {
      this.transition(episode, "DeliveryAmbiguous", { reason });
    }
  }

  private restoreTrafficOrdinals(records: JournalRecord[]): void {
    for (const record of records) {
      const requestOrdinal = record.kind === "RequestCaptured"
        ? record.ordinal
        : (record.request as { ordinal?: unknown } | undefined)?.ordinal;
      const responseOrdinal = (record.response as { ordinal?: unknown } | undefined)?.ordinal;
      if (typeof requestOrdinal === "number" && Number.isSafeInteger(requestOrdinal)) {
        this.requestCounter = Math.max(this.requestCounter, requestOrdinal);
      }
      if (typeof responseOrdinal === "number" && Number.isSafeInteger(responseOrdinal)) {
        this.responseCounter = Math.max(this.responseCounter, responseOrdinal);
      }
    }
  }

  arm(spec: ChaosEpisodeSpec): void {
    if (this.stopped || this.stopping) throw new Error("cannot arm a stopped chaos aimock");
    if (spec.promptMarker !== this.promptMarker) throw new Error("episode marker does not match service marker");
    if (this.episodes.some((episode) => episode.spec.actionId === spec.actionId && episode.spec.episode === spec.episode)) {
      throw new Error(`duplicate chaos aimock episode ${spec.actionId}/${spec.episode}`);
    }
    if (this.episodes.some((episode) => !TERMINAL_STATES.has(episode.state))) {
      throw new Error("cannot arm another episode while a prior episode is nonterminal");
    }
    const episode = this.createEpisode(spec);
    this.journal.append("Armed", {
      ...spec,
      actionIdentityDigest: episode.actionIdentityDigest,
      expectedTarget: spec.expectedTarget,
    });
    this.episodes.push(episode);
  }

  async waitHeld(actionId: string, episodeNumber: number, timeoutMs: number): Promise<JsonRecord> {
    const episode = this.find(actionId, episodeNumber);
    await Promise.race([
      episode.heldPromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error(`aimock episode did not reach Held: ${actionId}/${episodeNumber}`)), timeoutMs),
      ),
    ]);
    if (episode.state !== "Held") throw new Error(`aimock episode is ${episode.state}, not Held`);
    return this.snapshot(episode);
  }

  release(actionId: string, episodeNumber: number): void {
    const episode = this.requireState(actionId, episodeNumber, "Held");
    this.transition(episode, "Released");
    episode.resolveDecision("release");
  }

  async abandonAfterTargetDeath(
    actionId: string,
    episodeNumber: number,
    targetDeath: ProcessDeathProof,
  ): Promise<void> {
    const episode = this.requireState(actionId, episodeNumber, "Held");
    if (!isProcessDeathProof(targetDeath)) throw new Error("Abandoned requires a process-death proof from the Linux receiver");
    if (!episode.spec.expectedTarget || !sameIdentity(episode.spec.expectedTarget, targetDeath.identity)) {
      throw new Error("process-death proof does not match the episode target");
    }
    this.transition(episode, "AbandonAuthorized", {
      targetDeath: {
        identity: targetDeath.identity,
        outcome: targetDeath.outcome,
        procState: targetDeath.procState,
      },
    });
    episode.response?.destroy();
    if (episode.response) await this.waitClosed(episode, 2_000);
    this.transition(episode, "Abandoned");
    episode.resolveDecision("abandon");
  }

  async abortBeforeDelivery(actionId: string, episodeNumber: number, reason: string): Promise<JsonRecord> {
    const episode = this.requireState(actionId, episodeNumber, "Held");
    this.transition(episode, "AbortAuthorized", { reason });
    episode.response?.destroy();
    if (episode.response) await this.waitClosed(episode, 2_000);
    this.transition(episode, "AbortedBeforeDelivery", { reason });
    episode.resolveDecision("abort");
    return this.snapshot(episode);
  }

  state(actionId: string, episodeNumber: number): JsonRecord {
    return this.snapshot(this.find(actionId, episodeNumber));
  }

  stop(): Promise<void> {
    this.stopTask ??= this.stopInternal();
    return this.stopTask;
  }

  private async stopInternal(): Promise<void> {
    if (this.stopped) return;
    this.stopping = true;
    const errors: unknown[] = [];
    for (const episode of this.episodes) {
      try {
        if (episode.state === "Armed" || episode.state === "Matched" || episode.state === "HandlerEntered") {
          episode.response?.destroy();
          this.transition(episode, "Disarmed", { reason: "service stop before hold" });
        } else if (episode.state === "Held") {
          await this.abortBeforeDelivery(episode.spec.actionId, episode.spec.episode, "service stop");
        } else if (episode.state === "Released") {
          episode.upstreamAbort?.abort();
          episode.response?.destroy();
          if (episode.response) await this.waitClosed(episode, 2_000);
          this.terminal(episode, "DeliveryFailedBeforeStart", { reason: "service stopped before delivery" });
        } else if (episode.state === "DeliveryStarted") {
          episode.upstreamAbort?.abort();
          episode.response?.destroy();
          if (episode.response) await this.waitClosed(episode, 2_000);
          this.terminal(episode, "DeliveryAmbiguous", { reason: "service stopped during delivery" });
        } else if (episode.state === "AbandonAuthorized" || episode.state === "AbortAuthorized") {
          await this.waitTerminal(episode, 2_000);
        }
        if (!TERMINAL_STATES.has(episode.state)) {
          throw new Error(`service stop left episode ${episode.spec.actionId}/${episode.spec.episode} in ${episode.state}`);
        }
      } catch (error) {
        errors.push(error);
      }
    }
    try {
      this.server.closeAllConnections();
      await new Promise<void>((resolve) => this.server.close(() => resolve()));
    } catch (error) {
      errors.push(error);
    }
    const handlerResults = await Promise.allSettled([...this.handlerTasks]);
    for (const result of handlerResults) if (result.status === "rejected") errors.push(result.reason);
    try {
      await this.backend.stop();
    } catch (error) {
      errors.push(error);
    }
    for (const episode of this.episodes) {
      if (!TERMINAL_STATES.has(episode.state)) {
        errors.push(new Error(`episode ${episode.spec.actionId}/${episode.spec.episode} remained ${episode.state} after shutdown`));
      }
    }
    this.providerTraffic.close();
    this.journal.close();
    this.stopped = true;
    this.stopping = false;
    if (errors.length > 0) throw new AggregateError(errors, "chaos aimock shutdown was incomplete");
  }

  private async handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const raw = await readBody(request);
    const captured = this.captureRequest(raw, request.url ?? "/");
    const actionMatch = hasPromptWithoutToolResult(raw, this.promptMarker);
    if (!actionMatch) {
      await this.forward(request, response, raw, undefined, captured);
      return;
    }

    const episode = this.episodes.find((candidate) => candidate.state === "Armed");
    if (!episode) {
      const prior = this.episodes.at(-1);
      const kind = prior ? "DuplicateRejected" : "UnarmedRequestRejected";
      this.journal.append(kind, {
        rejectionKind: kind,
        actionId: prior?.spec.actionId,
        episode: prior?.spec.episode,
        episodeState: prior?.state,
        actionIdentityDigest: prior?.actionIdentityDigest,
        requestDigest: captured.sha256,
        lockedDigest: prior?.requestDigest,
        rawDigestChanged: prior?.requestDigest !== undefined && prior.requestDigest !== captured.sha256,
      });
      const rejection = Buffer.from(JSON.stringify({ error: kind }));
      const capturedRejection = this.captureResponse(rejection, 409, "rejected");
      this.providerTraffic.append("ActionRequestRejected", {
        rejectionKind: kind,
        request: captured,
        response: capturedRejection,
      });
      response.writeHead(409, { "content-type": "application/json" });
      response.end(rejection);
      return;
    }

    episode.response = response;
    episode.requestDigest = captured.sha256;
    episode.requestPath = captured.path;
    this.transition(episode, "Matched", { request: captured });
    this.transition(episode, "HandlerEntered");
    this.transition(episode, "Held");
    episode.resolveHeld();

    response.once("close", () => {
      episode.closeObserved = true;
      episode.resolveClose();
      if (episode.state === "Held") {
        this.journal.append("ClientClosedWhileHeld", {
          ...episode.spec,
          requestDigest: episode.requestDigest,
        });
      } else if (episode.state === "DeliveryStarted" && !response.writableFinished) {
        this.terminal(episode, "DeliveryAmbiguous", { reason: "client closed before finish" });
      }
    });

    const decision = await episode.decisionPromise;
    if (decision !== "release") return;
    if (response.destroyed) {
      this.terminal(episode, "DeliveryFailedBeforeStart", { reason: "client closed before release" });
      return;
    }
    await this.forward(request, response, raw, episode, captured);
  }

  private async forward(
    request: IncomingMessage,
    response: ServerResponse,
    raw: Buffer,
    episode: Episode | undefined,
    capturedRequest: JsonRecord,
  ): Promise<void> {
    const headers = new Headers();
    for (const [name, value] of Object.entries(request.headers)) {
      if (value === undefined || name === "host" || name === "content-length") continue;
      headers.set(name, Array.isArray(value) ? value.join(",") : value);
    }

    let upstream: Response;
    const upstreamAbort = new AbortController();
    if (episode) episode.upstreamAbort = upstreamAbort;
    try {
      upstream = await fetch(new URL(request.url ?? "/", this.backend.url), {
        method: request.method ?? "POST",
        headers,
        body: raw.byteLength === 0 ? undefined : raw.toString("utf8"),
        signal: upstreamAbort.signal,
      });
    } catch (error) {
      if (episode && TERMINAL_STATES.has(episode.state)) return;
      if (episode) this.terminal(episode, "DeliveryFailedBeforeStart", { error: (error as Error).message });
      this.providerTraffic.append("UpstreamFailedBeforeStart", {
        request: capturedRequest,
        error: (error as Error).message,
      });
      throw error;
    }

    if (episode && TERMINAL_STATES.has(episode.state)) return;
    if (episode) this.transition(episode, "DeliveryStarted", { status: upstream.status });
    const responseHeaders: Record<string, string> = {};
    upstream.headers.forEach((value, name) => {
      if (name !== "connection" && name !== "transfer-encoding" && name !== "content-length") {
        responseHeaders[name] = value;
      }
    });
    response.writeHead(upstream.status, responseHeaders);

    const finished = new Promise<"finish" | "close">((resolve) => {
      response.once("finish", () => resolve("finish"));
      response.once("close", () => resolve(response.writableFinished ? "finish" : "close"));
    });
    const responseChunks: Buffer[] = [];
    try {
      if (upstream.body) {
        for await (const chunk of upstream.body) {
          const bytes = Buffer.from(chunk);
          responseChunks.push(bytes);
          if (response.destroyed) break;
          response.write(bytes);
        }
      }
      if (!response.destroyed) response.end();
    } catch (error) {
      const partial = this.captureResponse(Buffer.concat(responseChunks), upstream.status, "ambiguous");
      this.providerTraffic.append("ResponseAmbiguous", {
        request: capturedRequest,
        response: partial,
        error: (error as Error).message,
      });
      if (episode) this.terminal(episode, "DeliveryAmbiguous", { response: partial, error: (error as Error).message });
      response.destroy();
      throw error;
    }

    const result = await finished;
    const capturedResponse = this.captureResponse(
      Buffer.concat(responseChunks),
      upstream.status,
      result === "finish" ? "complete" : "ambiguous",
    );
    this.providerTraffic.append(result === "finish" ? "ResponseDelivered" : "ResponseAmbiguous", {
      request: capturedRequest,
      response: capturedResponse,
      actionId: episode?.spec.actionId,
      episode: episode?.spec.episode,
    });
    if (!episode) return;
    if (result === "finish" && episode.state === "DeliveryStarted") {
      this.terminal(episode, "DeliveryComplete", { response: capturedResponse });
    } else if (episode.state === "DeliveryStarted") {
      this.terminal(episode, "DeliveryAmbiguous", { reason: "response stream closed", response: capturedResponse });
    }
  }

  private captureRequest(raw: Buffer, url: string): CapturedBytes {
    this.requestCounter += 1;
    const path = join(this.serviceRoot, "requests", `${String(this.requestCounter).padStart(4, "0")}.bin`);
    writeDurableBytes(path, raw);
    const record = {
      ordinal: this.requestCounter,
      path: relative(this.specimenRoot, path),
      sha256: sha256(raw),
      size: raw.byteLength,
      url,
    };
    this.providerTraffic.append("RequestCaptured", record);
    return record;
  }

  private captureResponse(raw: Buffer, status: number, outcome: string): CapturedBytes {
    this.responseCounter += 1;
    const path = join(this.serviceRoot, "responses", `${String(this.responseCounter).padStart(4, "0")}.bin`);
    writeDurableBytes(path, raw);
    return {
      ordinal: this.responseCounter,
      path: relative(this.specimenRoot, path),
      sha256: sha256(raw),
      size: raw.byteLength,
      status,
      outcome,
    };
  }

  private async waitTerminal(episode: Episode, timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (!TERMINAL_STATES.has(episode.state)) {
      if (Date.now() >= deadline) {
        throw new Error(`episode ${episode.spec.actionId}/${episode.spec.episode} did not reach a terminal state`);
      }
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }

  private async waitClosed(episode: Episode, timeoutMs: number): Promise<void> {
    if (episode.closeObserved) return;
    await Promise.race([
      episode.closePromise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error(`aimock handler did not close within ${timeoutMs}ms`)), timeoutMs),
      ),
    ]);
  }

  private find(actionId: string, episodeNumber: number): Episode {
    const episode = this.episodes.find(
      (candidate) => candidate.spec.actionId === actionId && candidate.spec.episode === episodeNumber,
    );
    if (!episode) throw new Error(`unknown chaos aimock episode ${actionId}/${episodeNumber}`);
    return episode;
  }

  private requireState(actionId: string, episodeNumber: number, state: EpisodeState): Episode {
    const episode = this.find(actionId, episodeNumber);
    if (episode.state !== state) {
      throw new Error(`aimock episode ${actionId}/${episodeNumber} is ${episode.state}, expected ${state}`);
    }
    return episode;
  }

  private terminal(episode: Episode, state: EpisodeState, fields: JsonRecord = {}): void {
    if (!TERMINAL_STATES.has(state)) throw new Error(`not a terminal aimock state: ${state}`);
    if (TERMINAL_STATES.has(episode.state)) return;
    this.transition(episode, state, fields);
  }

  private transition(episode: Episode, state: EpisodeState, fields: JsonRecord = {}): void {
    if (!ALLOWED_TRANSITIONS[episode.state].includes(state)) {
      throw new Error(`illegal aimock transition: ${episode.state} -> ${state}`);
    }
    this.journal.append(state, {
      ...episode.spec,
      previous: episode.state,
      actionIdentityDigest: episode.actionIdentityDigest,
      requestDigest: episode.requestDigest,
      ...fields,
    });
    episode.state = state;
  }

  private snapshot(episode: Episode): JsonRecord {
    return {
      ...episode.spec,
      state: episode.state,
      actionIdentityDigest: episode.actionIdentityDigest,
      requestDigest: episode.requestDigest,
      requestPath: episode.requestPath,
      closeObserved: episode.closeObserved,
    };
  }
}
