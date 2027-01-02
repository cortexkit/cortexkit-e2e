import {
  type ArtifactResolverSpec,
  type EvidenceAssertionSpec,
  type EvidenceTemplateSpec,
  type RecordPredicate,
} from "./evidence.js";

interface LocalC03TemplateOptions {
  campaignId: string;
  actionId: string;
  sendId: string;
  targetRole: string;
  nonce: string;
  inputDigest: string;
  expectedToolText: string;
  artifactPins: Record<string, string>;
}

const eq = (path: string, value: unknown) => ({ path, op: "eq" as const, value });

/**
 * The anchored pattern a read result must match: the file content exactly, optionally
 * followed by the health status bar AFT appends after a blank line (v0.63.4 does:
 * "\n\n[AFT E? W? | D? U0 C0 | T0]"). Its counts vary run to run, so it can't be part of an
 * exact match, but nothing else may follow the content.
 */
export function toolTextPattern(expectedContent: string): string {
  const escaped = expectedContent.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return `^${escaped}(?:\\n\\[AFT [^\\]\\n]*\\])?$`;
}
const gte = (path: string, value: number) => ({ path, op: "gte" as const, value });
const predicate = (...all: ReturnType<typeof eq>[]): RecordPredicate => ({ all });

function assertion(
  id: string,
  sourceId: string,
  clauses: RecordPredicate["all"],
  options: Omit<EvidenceAssertionSpec, "id" | "sourceId" | "predicate"> = {},
): EvidenceAssertionSpec {
  return { id, sourceId, predicate: { all: clauses }, exact: 1, ...options };
}

export function localC03EvidenceTemplate(options: LocalC03TemplateOptions): EvidenceTemplateSpec {
  const assertions: EvidenceAssertionSpec[] = [
    assertion("preflight", "preflight", [
      eq("status", "Passed"),
      eq("platform", "linux"),
      eq("runnerFlavor", "broca"),
      eq("digestAuthority", "observed-only"),
      ...Object.entries(options.artifactPins).map(([name, digest]) => eq(`observedBinaryDigests.${name}`, digest)),
    ]),
    assertion("guard-started", "actions", [eq("kind", "InjectionGuardStarted"), eq("actionId", options.actionId)]),
    assertion("target-stopped", "actions", [eq("kind", "ParticipantStopped"), eq("actionId", options.actionId), eq("role", options.targetRole)]),
    assertion("workload-stopped", "actions", [eq("kind", "ParticipantStopped"), eq("actionId", options.actionId), eq("role", "workload")]),
    assertion("daemon-stopped", "actions", [eq("kind", "ParticipantStopped"), eq("actionId", options.actionId), eq("role", "subc-core")]),
    assertion("guard-validated", "actions", [eq("kind", "InjectionGuardValidated"), eq("actionId", options.actionId)], { checkerId: "DUR" }),
    assertion("syscall-requested", "actions", [eq("kind", "InjectionSyscallRequested"), eq("actionId", options.actionId)]),
    assertion("sigkill-activated", "actions", [
      eq("kind", "InjectionActivated"),
      eq("actionId", options.actionId),
      eq("target.identity", { binding: "target" }),
      eq("activation.signal", "SIGKILL"),
      eq("activation.identity", { binding: "target" }),
      { path: "activation.outcome", op: "oneOf", value: ["gone", "zombie"] },
    ], { checkerId: "ACT" }),
    assertion("daemon-resumed", "actions", [eq("kind", "ParticipantResumed"), eq("actionId", options.actionId), eq("role", "subc-core")]),
    assertion("workload-resumed", "actions", [eq("kind", "ParticipantResumed"), eq("actionId", options.actionId), eq("role", "workload")]),

    assertion("daemon-baseline", "process", [eq("kind", "ProcessSnapshot"), eq("role", "daemon-baseline")]),
    assertion("target-baseline", "process", [eq("kind", "ProcessSnapshot"), eq("role", "target-baseline")]),
    assertion("neighbor-baseline", "process", [eq("kind", "ProcessSnapshot"), eq("role", "neighbor-baseline")]),
    assertion("workload-baseline", "process", [eq("kind", "ProcessSnapshot"), eq("role", "workload-baseline")]),
    assertion("target-dead", "process", [
      eq("kind", "ProcessDeath"),
      eq("role", "target-injection"),
      eq("identity", { binding: "target" }),
      { path: "outcome", op: "oneOf", value: ["gone", "zombie"] },
    ], { checkerId: "ACT" }),
    assertion("target-replacement-rec", "process", [eq("kind", "ProcessSnapshot"), eq("role", "target-replacement")], {
      checkerId: "REC",
      reusable: true,
    }),
    assertion("target-replacement-class", "process", [eq("kind", "ProcessSnapshot"), eq("role", "target-replacement")], {
      reusable: true,
    }),
    assertion("daemon-post", "process", [
      eq("kind", "ProcessSnapshot"),
      eq("role", "daemon-post"),
      eq("identity", { binding: "daemon" }),
    ], { checkerId: "DS" }),
    assertion("neighbor-post", "process", [
      eq("kind", "ProcessSnapshot"),
      eq("role", "neighbor-post"),
      eq("identity", { binding: "neighbor" }),
    ], { checkerId: "ISO" }),
    assertion("target-post", "process", [
      eq("kind", "ProcessSnapshot"),
      eq("role", "target-post"),
      eq("identity", { binding: "replacement" }),
    ]),
    assertion("workload-post", "process", [
      eq("kind", "ProcessSnapshot"),
      eq("role", "workload-post"),
      eq("identity", { binding: "workload" }),
    ], { checkerId: "REC" }),

    assertion("driver-ready", "workload", [eq("kind", "DriverReady"), eq("pid", { binding: "workload.pid" })]),
    ...[1, 2, 3, 4, 5].map((commandId) =>
      assertion(
        `command-${commandId}-intent`,
        "workload",
        [
          eq("kind", "CommandIntent"),
          eq("commandId", commandId),
          ...(commandId === 1 || commandId === 3 ? [eq("params.send_id", options.sendId)] : []),
          // The terminal read asks about the killed run itself, not whichever run is latest.
          ...(commandId === 4 ? [eq("params.run_id", { binding: "runId" })] : []),
        ],
      ),
    ),
    assertion("initial-send-result", "workload", [
      eq("kind", "CommandResult"),
      eq("commandId", 1),
      eq("op", "send"),
      eq("result.state", "active"),
    ], { checkerId: "SET" }),
    assertion("active-session-status", "workload", [
      eq("kind", "CommandResult"),
      eq("commandId", 2),
      eq("op", "session_status"),
      eq("result.state", "active"),
    ], { checkerId: "DUR" }),
    assertion("cut-active-session-status", "workload", [
      eq("kind", "CommandResult"),
      eq("commandId", 2),
      eq("op", "session_status"),
      eq("result.state", "active"),
    ], { checkerId: "DUR", boundaryId: "workload-cut" }),
    assertion("cut-no-completion", "workload", [eq("kind", "CommandResult"), eq("result.state", "completed")], {
      exact: 0,
      checkerId: "DUR",
      boundaryId: "workload-cut",
    }),
    assertion("cut-no-command-error", "workload", [eq("kind", "CommandError")], {
      exact: 0,
      checkerId: "DUR",
      boundaryId: "workload-cut",
    }),
    // A same-send_id resend of a finished run reports it finished, with its recorded
    // reason, and executes nothing (Broca docs/module-surface.md, session.send: "A keyed
    // resend of a terminal run returns {state:\"finished\", run_id, reason} without starting
    // another episode"). The run the crash cut continued after the restart and completed,
    // so the resend names that same run as completed; any other answer fails here by design.
    assertion("same-send-redrive-completed", "workload", [
      eq("kind", "CommandResult"),
      eq("commandId", 3),
      eq("op", "send"),
      eq("result.state", "finished"),
      eq("result.reason", "completed"),
      eq("result.run_id", { binding: "runId" }),
    ], { checkerId: "REC", reusable: true }),
    assertion("same-send-redrive-completed-hh", "workload", [
      eq("kind", "CommandResult"),
      eq("commandId", 3),
      eq("op", "send"),
      eq("result.state", "finished"),
      eq("result.reason", "completed"),
      eq("result.run_id", { binding: "runId" }),
    ], { checkerId: "HH", reusable: true }),
    assertion("run-completed-set", "workload", [
      eq("kind", "CommandResult"),
      eq("commandId", 4),
      eq("op", "run_status"),
      eq("result.state", "completed"),
    ], { checkerId: "SET", reusable: true }),
    assertion("run-completed-rec", "workload", [
      eq("kind", "CommandResult"),
      eq("commandId", 4),
      eq("op", "run_status"),
      eq("result.state", "completed"),
    ], { checkerId: "REC", reusable: true }),
    assertion("catalog-result", "workload", [eq("kind", "CommandResult"), eq("commandId", 5), eq("op", "catalog")]),
    assertion("close-intent", "workload", [eq("kind", "CommandIntent"), eq("commandId", 6), eq("op", "close")]),
    assertion("close-result", "workload", [eq("kind", "CommandResult"), eq("commandId", 6), eq("op", "close")]),
    assertion("driver-closed", "workload", [eq("kind", "DriverClosed")]),
    assertion("no-workload-errors", "workload", [eq("kind", "CommandError")], { exact: 0 }),

    assertion("episode0-armed", "aimock", [eq("kind", "Armed"), eq("actionId", options.actionId), eq("episode", 0), eq("promptMarker", options.nonce)]),
    assertion("episode0-matched", "aimock", [
      eq("kind", "Matched"), eq("actionId", options.actionId), eq("episode", 0), eq("request.ordinal", 1),
    ]),
    assertion("episode0-entered", "aimock", [eq("kind", "HandlerEntered"), eq("actionId", options.actionId), eq("episode", 0)]),
    assertion("episode0-held", "aimock", [eq("kind", "Held"), eq("actionId", options.actionId), eq("episode", 0)], { checkerId: "DUR" }),
    assertion("cut-episode0-held", "aimock", [eq("kind", "Held"), eq("actionId", options.actionId), eq("episode", 0)], {
      checkerId: "DUR",
      boundaryId: "aimock-cut",
    }),
    assertion("cut-no-provider-delivery", "aimock", [eq("kind", "DeliveryStarted"), eq("actionId", options.actionId), eq("episode", 0)], {
      exact: 0,
      checkerId: "DUR",
      boundaryId: "aimock-cut",
    }),
    assertion("episode0-client-close", "aimock", [eq("kind", "ClientClosedWhileHeld"), eq("actionId", options.actionId), eq("episode", 0)], { exact: undefined, min: 0, max: 1 }),
    assertion("episode0-abandon-authorized", "aimock", [
      eq("kind", "AbandonAuthorized"),
      eq("actionId", options.actionId),
      eq("episode", 0),
      eq("targetDeath.identity", { binding: "target" }),
    ], { checkerId: "ACT" }),
    assertion("episode0-abandoned", "aimock", [eq("kind", "Abandoned"), eq("actionId", options.actionId), eq("episode", 0)], { checkerId: "SET" }),
    assertion("episode1-armed", "aimock", [eq("kind", "Armed"), eq("actionId", options.actionId), eq("episode", 1), eq("promptMarker", options.nonce)]),
    // Episode 1 is not a new run's request: Broca resends the step the crash cut, so the
    // second captured provider request is the one episode 1 holds (see resent-request-identical).
    assertion("episode1-matched", "aimock", [
      eq("kind", "Matched"), eq("actionId", options.actionId), eq("episode", 1), eq("request.ordinal", 2),
    ]),
    assertion("episode1-entered", "aimock", [eq("kind", "HandlerEntered"), eq("actionId", options.actionId), eq("episode", 1)]),
    assertion("episode1-held", "aimock", [eq("kind", "Held"), eq("actionId", options.actionId), eq("episode", 1)]),
    assertion("episode1-released", "aimock", [eq("kind", "Released"), eq("actionId", options.actionId), eq("episode", 1)]),
    assertion("episode1-delivery-started", "aimock", [eq("kind", "DeliveryStarted"), eq("actionId", options.actionId), eq("episode", 1)]),
    assertion("episode1-delivery-complete", "aimock", [eq("kind", "DeliveryComplete"), eq("actionId", options.actionId), eq("episode", 1)], { checkerId: "SET" }),
    ...[
      "DuplicateRejected",
      "UnarmedRequestRejected",
      "ProxyError",
      "DeliveryAmbiguous",
      "DeliveryFailedBeforeStart",
      "Disarmed",
      "AbortAuthorized",
      "AbortedBeforeDelivery",
    ].map((kind) => assertion(`forbid-${kind}`, "aimock", [eq("kind", kind)], { exact: 0 })),

    // One answered provider request per step: request 1 is the cut attempt (episode 0,
    // abandoned, never answered), request 2 its resend (episode 1, answered with the tool
    // call), request 3 the step after the tool result. A fourth request, or a third copy of
    // the first step (which chaos-aimock would reject as DuplicateRejected), is unclassified
    // or forbidden above, so it fails the specimen.
    assertion("provider-request-1", "provider", [eq("kind", "RequestCaptured"), eq("ordinal", 1)]),
    assertion("provider-request-2", "provider", [eq("kind", "RequestCaptured"), eq("ordinal", 2)], { reusable: true }),
    // Broca renders the resent step from its records "exactly as the cut attempt was sent"
    // (its docs/module-lifecycle.md: "with the cut attempt's request bytes"), so the two
    // captured bodies must have one digest.
    assertion("resent-request-identical", "provider", [
      eq("kind", "RequestCaptured"),
      eq("ordinal", 2),
      eq("sha256", { binding: "cutRequestDigest" }),
    ], { checkerId: "SET", reusable: true }),
    assertion("provider-response-1", "provider", [
      eq("kind", "ResponseDelivered"),
      eq("response.ordinal", 1),
      eq("request.ordinal", 2),
      eq("actionId", options.actionId),
      eq("episode", 1),
    ]),
    assertion("provider-request-3", "provider", [eq("kind", "RequestCaptured"), eq("ordinal", 3)]),
    assertion("provider-response-2", "provider", [
      eq("kind", "ResponseDelivered"),
      eq("response.ordinal", 2),
      eq("request.ordinal", 3),
    ]),
    ...["ActionRequestRejected", "UpstreamFailedBeforeStart", "ResponseAmbiguous"].map((kind) =>
      assertion(`forbid-provider-${kind}`, "provider", [eq("kind", kind)], { exact: 0 }),
    ),

    // Broca's state is read only through its ops (run.status, session.head, and a session
    // subscription replayed from the start), never from its private session files.
    // Nothing can be read from Broca at the guard cut: every op goes through the subc daemon
    // the guard stops. The pre-fault pair below (run started, no terminal, its first model
    // step awaiting the held response, read just before the guard is requested) and the
    // post-heal reads of that same run in that same step, then completed once, take the place
    // of a snapshot at the cut.
    assertion("pre-fault-run-status", "session-state", [
      eq("kind", "RunStatusRead"),
      eq("phase", "pre-fault"),
      gte("size", 1),
      eq("runId", { binding: "runId" }),
      eq("state", "active"),
      gte("stepId", 1),
      eq("stepPhase", "awaiting_response"),
    ], { checkerId: "DUR" }),
    assertion("pre-fault-session-head", "session-state", [
      eq("kind", "SessionHeadRead"),
      eq("phase", "pre-fault"),
      gte("size", 1),
      eq("headPresent", true),
      eq("lastRunId", { binding: "runId" }),
      eq("lastRunState", "active"),
    ], { checkerId: "DUR" }),
    // A crash mid model step, with no tool call of that step dispatched, no longer ends the
    // run: the replacement's recovery pauses it for the restart and sends the cut step again
    // (Broca docs/architecture.md, run loop). Read while that resend is held, the run is the
    // killed one, still active, in the step the crash cut, awaiting the response again.
    assertion("resumed-run-status", "session-state", [
      eq("kind", "RunStatusRead"),
      eq("phase", "resumed"),
      gte("size", 1),
      eq("runId", { binding: "runId" }),
      eq("state", "active"),
      eq("stepId", { binding: "cutStepId" }),
      eq("stepPhase", "awaiting_response"),
    ], { checkerId: "SET" }),
    // The continued run then ends normally. An end with an unknown tool outcome would name
    // the call in indeterminate_tool_calls; this run's cut came before any tool call.
    assertion("post-heal-run-completed", "session-state", [
      eq("kind", "RunStatusRead"),
      eq("phase", "post-heal"),
      gte("size", 1),
      eq("runId", { binding: "runId" }),
      eq("state", "completed"),
      eq("errorClass", null),
      eq("indeterminateToolCallCount", 0),
    ], { checkerId: "SET" }),
    // The whole control lane holds one run, the killed one, started once and ended once,
    // Completed; reachedHead proves nothing follows that end in the log.
    assertion("final-control-replay", "session-state", [
      eq("kind", "ControlReplay"),
      eq("phase", "final"),
      gte("size", 1),
      eq("runStartedCount", 1),
      eq("runFinishedCount", 1),
      eq("startedRunIds.0", { binding: "runId" }),
      eq("finishes.0.runId", { binding: "runId" }),
      eq("finishes.0.reason", "Completed"),
      eq("finishes.0.indeterminateToolCallCount", 0),
      eq("killedRunFinishedCount", 1),
      eq("killedRunFinishReasons", ["Completed"]),
      // The crash's trace in the log: step 1 started, the restart pause, step 1 started again
      // (the resend), then step 2 after the tool result.
      eq("runPausedCount", 1),
      eq("pauses.0.runId", { binding: "runId" }),
      eq("pauses.0.reason", "Restart"),
      eq("stepStartedSteps", [1, 1, 2]),
      eq("reachedHead", true),
    ], { checkerId: "SET" }),
    assertion("final-session-head", "session-state", [
      eq("kind", "SessionHeadRead"),
      eq("phase", "final"),
      gte("size", 1),
      eq("headPresent", true),
      eq("lastRunId", { binding: "runId" }),
      eq("lastRunState", "completed"),
    ]),

    // The supervisor is asked every 100 ms until the module is healthy, so how many snapshots and
    // probe errors there are depends on the computer's speed. waitForSupervisorLifecycle's time
    // limit bounds them, not a count here.
    assertion("supervisor-baseline-class", "supervisor", [eq("kind", "SupervisorSnapshot"), eq("phase", "baseline")], {
      exact: undefined,
      min: 1,
      reusable: true,
    }),
    assertion("supervisor-baseline-lifecycle-honest", "supervisor", [
      eq("kind", "SupervisorSnapshot"),
      eq("phase", "baseline"),
      eq("module.state", "running"),
      eq("module.live", true),
      eq("health.status", "ok"),
    ], { checkerId: "HH", reusable: true }),
    assertion("supervisor-post-class", "supervisor", [eq("kind", "SupervisorSnapshot"), eq("phase", "post-heal")], {
      exact: undefined,
      min: 1,
      reusable: true,
    }),
    assertion("supervisor-post-lifecycle-honest", "supervisor", [
      eq("kind", "SupervisorSnapshot"),
      eq("phase", "post-heal"),
      eq("module.state", "running"),
      eq("module.live", true),
      eq("health.status", "ok"),
    ], { checkerId: "HH", reusable: true }),
    assertion("supervisor-baseline-errors", "supervisor", [eq("kind", "SupervisorProbeError"), eq("phase", "baseline")], {
      exact: undefined,
      min: 0,
    }),
    assertion("supervisor-post-errors", "supervisor", [eq("kind", "SupervisorProbeError"), eq("phase", "post-heal")], {
      exact: undefined,
      min: 0,
    }),

    assertion("observer-class", "observer", [eq("kind", "ObserverEvent")], {
      exact: undefined,
      min: 1,
      reusable: true,
    }),
    assertion("observer-run-start", "observer", [eq("kind", "ObserverEvent"), eq("event.event", "run_started")], {
      reusable: true,
    }),
    assertion("observer-tool-bytes", "observer", [
      eq("kind", "ObserverEvent"),
      eq("event.event", "tool_result"),
      eq("event.is_error", false),
      { path: "event.text", op: "matches", value: toolTextPattern(options.expectedToolText) },
    ], { checkerId: "BYT", reusable: true }),
    assertion("observer-run-finished", "observer", [
      eq("kind", "ObserverEvent"),
      eq("event.event", "run_finished"),
      eq("event.reason", "Completed"),
    ], { reusable: true }),

    ...[
      "replacement-before-supervisor-post",
      "supervisor-post-before-redrive",
      "redrive-before-target-post",
    ].map((orderingId) =>
      assertion(`causal-${orderingId}`, "causal-order", [eq("kind", "CausalOrder"), eq("orderingId", orderingId)]),
    ),

    ...["started", "isolated", "killed", "reaped"].map((phase) =>
      assertion(`containment-phase-${phase}`, "containment", [eq("kind", "ContainmentPhase"), eq("phase", phase)]),
    ),
    assertion("containment-processes", "containment", [eq("kind", "ProcessContained")], {
      exact: undefined,
      min: 4,
    }),
    assertion("containment-summary", "containment", [
      eq("kind", "TreeContainmentComplete"),
      eq("residualCount", 0),
    ]),

    assertion("project-input-artifact", "runtime", [
      eq("kind", "RuntimeArtifact"),
      eq("artifact", "project-input"),
      eq("sha256", options.inputDigest),
    ]),
    assertion("daemon-log-artifact", "runtime", [eq("kind", "RuntimeArtifact"), eq("artifact", "daemon-log")]),
    assertion("observer-stdout-artifact", "runtime", [eq("kind", "RuntimeArtifact"), eq("artifact", "observer-stdout"), gte("size", 1)]),
    assertion("observer-stderr-artifact", "runtime", [eq("kind", "RuntimeArtifact"), eq("artifact", "observer-stderr"), gte("size", 0)]),
  ];

  const artifacts: ArtifactResolverSpec[] = [
    { id: "project-input", sourceId: "runtime", predicate: predicate(eq("artifact", "project-input")), pathField: "path", digestField: "sha256", sizeField: "size" },
    { id: "daemon-log", sourceId: "runtime", predicate: predicate(eq("artifact", "daemon-log")), pathField: "path", digestField: "sha256", sizeField: "size" },
    { id: "observer-stdout", sourceId: "runtime", predicate: predicate(eq("artifact", "observer-stdout")), pathField: "path", digestField: "sha256", sizeField: "size" },
    { id: "observer-stderr", sourceId: "runtime", predicate: predicate(eq("artifact", "observer-stderr")), pathField: "path", digestField: "sha256", sizeField: "size" },
    ...([
      ["run-status-pre", "RunStatusRead", "pre-fault"],
      ["session-head-pre", "SessionHeadRead", "pre-fault"],
      ["run-status-resumed", "RunStatusRead", "resumed"],
      ["run-status-post", "RunStatusRead", "post-heal"],
      ["session-head-final", "SessionHeadRead", "final"],
      ["control-replay-final", "ControlReplay", "final"],
    ] as const).map(([id, kind, phase]) => ({
      id,
      sourceId: "session-state",
      predicate: predicate(eq("kind", kind), eq("phase", phase)),
      pathField: "path",
      digestField: "sha256",
      sizeField: "size",
    })),
    ...[1, 2, 3].map((ordinal) => ({
      id: `provider-request-${ordinal}`,
      sourceId: "provider",
      predicate: predicate(eq("kind", "RequestCaptured"), eq("ordinal", ordinal)),
      pathField: "path",
      digestField: "sha256",
      sizeField: "size",
    })),
    ...[1, 2].map((ordinal) => ({
      id: `provider-response-${ordinal}`,
      sourceId: "provider",
      predicate: predicate(eq("kind", "ResponseDelivered"), eq("response.ordinal", ordinal)),
      pathField: "response.path",
      digestField: "response.sha256",
      sizeField: "response.size",
    })),
  ];

  return {
    campaignId: options.campaignId,
    scenarioId: "C03-local-single-fault",
    artifactPins: options.artifactPins,
    requiredCheckerIds: ["ACT", "DUR", "DS", "HH", "ISO", "SET", "REC", "BYT"],
    boundaries: [
      { id: "workload-cut", sourceId: "workload" },
      { id: "aimock-cut", sourceId: "aimock" },
    ],
    sources: [
      { id: "preflight", path: "preflight.json", format: "json" },
      { id: "actions", path: "actions.jsonl", format: "jsonl" },
      { id: "process", path: "process.jsonl", format: "jsonl" },
      { id: "workload", path: "workload.jsonl", format: "jsonl" },
      { id: "aimock", path: "aimock/aimock-episodes.jsonl", format: "jsonl" },
      { id: "provider", path: "aimock/provider-traffic.jsonl", format: "jsonl" },
      { id: "session-state", path: "session-state.jsonl", format: "jsonl" },
      { id: "supervisor", path: "supervisor.jsonl", format: "jsonl" },
      { id: "observer", path: "observer-events.jsonl", format: "jsonl" },
      { id: "causal-order", path: "causal-order.jsonl", format: "jsonl" },
      { id: "containment", path: "containment.jsonl", format: "jsonl" },
      { id: "runtime", path: "runtime-artifacts.jsonl", format: "jsonl" },
    ],
    bindings: [
      { id: "daemon", sourceId: "process", predicate: predicate(eq("role", "daemon-baseline")), selectPath: "identity" },
      { id: "target", sourceId: "process", predicate: predicate(eq("role", "target-baseline")), selectPath: "identity" },
      { id: "neighbor", sourceId: "process", predicate: predicate(eq("role", "neighbor-baseline")), selectPath: "identity" },
      { id: "workload", sourceId: "process", predicate: predicate(eq("role", "workload-baseline")), selectPath: "identity" },
      { id: "replacement", sourceId: "process", predicate: predicate(eq("role", "target-replacement")), selectPath: "identity" },
      { id: "runId", sourceId: "workload", predicate: predicate(eq("kind", "CommandResult"), eq("commandId", 1)), selectPath: "result.run_id" },
      // The body digest of the request the crash cut, which the resend must repeat.
      { id: "cutRequestDigest", sourceId: "provider", predicate: predicate(eq("kind", "RequestCaptured"), eq("ordinal", 1)), selectPath: "sha256" },
      // The step the crash cut, which the resumed run must still be in.
      {
        id: "cutStepId",
        sourceId: "session-state",
        predicate: predicate(eq("kind", "RunStatusRead"), eq("phase", "pre-fault")),
        selectPath: "stepId",
      },
    ],
    assertions,
    orderings: [
      {
        id: "replacement-before-supervisor-post",
        beforeAssertionId: "target-replacement-rec",
        afterAssertionId: "supervisor-post-lifecycle-honest",
        checkerId: "HH",
        authority: {
          sourceId: "causal-order",
          predicate: predicate(eq("kind", "CausalOrder"), eq("orderingId", "replacement-before-supervisor-post")),
        },
      },
      {
        id: "supervisor-post-before-redrive",
        beforeAssertionId: "supervisor-post-lifecycle-honest",
        afterAssertionId: "same-send-redrive-completed-hh",
        checkerId: "HH",
        authority: {
          sourceId: "causal-order",
          predicate: predicate(eq("kind", "CausalOrder"), eq("orderingId", "supervisor-post-before-redrive")),
        },
      },
      {
        id: "redrive-before-target-post",
        beforeAssertionId: "same-send-redrive-completed-hh",
        afterAssertionId: "target-post",
        checkerId: "HH",
        authority: {
          sourceId: "causal-order",
          predicate: predicate(eq("kind", "CausalOrder"), eq("orderingId", "redrive-before-target-post")),
        },
      },
    ],
    artifacts,
    retainedFiles: [{ id: "project-input-original", path: "project/chaos-input.txt" }],
  };
}
