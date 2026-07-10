import { type ChaosEvidence } from "./evidence.js";
import {
  isTerminalProcessState,
  type ProcessHandle,
  readProcessState,
  signalHandle,
  waitForStopped,
} from "./linux-process.js";
import { type JsonRecord } from "./durable.js";

export interface GuardParticipant {
  role: string;
  handle: ProcessHandle;
}

export interface InjectionReconciliation {
  outcome: "activated" | "absent" | "ambiguous";
  proof: JsonRecord;
}

export class AmbiguousInjectionError extends Error {
  constructor(readonly reconciliation: InjectionReconciliation) {
    super("fault injection outcome is ambiguous; frozen universe must be quarantined");
  }
}

export class FaultAbsentError extends Error {
  constructor(readonly reconciliation: InjectionReconciliation) {
    super("fault injection was proven absent");
  }
}

export class InjectionGuard {
  private readonly stopped: GuardParticipant[] = [];
  private validated = false;
  private injected = false;
  private absent = false;
  private ambiguous = false;
  private resumed = false;

  constructor(
    private readonly evidence: ChaosEvidence,
    private readonly actionId: string,
    private readonly target: GuardParticipant,
    private readonly participants: GuardParticipant[],
  ) {}

  async stopAndValidate(
    revalidate: () => Promise<JsonRecord>,
    containBeforeAbort: (reason: string) => Promise<JsonRecord>,
  ): Promise<JsonRecord> {
    this.evidence.actions.append("InjectionGuardStarted", {
      actionId: this.actionId,
      target: { role: this.target.role, identity: this.target.handle.identity },
      participants: this.participants.map((participant) => ({
        role: participant.role,
        identity: participant.handle.identity,
      })),
    });

    try {
      await this.stop(this.target);
      for (const participant of this.participants) await this.stop(participant);
      const witness = await revalidate();
      this.evidence.actions.append("InjectionGuardValidated", {
        actionId: this.actionId,
        stopped: this.stopped.map((participant) => ({
          role: participant.role,
          identity: participant.handle.identity,
        })),
        witness,
      });
      this.validated = true;
      return witness;
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      this.evidence.actions.append("InjectionAbortAuthorized", { actionId: this.actionId, reason });
      const containment = await containBeforeAbort(reason);
      this.evidence.actions.append("InjectionAbortContained", {
        actionId: this.actionId,
        containment,
      });
      await this.resumeStopped();
      this.evidence.actions.append("InjectionGuardAborted", { actionId: this.actionId, reason });
      throw error;
    }
  }

  async inject(
    issue: () => void,
    reconcile: (issueError?: Error) => Promise<InjectionReconciliation>,
  ): Promise<JsonRecord> {
    if (!this.validated) throw new Error("injection guard has not validated the stopped cut");
    if (this.injected || this.absent || this.ambiguous) throw new Error("injection guard already attempted injection");

    this.evidence.actions.append("InjectionSyscallRequested", {
      actionId: this.actionId,
      target: { role: this.target.role, identity: this.target.handle.identity },
    });
    let issueError: Error | undefined;
    try {
      issue();
    } catch (error) {
      issueError = error instanceof Error ? error : new Error(String(error));
      this.evidence.actions.append("InjectionSyscallError", {
        actionId: this.actionId,
        error: issueError.message,
      });
    }

    const reconciliation = await reconcile(issueError);
    if (reconciliation.outcome === "activated") {
      this.evidence.actions.append("InjectionActivated", {
        actionId: this.actionId,
        target: { role: this.target.role, identity: this.target.handle.identity },
        issueError: issueError?.message,
        activation: reconciliation.proof,
      });
      this.injected = true;
      return reconciliation.proof;
    }
    if (reconciliation.outcome === "absent") {
      this.evidence.actions.append("InjectionProvenAbsent", {
        actionId: this.actionId,
        issueError: issueError?.message,
        proof: reconciliation.proof,
      });
      this.absent = true;
      throw new FaultAbsentError(reconciliation);
    }

    this.evidence.actions.append("InjectionAmbiguous", {
      actionId: this.actionId,
      issueError: issueError?.message,
      proof: reconciliation.proof,
    });
    this.ambiguous = true;
    throw new AmbiguousInjectionError(reconciliation);
  }

  async resumeParticipants(): Promise<void> {
    if (!this.injected) throw new Error("cannot resume before injection activation is proven");
    await this.resumeStopped();
  }

  async releaseAbsentForCleanup(containBeforeThaw: () => Promise<JsonRecord>): Promise<void> {
    if (!this.absent) throw new Error("fault absence has not been proven");
    const containment = await containBeforeThaw();
    this.evidence.actions.append("FaultAbsentContained", { actionId: this.actionId, containment });
    await this.resumeStopped();
    this.evidence.actions.append("FaultAbsentAborted", { actionId: this.actionId });
  }

  get requiresFrozenQuarantine(): boolean {
    return this.ambiguous;
  }

  async releaseForCleanup(): Promise<void> {
    if (this.ambiguous) throw new Error("ambiguous injection forbids thaw; quarantine the frozen universe");
    if (this.absent) throw new Error("fault-absent cleanup requires containment before thaw");
    if (!this.injected && this.validated) throw new Error("validated cut has no reconciled injection outcome");
    await this.resumeStopped();
  }

  private async stop(participant: GuardParticipant): Promise<void> {
    signalHandle(participant.handle, "SIGSTOP");
    const state = await waitForStopped(participant.handle, 2_000);
    this.stopped.push(participant);
    this.evidence.actions.append("ParticipantStopped", {
      actionId: this.actionId,
      role: participant.role,
      identity: participant.handle.identity,
      procState: state.state,
    });
  }

  private async resumeStopped(): Promise<void> {
    if (this.resumed) return;
    const failures: string[] = [];
    for (const participant of [...this.stopped].reverse()) {
      const identity = participant.handle.identity;
      const current = readProcessState(identity.pid);
      const isActivatedTarget =
        this.injected &&
        identity.pid === this.target.handle.identity.pid &&
        identity.startTicks === this.target.handle.identity.startTicks;
      if (!current || current.startTicks !== identity.startTicks) {
        if (!isActivatedTarget) failures.push(`${participant.role}: identity disappeared before resume`);
        continue;
      }
      if (isTerminalProcessState(current)) {
        if (!isActivatedTarget) failures.push(`${participant.role}: entered terminal state ${current.state} before resume`);
        continue;
      }
      try {
        signalHandle(participant.handle, "SIGCONT");
        this.evidence.actions.append("ParticipantResumed", {
          actionId: this.actionId,
          role: participant.role,
          identity,
        });
      } catch (error) {
        failures.push(`${participant.role}: ${(error as Error).message}`);
      }
    }
    if (failures.length > 0) throw new Error(`failed to resume injection participants: ${failures.join("; ")}`);
    this.resumed = true;
  }
}
