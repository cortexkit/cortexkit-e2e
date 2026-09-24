# CortexKit chaos suite design

Status: approved full-suite design; the chaos-aimock authority, transaction, recovery, and separation contracts are closed and implementation is governed by the validation gates below

## 1. Purpose

This suite proves the CortexKit stack under hostile operating conditions using production binaries and faults injected only through the environment.

The unit under test is one single-host CortexKit universe:

```text
workload driver -> subc-core -> daemon-spawned modules -> provider or chaos-aimock
```

Kubernetes does not turn modules into services. `subc-core` remains loopback-only and owns its module child processes. One Kubernetes pod represents one machine. A fleet of `N` pods therefore represents `N` independent CortexKit universes.

The suite has two execution tiers:

1. A bounded deterministic nightly matrix on a Blacksmith Linux runner using k3s.
2. A seeded randomized soak on the standing Hetzner k3s host, starting with two universes; a third is enabled only by the measured capacity gate in section 15.

Both tiers use the same authenticated external runner, runner-installed host-witness, container image, Helm chart, scenario definitions, workload driver, fault agent, invariant checkers, and specimen format.

## 2. Non-negotiable rules

1. Faults are injected through process, kernel, cgroup, filesystem, network, or Kubernetes controls. Production module logic is never patched and no test-only fault branch is compiled into a product binary.
2. Tests synchronize on observable state transitions, not fixed sleeps. Every wait is a predicate over protocol, process, filesystem, cgroup, or Kubernetes state with a hard safety deadline.
3. A fault must prove that it activated before any resilience assertion can pass. Failure to inject is a test failure.
4. A scenario runs once. The harness never retries or reruns a failed scenario to obtain green. Production retry and reconnect behavior remains enabled and is recorded.
5. A checker must be able to fail. Each checker declares the positive evidence it consumes and the negative condition it rejects.
6. All in-flight operations settle as success, a typed error, `NotSent`, or `OutcomeUnknown`. `OutcomeUnknown` is an honest terminal client classification, not success. Side-effecting operations additionally use a declared reconciliation strategy. The harness never infers success from connection loss, process exit, or missing output.
7. Post-heal recovery is exercised through a fresh request from the original client process whenever that process survived. Restarting that client is not accepted as recovery. Whole-pod death is the explicit exception because it destroys the client machine; that scenario recovers a durable operation identity from a replacement client and proves at-most-once effects.
8. Module failure must not kill the daemon or unrelated modules.
9. Data and error payloads remain byte-honest. Partial, truncated, or provider-generated output is never relabeled as a successful complete result.
10. Anything needed after a step, process exit, or pod replacement lives below a persistent CortexKit data path. `/tmp` is not used for state, logs, schedules, or specimens.
11. The authenticated external campaign runner is the sole provenance and campaign-admission authority. The in-cluster controller is only the scenario state machine: it cannot select or attest its image, source manifests, artifact paths, probes, build claims, or admission. Campaign YAML, tags, default branches, Pod status image fields, image-local attestations, and controller observations are never provenance authority.
12. Only runner-installed and enrolled root host-witness processes may attest containerd identity, immutable roots, executable bytes, cgroup/process death, or clean-host state. In-cluster agents and product processes provide hints or activation evidence only.
13. Phase-exact container admission and a current grant through `Consumed` precede every product spawn. Same-container replacements inherit executable-root admission; container or executable/root/path drift revokes it, while declared action-bound `noexec` state-store transformations advance a separate storage generation.
14. Behavioral calibration is separate from provenance and must close with zero residuals before the runner enables scenarios.

## 3. Source-backed behavior the suite must preserve

The scenario oracle follows shipped behavior, not aspirational doctrine.

### 3.1 Supervisor terminal states and recovery

| Exit path | Shipped terminal state | Required operator recovery |
| --- | --- | --- |
| Crash budget exhausted | `Failed` | `ck module restart <module>` |
| Health-restart budget exhausted | `Disabled`, `enabled=false` | `ck module start <module>` |
| Enabled child exits with code 0 | `Stopped` | `ck module restart <module>` |

Unplanned clean-exit, crash-budget, and health-budget terminal paths must keep the supervision command loop alive. Operator drain is outside this claim. The documented in-band recovery command must return the module to `Running` without restarting `subc-core`.

Both operator restart from `Failed` and enable/start from `Disabled` reset the internal restart budget, but only start re-enables a disabled module. Because `restart_count` is not public, the checker proves reset black-box by requiring a second cycle to receive the full budget.

### 3.2 Health behavior

Current daemon behavior is:

- A health-capable module that misses `failure_threshold` transport probes enters `Unresponsive` and is health-restarted.
- It must not restart before that threshold.
- Health restarts increment the shared restart counter. They do not reset it.
- A module reporting `degraded` with `on_degraded: report` remains alive and observable.
- `critical` changes alert severity, not the transport-timeout transition.
- Clean exit or crash-budget exhaustion updates lifecycle and process liveness but does not overwrite the last cached health value. A terminal module may therefore still expose cached `ok`; checkers must not interpret that field as a current successful probe when `state` is terminal and `live=false`.

The no-false-kill property is capability-gated by the module implementation and is not a fleet-wide guarantee. `subc-mcp` has a separate authenticated supervision socket and a dedicated Tokio task, so its probe is separated from its shim accept and data-frame path. It still shares the Tokio runtime and its health response reads relay maps, so the design does not claim scheduler or lock isolation from source inspection alone. C02 must prove the useful property empirically under an observed control-path contention gate. Other modules join only after their runner and probe dependencies are named in the campaign capability manifest.

`module_warming` is doctrine-only at the time of this design. No checker accepts or requires that code until the wire contract exists.

### 3.3 Watchdog behavior

Connection-file deletion or divergence is a detection-only contract. The daemon watchdog must log the connection-file failure within one watchdog cadence. The suite does not require the daemon to republish or repair the file. The injector restores the original bytes during heal, after which fresh clients must connect again.

### 3.4 Request outcome boundary

The client libraries distinguish:

- `NotSent`: the request was not accepted by the socket writer and may be retried by production recovery logic.
- `OutcomeUnknown`: bytes were accepted for writing but no terminal result arrived, so the request might have executed.
- Module error: a delivered error frame from the target.
- Success: a terminal success with scenario-specific proof.

The workload ledger records stable operation IDs, `send_id`, `run_id`, route identity, and expected side-effect nonce so a post-heal reconciliation can detect duplicate execution or fabricated completion.

Writer acceptance is not target admission. The shipped Rust client marks a request accepted when its writer task dequeues the command, before `write_one_and_flush`; bytes may still be unsent and `OutcomeUnknown` does not prove module execution. No mid-operation scenario may gate on client acceptance alone. It needs an action-bound target-local witness that execution reached a controlled incomplete state, plus proof that the corresponding completion witness is absent.

## 4. Failure specimens that anchor the design

The initial matrix is derived from observed incidents, not hypothetical fault lists:

- FD exhaustion: AFT held 290 descriptors under a macOS soft limit of 256, including 21 `aft.db` and 20 WAL descriptors. `EMFILE` then cascaded into unrelated process spawns. The daemon now raises the inherited soft limit to 65,536 where the hard limit permits it.
- CPU false kill: a busy AFT missed three 5 second health probes. A health restart converted a short load event into a long warm outage.
- Executor-actor wedge: fresh daemon routes continued to open while AFT rejected more than 51,000 binds with `executor actor is not registered`. This was module-side, not a daemon rebind refusal.
- Slow configure: an AFT route remained inside configure for the full bind deadline while the frame loop and writer stayed live.
- Clean-exit supervision death: a module exited with code 0, the supervision task returned, and every later operator restart failed because the command channel was closed.
- Daemon key rotation: clients racing a daemon replacement could authenticate with stale connection-file material unless authentication failure was classified as reconnect-transient and the file was reread.

Local source specimens remain under `~/.local/share/cortexkit/aft/wedge-specimens/` and the durable daemon log under `~/.local/share/cortexkit/run/subc.log`. The suite reproduces faults that have an environmental trigger. The executor-actor storm has no known external trigger and is therefore a non-regression guard in the slow-warm scenario, not a claimed reproduction.

## 5. Kubernetes topology

### 5.1 Fleet resources

The campaign topology contains:

1. One or more `cortexkit-stack` StatefulSets, with one pod per universe and separate security profiles.
2. `chaos-controller`, a deterministic controller that executes admitted scenario state machines and owns the authoritative scenario ledger but has no provenance, campaign-admission, Kubernetes mutation, or generation-signing authority.
3. `effect-executor`, a campaign-scoped, non-restarting credential-boundary Pod pinned to the selected node, with a runner-owned host journal at `/var/lib/cortexkit-chaos/executor/<campaign-id>/`. It alone mutates Kubernetes fault/quarantine resources and prepares, signs, and delivers generation grants.
4. `chaos-aimock`, a cluster service outside the stack pods for deterministic provider traffic and network-fault coverage. This is a planned harness extension, not the current stateless `src/aimock-*` wrappers. Its Pod has exactly the production Bun listener and Rust authority/Store sidecar application containers plus the terminating `authority-run-init`; the two application containers each use their own Linux PID namespace; a dedicated state PVC and the read-only `active-campaign.json` File hostPath are mounted only in the sidecar, and a separate `authority-run` emptyDir carries only their Unix authority socket. The host runner's fixed `SOCK_STREAM` socket is exposed by hostPath only to the sidecar.
5. Exact ClusterIP control/data Services plus per-universe headless `fed-peer` Services only for admitted federation network classes; no generic stack discovery or target control Service.
6. One state PVC and one evidence PVC per StatefulSet ordinal.
7. A controller PVC plus the runner-created host journal for executor terms, effects, fencing epochs, and post-pod-kill convergence state.
8. Separate namespaced RBAC identities and NetworkPolicy.
9. A pinned optional Chaos Mesh chart dependency for dedicated clusters. An existing cluster-wide installation can be selected instead.
10. Digest-named immutable campaign-provenance, executor-key-binding, executor-epoch, calibration, scenario-enablement, and container-epoch admission ConfigMaps created only by the external runner. Every in-cluster service account is denied create, update, patch, and delete for those objects.

The chaos-aimock Pod's host and container bindings are independently admitted. In the host namespace, the runner socket peer and host-witness enrollment bind runner PID and start/executable, machine/boot/Node identity, host cgroup, campaign, and admission head. In the Bun and sidecar namespaces, the sidecar accepts only a host-witness-signed `ProcessActivation` plus a fresh connection challenge; that activation binds campaign, boot ID, Pod UID, container start, host PID and start, executable digest, receiver incarnation, and current freshness/head. `SO_PEERCRED` contributes only connection-local UID/GID, and its PID may be unmapped or zero; it is never identity or authority. No hostPath, state PVC, receiver lock, or runner socket is visible to Bun. Replacement follows the persisted revocation/quiescence barrier before a new pair is admitted.
`host-witness` is deliberately not a DaemonSet or Kubernetes service account. On SSH-controlled nodes the runner matches the presented host key to runner-owned inventory; local host control matches its inventory-bound machine identity directly. In both cases it reads root-owned machine ID/boot ID and matches them plus containerd's Kubernetes Node UID to the selected Node before enrollment. It then takes the exact binary from the authenticated release bundle, verifies the policy-declared hash, installs it at root-owned `/usr/local/libexec/cortexkit-chaos/host-witness`, and launches it through authenticated SSH or local root host control. That verified host identity, host-control channel, and root access to the local containerd socket are trust anchors. The runner provisions a fresh per-campaign signing key and mTLS certificate and records a runner-authenticated enrollment binding campaign and release raw-byte digests, SSH inventory identity, machine ID, Node UID, boot ID, binary hash, process PID and start time, key fingerprint, and monotonically increasing validity epoch. `host-witness` directly queries containerd, opens container rootfs files and host `/proc`/cgroups itself, hashes bytes, observes CRI identities and death, owns process/cgroup freeze cuts, and signs the raw observations. In-cluster agents may supply target hints or activation evidence but cannot sign provenance, CRI identity, death, or admission facts.

A host-witness key expires at campaign end and cannot cross a boot ID. The runner owns an append-only, runner-signed monotonic `admission-head` ledger. Each scope records the highest `(campaign, witnessValidityEpoch, rootGeneration, revocationSequence)` plus exact witness, container, and admission identities. Direct long-lived mTLS freshness streams run from the external runner to host-witness and to control-plane receivers outside the target universe pod: controller and effect-executor over their fixed mTLS lanes; chaos-aimock receives its runner freshness bytes through the fixed host `SOCK_STREAM` socket into the authority sidecar. Each durably stores its highest head and accepts work only when the request and capability equal that head and an unexpired short lease received directly on its stream. The authenticated capability manifest fixes the freshness TTL, renewal cadence, maximum stream gap, and spawn-lease TTL; there are no runtime tuning overrides. Lease liveness uses only receiver-local monotonic elapsed time.

For `stackd`, fault-agent, and workload inside a target pod, host-witness is the runner-owned freshness and action ingress outside Kubernetes. Those in-pod components expose no cluster freshness or control Service and accept only one-shot local deliveries from the enrolled host-witness, bound to its current head and the exact receiver incarnation. C11 may therefore freeze the declared stack and workload cgroups before its stack-container kill, while C12 may freeze or kill the complete target-pod cgroup; host-witness remains live outside every cut. NetworkPolicy exposes mTLS control ports only for the separate control-plane Pods; the host-witness host channel is outside Kubernetes and NetworkPolicy. Stream or heartbeat loss expires fail-closed: host-witness freezes affected product and mutation cgroups and kills or quarantines if the cut cannot be proved, while all other receivers reject work. Wall time is never freshness evidence.

On key rotation or executable-root drift, host-witness first atomically freezes the affected product cgroup and every mutation-worker cgroup, excluding only its fixed local ingress and the trusted fixed `stackd` launcher. Each control plane then durably closes the old action generation: it enumerates every authorized or in-flight request under the prior head, reconciles deterministic receiver-journal and external-API identities to exactly one terminal `NotStarted`, `Completed`, or `OutcomeAmbiguous`, revokes delivery authorization, kills rather than thaws the old mutation-worker incarnation, and proves no old continuation remains eligible. `OutcomeAmbiguous` enters the existing quarantine saga. Target-pod workers are reconciled through host-witness; separate control-plane receivers perform the same operation locally.

Only after that quiescence barrier does host-witness increment `rootGeneration`, sign the next `revocationSequence`, and send it to the runner. The runner durably advances and broadcasts `admission-head`; every surviving control plane persists the new head, target-pod receivers receive a new host-witness-bound incarnation, and all required acknowledgements precede revocation acknowledgement. A new head always starts a fresh mutation-worker incarnation, so an old stack frame is never thawed. If the cut, reconciliation, broadcast, or acknowledgements cannot be proved, host-witness kills the affected cgroup and the runner quarantines the campaign. Only then may the runner replace a witness with a new key, certificate, and higher validity epoch and repeat affected admissions. Stale capability replay, unexplained replacement, key drift, or loss of host-control/containerd trust fails closed; no in-cluster component can reenroll a witness.

```text
external runner -- authenticated SSH/local root control --> host-witness
external runner -- authenticated Kubernetes API ----------> immutable admissions
external runner -- direct mTLS freshness streams ----------> host-witness/control-plane receivers
host-witness ---- one-shot local current-head delivery ----> target-pod stackd/agent/workload
host-witness ---- local root opens ------------------------> containerd/rootfs/proc/cgroups
in-cluster agents -----------------------------------------> hints and activation evidence only
```

A StatefulSet is required because `stack-0` must remount the same state and evidence claims after pod replacement. Pod identity is the universe identity, while pod UID and container start time identify a particular machine epoch. A replacement stack may mount its PVC, but `stackd` may not spawn products until host-witness attests prior death and the stopped replacement root, the runner creates its exact container-epoch admission, and the effect-executor completes `ReleaseAuthorized -> Prepared -> Delivered -> Consumed` under the current admission head.

### 5.2 Stack pod

Every stack pod uses the exact `repository@sha256:<manifest-digest>` admitted by the external runner for `stack` and `workload`; shared-PID profiles add that same image as `fault-agent`:

- `stack`: runs `stackd`, `subc-core`, and all daemon-spawned production modules.
- `workload`: runs the production clients and workload ledger. It survives a `stack` container restart but necessarily dies with a whole-pod fault.
- `fault-agent`: present only in process/storage profiles, running the image in agent mode for process and filesystem faults.

The process and storage profiles set `shareProcessNamespace: true`; `platform-real` leaves it false and omits the in-pod agent. In shared-PID profiles Kubernetes' sandbox process is pod PID 1, not `stackd`. The relevant process relationships are:

```text
/pause (pod PID 1)
├── stack container
│   └── stackd
│       └── subc-core
│           ├── aft
│           ├── ck-broca
│           ├── mc-module
│           ├── synapse-module
│           │   └── synapse worker
│           ├── subc-mcp
│           └── fed-module             # capability-gated
├── workload container
│   └── workload-driver
└── fault-agent container
    └── chaos-agent
```

`stackd` is test infrastructure, not a product module supervisor. It starts one daemon generation and records its PID, start time, and container epoch. Host-witness maintains a monotonic executable `rootGeneration` over the read-only image root, `/opt`, fixed executable/config paths, launcher identity, and mounts that can affect executable resolution. In the storage profile, declared faultable state stores and evidence volumes are separate `noexec` mounts: their action-bound setup/cleanup mount transformations advance a distinct `storageGeneration` and do not revoke executable admission; fault injection may alter only declared state devices, never evidence contents. The agent's storage report is only a hint; host-witness signs the storage generation, exact action, noexec flags, target, and cleanup state under the C09/C14 injection contract. Undeclared mounts or any mount that can alter executable/root/path resolution revoke the epoch. Daemon restart scenarios kill and restart the entire `stack` container, while module lifecycle inside an admitted container remains exclusively owned by `subc-core`.

Before every daemon spawn, including first boot and stack-container restart, `stackd` obtains a generation grant from `https://effect-executor.<namespace>.svc`; it never accepts one from a controller replica. On container boot it generates one ephemeral signing key and boot nonce, writes the public key and nonce to `/run/chaos-stackd/incarnation.json` in that container's writable layer, and reuses them for every retry. The request carries campaign, universe, pod UID, container name, public key, nonce, and a projected audience-bound ServiceAccount token; `stackd` signs the request with the ephemeral key.

The effect-executor validates the token with TokenReview and persists the request. The sole normative grant graph is `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed`. In `AwaitingIncarnationAttestation`, host-witness resolves the exact CRI container, init PID and start time, cgroup, and canonical container ID, reads the nonce/public key through that container root, and signs the binding. Pod `resourceVersion` and container `startedAt` are supplemental only. The executor independently reads the phase-specific immutable admissions and current admission head before entering `AwaitingSpawnRelease`; controller state is insufficient.

Release authorization is a durable executor SQLite CAS requested by runner/controller policy and bound to the exact admitted container epoch, executor term, action, incarnation, phase tuple, admission head, host-witness final executable-root lease, `rootGeneration`, and all prerequisites. The authenticated runner is the sole calibration release requester; the admitted controller may request serving/genesis/replacement release under its assigned term. Normal replacement authorizes when admission, prior death, storage generation, and policy predicates hold; genesis mode omits only prior-death proof. C07 remains in `AwaitingSpawnRelease` until the squatter listener is proven. No signed grant exists before `ReleaseAuthorized`, and a retry before authorization returns only the same non-deliverable pending record.

Immediately before authorization, host-witness freezes every executable/root mutation-capable participant except trusted `stackd`, verifies the immutable read-only executable root, fixed launcher/config, current root generation, current not-revoked admission head, and any declared independent storage generation, then sends a single-use signed final executable-root lease over its runner-initiated bidirectional mTLS freshness stream; the runner forwards those opaque signed bytes to the executor over the declared runner-to-executor control stream, and the executor starts a short receiver-local monotonic deadline. `Prepared` atomically rechecks that lease, release authorization, current executor acquisition/term, phase-specific admissions, admission head, incarnation, and prior death where required. A duplicate at or after `Prepared`, every delivery attempt, and the consumed acknowledgement revalidate the same freshness-lease ID/digest/expiry policy, head, witness validity epoch, root and applicable storage generations, final lease, identity, term, phase, action, and prerequisites. Generation/head change or lease expiry invalidates the stored grant; no stale `Prepared` grant is returned.

Delivery records the exact grant before response. `stackd` verifies the runner-provisioned executor fingerprint, its own key/nonce/pod UID, phase tuple, exact admission head/root generation/final lease/freshness lease, host-witness signature, and all admission fields, then fsyncs the grant digest and sends a signed consumed acknowledgement. `Consumed` alone does not release user code. Host-witness next issues one short-lived single-use spawn lease bound to the freshness-lease ID/digest and expiry policy, admission-head tuple, witness validity epoch, root and applicable storage generations, grant-Consumed digest, executable fd/hash, container, and intended child identity.

`stackd` creates the child through the policy-fixed launcher under a mandatory pre-user-code ptrace exec stop. At that stop, host-witness verifies `/proc/<pid>/exe` against the preopened fd, rechecks every bound value and the still-unexpired freshness lease, atomically consumes the spawn lease, and only then detaches and releases the child. If `stackd` pauses or any value changes, release is refused and a replacement lease requires complete revalidation. This host-root exec-stop gate applies to every profile and is distinct from C10's later thread-group tracing. Mutation participants thaw only after child release and executable observation are durable. An unconsumed grant is tombstoned only after host-witness proves that container dead. Watcher/stream gaps, drift, stale/fake/mismatched/pre-authorized/phantom/wrong-term grants, or a generation/head change freeze and then kill/quarantine before revocation acknowledgement.

Container-epoch admission is deliberately complete before product spawn, not a cooperative service or NetworkPolicy gate. Host-witness directly measures the stackd-only executable root; `/opt` is read-only, product executable paths are fixed below `/opt`, state/evidence mounts are `noexec`, configuration cannot override executable paths, and trusted `stackd`/`subc-core` launch only fd-bound premeasured manifest entries. `stackd` does not spawn `subc-core` or any product until exact phase admissions match its CRI identity, the grant reaches `Consumed`, and host-witness consumes the current spawn lease at the child exec stop; therefore no product loopback endpoint exists before admission and freshness release. Dedicated no-network probe containers may execute fixed `--version` probes, but serving stacks do not spawn products for pre-admission measurement.

Module and worker replacements inside an unchanged admitted container inherit its container admission and may serve. Host-witness watches executable-root/task/mount/exec invariants and records `(PID, starttime, /proc/<pid>/exe hash, spawn nonce)` as evidence, not per-PID admission; C10 still holds its replacement at exec. A container change, writable/symlinked product path, executable override, undeclared or executable-affecting mount, in-place exec to undeclared bytes, or watcher gap triggers the atomic freeze/revocation protocol and fails the campaign. A declared action-bound `noexec` state/evidence transformation instead advances `storageGeneration`, retains executable admission, and remains subject to its own activation, evidence, heal, and zero-residual cleanup contract. The agent targets `(PID, starttime, executable hash)` to prevent delayed actions from striking a reused PID.

### 5.3 Security profiles

Capabilities are fixed for a pod lifetime, so the chart uses separate StatefulSet profiles rather than a single over-privileged pool:

- `platform-real`: no in-pod agent and no shared PID namespace; may receive ephemeral free-provider credentials only in `free-provider-observe`; runs PodChaos, StressChaos, and NetworkChaos. Its deterministic classes have no external provider edge; C16 alone uses `federation-direct-only`.
- `process-deterministic`: enables `SYS_PTRACE`, `KILL`, and `SYS_RESOURCE` for the agent, never mounts external provider credentials, sends provider traffic only to chaos-aimock, and is the required pool for C07, C10, C11, and C12. C12F alone adds the direct federation lane through `federation-direct-aimock`.
- `storage-deterministic`: runs the agent as privileged on the dedicated chaos cluster, with `SYS_ADMIN`, `MKNOD`, loop and device-mapper device access, and the profile-pinned seccomp policy. It uses chaos-aimock, disposable state, and never mounts external provider credentials. All mount operations execute after `nsenter` in the stack mount namespace, so the design does not depend on cross-container mount propagation; conformance must prove that assumption and record actual mount flags.

The process/storage capabilities above belong only to the separately isolated stack fault-agent profiles. They are never added to either production chaos-aimock container; the sidecar and Bun security context remains the pinned capability-free context in section 5.5.3.

Profiles use the same image and scenario schema. The controller selects an eligible pool and never adds capabilities to a running pod.

### 5.4 Persistent paths

Inside the pod:

```text
/var/lib/cortexkit/                    # state PVC
/var/lib/cortexkit/evidence/           # separate evidence PVC
/var/lib/cortexkit/evidence/calibration/<campaign>/...    # disposable universe evidence
/var/lib/cortexkit/evidence/campaigns/<campaign>/<universe>/...
```

Runner-owned host state stores the marker at `/var/lib/cortexkit-chaos/active-campaign.json`; admission-head/freshness, GC phase, and detached campaign-provenance journals live below `/var/lib/cortexkit-chaos/campaigns/<campaign>/`. On the standing k3s host, the storage class roots persistent volumes below `~/.local/share/cortexkit/chaos/volumes/`. CI uploads evidence before cluster teardown. No required post-fault artifact lives only in a container writable layer; the ephemeral incarnation marker is signed by host-witness and persisted in the controller/evidence ledgers before a grant is prepared.

State and evidence use separate volumes. Disk-full and corruption faults can exhaust or damage the state volume without destroying the evidence needed to diagnose them.

### 5.5 Chaos-aimock control plane

The existing stateless aimock wrappers remain suitable for ordinary E2E tests, but C03, C06, C10, and C12 require a new first-party durable chaos service. The production k3s service and the local C03 component-spine service are structurally separate as specified below; neither the present wrappers nor the local service is a production control path.

#### 5.5.1 Public terminal and cause contract

The public durable terminal outcomes are exactly `Delivered`, `Aborted`, `Abandoned`, and `DeliveryAmbiguous`. Every terminal record carries one required `cause` from this closed enum. It may carry `diagnosticDetail`, which is untrusted UTF-8 diagnostic text limited to 512 encoded bytes and never changes authorization, transition, or checker meaning.

| Public terminal | Legal required causes |
| --- | --- |
| `Delivered` | `ResponseFlushed` |
| `Aborted` | `SignedAbortBeforeDelivery` |
| `Abandoned` | `UpstreamFailedBeforeDelivery`, `ClientLostBeforeDelivery`, `ServiceShutdownBeforeDelivery`, `CrashRecoveredBeforeDelivery`, `CrashRecoveredBeforeAbortTerminal`, `AuthorityRevokedBeforeDelivery` |
| `DeliveryAmbiguous` | `UpstreamFailedAfterDeliveryStarted`, `ClientLostAfterDeliveryStarted`, `ServiceShutdownAfterDeliveryStarted`, `CrashRecoveredAfterDeliveryStarted`, `AuthorityRevokedAfterDeliveryStarted` |

`UpstreamFailed*` means failure in chaos-aimock's immutable response dependency chain, such as its scripted provider backend or response source. Failure or loss of the bound target client, workload, or product process uses `ClientLost*`.

`Aborted` is reserved exclusively for a valid, current, signed `AbortLatch` whose authority is durably recorded as `AbortAuthorized` before delivery and whose one terminal `Aborted` frame embeds the complete proof defined below. `AbortAuthorized` alone is not successful abort completion. Missing, invalid, stale, revoked, or conflicting authority is recorded and rejected without an abort transition and can never yield `Aborted`; a sidecar death after `AbortAuthorized` but before the terminal append is honestly recovered as `Abandoned{CrashRecoveredBeforeAbortTerminal}` and never upgraded to success. A correctly signed command against `DeliveryStarted` is stale and illegal. Conclusive proof that delivery never began yields `Abandoned` with its required cause; uncertainty after `DeliveryStarted` yields `DeliveryAmbiguous`.

For every non-success operational failure, shutdown, authority loss, client loss, or recovery, the durable `DeliveryStarted` watermark is the single disposition discriminator. The watermark append and fsync complete immediately before the first response header, body byte, socket delivery, or other delivery side effect. A valid pre-delivery signed abort is successful only when its one proof-bearing `Aborted` terminal frame is durable; that terminal and a successfully flushed delivery are the only authority or success terminals outside the discriminator.

The six legacy implementation terminals have this total replacement map. These names are migration vocabulary only and remain absent from the active state schema and emitted event vocabulary.

| Legacy implementation terminal | Public terminal | Required cause rule |
| --- | --- | --- |
| `DeliveryComplete` | `Delivered` | `ResponseFlushed` |
| `AbortedBeforeDelivery` | `Aborted` | `SignedAbortBeforeDelivery`, only with valid current signed `AbortAuthorized` authority |
| `DeliveryFailedBeforeStart` | `Abandoned` | exactly `UpstreamFailedBeforeDelivery` or `ClientLostBeforeDelivery`, selected from the durable failure fact |
| `Disarmed` | `Abandoned` | exactly `ServiceShutdownBeforeDelivery`, `CrashRecoveredBeforeDelivery`, `CrashRecoveredBeforeAbortTerminal`, or `AuthorityRevokedBeforeDelivery`, selected from the durable closure fact |
| `Abandoned` | `Abandoned` | `ClientLostBeforeDelivery`, joined to its enrolled witness death proof |
| `DeliveryAmbiguous` | `DeliveryAmbiguous` | the matching required post-`DeliveryStarted` cause from the first durable uncertainty fact |

The map is total over names, not a waiver of authority verification. A legacy unsigned or incomplete record is not importable into a production journal. A legacy abort label without valid current signed abort authority cannot become `Aborted`. A legacy ambiguous record without enough durable evidence to select one cause is rejected as malformed evidence.

#### 5.5.2 Durable episode, ingress, and path contract

The production receiver uses the fixed root `/var/lib/cortexkit/chaos-aimock` and takes `receiver.lock` for every read, validation, append, repair, and response-publication transaction. Its fixed paths and logical IDs are:

| Path or logical ID | Meaning |
| --- | --- |
| `receiver.lock` | fixed receiver lock at the production root |
| `/var/lib/cortexkit-chaos/active-campaign.json` | fixed read-only hostPath `type: File` marker mount in the authority container only; Bun has no mount and the sidecar verifies owner/mode/inode/digests |
| `aimock-authority.v1.jsonl` | sole sidecar-owned authority stream for receiver enrollment, process activation, volume-head acknowledgments, supersession/revocation, recovery seals/readiness receipts, and public-key facts |
| `aimock-episodes.v3.jsonl` | sole append-only state-position stream |
| `aimock-commands.v3.jsonl` | command and attestation replay artifacts |
| `aimock-audit.v3.jsonl` | sole sidecar-owned append-only ingress, rejection, and durable recovery plan/intent/completion/inventory audit stream |
| `command-bundles/sha256/<digest>.json` | immutable content-addressed canonical command bundle; `.cortexkit-tmp-<Hex32>` publication entries remain in this directory for same-filesystem atomicity |
| `ingress-bodies/<ordinal>-<digest>.bin` | immutable raw provider ingress body |
| `quarantine/` | fixed precreated top-level containment directory, structurally outside every content-addressed lookup path and preopened during authority initialization; recovery never creates it |

This additive physical-path pin does not change any wire or schema version. The production episode machine has these complete legal forward transitions. All unlisted state/input pairs are illegal and are durably rejected without changing the episode position.

| Current state | Verified input or durable fact | Next state | Required durable cut |
| --- | --- | --- | --- |
| no episode | signed `ArmLatch` | `Armed` | exact matcher bytes plus the accepted immutable T0 arm bundle's exact canonical bytes, post-fsync publication receipt, `armCommandBundleSha256`, `responseScriptSha256`, byteLength, status, and content type are durable before acknowledgement |
| `Armed` | first exact ingress match | `Held` | atomically lock immutable provider request identity, copy `armCommandBundleSha256` and the four response identity fields, and create handler attempt 1 |
| `Held` | signed `ReleaseLatch` | `ReleaseAuthorized` | release authority is durable; the exact arm bundle and response identity remain immutable and unconsumed |
| `ReleaseAuthorized` | live held handler, or the one permitted C12 exact-digest replacement | `DeliveryStarted` | load bytes only from the immutable arm bundle, copy the exact response identity, and append/fsync immediately before every possible delivery side effect |
| `DeliveryStarted` | successful response finish and flush | `Delivered` | exact `ResponseFlushed` proof fact is durable, then the `Delivered{ResponseFlushed}` terminal is appended/fsynced before handler close |
| `DeliveryStarted` | any post-start uncertainty | `DeliveryAmbiguous` | terminal cause is durable before the handler is closed |
| `Armed`, `Held`, or `ReleaseAuthorized` | valid current signed `AbortLatch` | `AbortAuthorized` | verified envelope and authority are durable before acknowledgement |
| `AbortAuthorized` | verified exact proof-bearing abort terminalization | `Aborted` | append and fsync one terminal episode frame whose required embedded `completeAuthorizedAbortProof` binds the exact authorized cut; then and only then close any live handler |
| `AbortAuthorized` | recovery proves the authorizing sidecar died before that terminal append | `Abandoned` | append and fsync `Abandoned{CrashRecoveredBeforeAbortTerminal}` with exact old-sidecar death proof and handler identity, then close/prove each handler before `EpisodeBoundary`; never synthesize abort success |
| `Armed`, `Held`, or `ReleaseAuthorized` | conclusive pre-delivery operational closure | `Abandoned` | required pre-delivery cause and proof are durable before any live handler is closed |
| `Held` or `ReleaseAuthorized` | enrolled C12 old-client death proof | same episode state | close only handler attempt 1; do not consume the script or terminalize the episode |
| any episode state | exact duplicate of a previously accepted command | same state | return the originally persisted exact `resultBytesBase64` bytes and exact receiver attestation without executing, parsing, or reserializing |

The single `Aborted` terminal payload has `additionalProperties:false` and requires `completeAuthorizedAbortProof`. That embedded object contains the complete exact `AbortAuthorized` prior episode `StoreAppendReceipt`, the accepted abort command's `actionIdentitySha256`, `actionEnvelopeSha256`, `controlRequestSha256`, `witnessEnvelopeSha256`, and `freshnessLeaseEnvelopeSha256`, all `FourAuthorityDigests` (`receiverEnrollmentDigest`, `processActivationDigest`, `signingFreshnessLeaseDigest`, and `signingAdmissionHeadDigest`), the exact handler/attempt identity, and `completionCause:"SignedAbortBeforeDelivery"`. Handler identity is a closed union with no partial arm. `NoHandlerArmed` has exactly `schemaVersion:"chaos.aimock-recovery-nested/v1"`, `tag:"NoHandlerArmed"`, `actionId`, positive `episode`, `expectedPriorState:"Armed"`, complete `preAbortArmedReceipt`, complete accepted-Arm `armedLineageReceipt`, complete `abortAuthorizedReceipt`, `handlerAttemptCount:0`, and explicit `matchedReceipt:null`, `matchedIdentitySha256:null`, `providerRequestIdentitySha256:null`, `handlerEnteredReceipt:null`, `handlerEnteredIdentitySha256:null`, `handlerId:null`, `handlerIncarnationId:null`, `clientId:null`, `clientIncarnationId:null`, `clientBindingId:null`, and `processIdentitySha256:null`, plus the exact `armCommandBundleSha256`, `armT0PublicationReceipt`, four-field `responseScriptIdentity`, and `currentAuthorityCut`. Replay must prove no `Matched` or `HandlerEntered` frame exists between the Armed and AbortAuthorized receipts. `ExactHandlerAttempt` has exactly the same schema version, `tag:"ExactHandlerAttempt"`, `actionId`, positive `episode`, `expectedPriorState` enum `Held` or `ReleaseAuthorized`, complete `preAbortEpisodeReceipt`, complete `abortAuthorizedReceipt`, `handlerAttemptCount` enum `1` or `2`, `attempt:1 or 2`, non-null `handlerId`, `handlerIncarnationId`, `clientId`, `clientIncarnationId`, `clientBindingId`, `processIdentitySha256`, `providerRequestIdentitySha256`, complete `matchedReceipt`, `matchedIdentitySha256`, complete `handlerEnteredReceipt`, `handlerEnteredIdentitySha256`, and the same exact Arm T0/bundle/response/current-authority joins. Every receipt is strictly prior to the terminal payload; action/episode/attempt and all identities cross-join. Both arms repeat the complete AbortAuthorized receipt and it must equal `completeAuthorizedAbortProof`'s outer prior receipt. Replay recomputes every digest and requires the reconstructed immediately prior episode receipt to equal the embedded `AbortAuthorized` receipt. There is no separate `CompleteAuthorizedAbort` frame, fact, schema, append, or fsync. The pure reducer API has no `CompleteAuthorizedAbortFact` type or branch. Death, EOF, socket close, generic handler closure, `CloseClient`, or sidecar shutdown after `AbortAuthorized` cannot return or imply `Aborted`: sidecar death before the terminal yields only `Abandoned{CrashRecoveredBeforeAbortTerminal}`, while client death or handler closure before the terminal yields the honest applicable `Abandoned` cause. Only validation of the complete proof-bearing `Aborted` payload against the exact `AbortAuthorized` prior receipt, followed by append+fsync of that one payload, advances durable state to `Aborted`; only then may the sidecar close the live handler. Before T1, signed Abort action/control and `CommandApplied` use the separate closed `AbortHandlerPlanIdentity` union: `NoHandlerArmedPlan` and `ExactHandlerAttemptPlan` contain exactly their corresponding fields above except `abortAuthorizedReceipt`, carry those exact plan tags, and contain no preview or receipt for the future frame. Only after T1 fsync returns the actual receipt may terminalization materialize `NoHandlerArmed` or `ExactHandlerAttempt` by adding that exact receipt.

`Matched` and `HandlerEntered` are immutable attempt facts, not episode states. The first exact match performs one atomic `Armed -> Held` transition with request identity and attempt ordinal. C03, C06, and C10 use one 1-based episode per PID generation. Enrolled host-witness death proof for the bound PID and start time before `DeliveryStarted` closes the handler and terminalizes that episode as `Abandoned{ClientLostBeforeDelivery}` before the next episode can arm. C03, C06, and C10 require this enrolled proof; C12 uses it only to close the old attempt. A TCP reset, HTTP close, socket EOF, controller claim, or timeout alone authorizes no transition.

Every provider ingress first durably spools its raw body and appends its audit fact, then performs matching or rejection. The ingress record contains monotonic ingress ordinal and episode-stream position, method, raw target, policy-selected normalized headers, path-free preopened-directory entry identity, size, digest, provider-request-identity digest, and matcher outcome. An unmatched ordinary request is rejected without creating an episode; any protocol error bytes are fixed receiver error output, not a response script and never enter delivery evidence. An action-like request with no matching armed episode is rejected without creating a synthetic episode. Once `Held` locks an identity, drift in body, target, headers, or identity digest is rejected without an episode transition.

C12 preserves the locked request identity and unconsumed script across old-attempt death. Only after a fresh signed `ReleaseLatch` compare-and-sets the exact `Held` receipt to `ReleaseAuthorized` and the sidecar verifies the signed `chaos.aimock-client-replacement-eligibility/v1` chain may one exact-digest replacement establish handler attempt 2 and append its dedicated `DeliveryStarted` fact before any response byte. Conformance observes the intermediate `Held` episode and rejects stale-prior-receipt, stale-freshness, duplicate-different-bytes, and pre-release replacement attempts. Every other replacement or digest is rejected without transition. Death after `DeliveryStarted` is `DeliveryAmbiguous{ClientLostAfterDeliveryStarted}` and never permits replacement delivery. A chaos-aimock crash while this episode is `Held`, or after `ReleaseAuthorized` but before `DeliveryStarted`, follows recovery to `Abandoned{CrashRecoveredBeforeDelivery}` with no replacement delivery.

All state facts for an episode use the episode stream. The internal order is ingress body and audit, match, atomic `Armed -> Held`, handler facts, C12 same-state advance when attempt 1 dies, replacement attempt 2 and `DeliveryStarted`, terminal fact, exact closure/death proof for every handler attempt, and then one `EpisodeBoundary`. A terminal frame is durable before a live handler is closed, while `EpisodeBoundary` is legal only after all live and dead attempts have exact closure/death proofs. No alternate stream may establish state, and no delivery byte may precede the dedicated branded `DeliveryStarted` append and fsync.

#### 5.5.3 Production native authority sidecar, topology, protocol, and transaction discipline

Production uses a minimal Rust `chaos-aimock-authority` authority/Store sidecar. It is not in-process Bun FFI, a preload, a generic signer, or a full Rust HTTP listener. In-process key secrecy fails because Bun and the signer share the same compromise, restart, debugging, memory, and file-descriptor namespace. The Rust sidecar owns the receiver key and Store; Bun is an untrusted bounded protocol client, provider-data listener, and delivery observer.

The production `chaos-aimock` Pod has exactly two application containers: the production Bun listener and the Rust authority/Store sidecar, plus one terminating root init container used only to prepare the shared socket directory. Kubernetes leaves their Linux PID namespaces distinct. A fixed `emptyDir` named `authority-run` is mounted at `/run/cortexkit/chaos-aimock` in both containers and exposes only the sidecar-owned `/run/cortexkit/chaos-aimock/authority.sock`; the emptyDir Unix socket remains the sole Bun/sidecar data channel. The sidecar container alone mounts the state PVC at `/var/lib/cortexkit/chaos-aimock`; Bun has no state-PVC mount and cannot open Store files or `receiver.lock`. The Pod pins `shareProcessNamespace: false`, `securityContext.supplementalGroups: []`, `securityContext.supplementalGroupsPolicy: Strict`, and `enableServiceLinks: false`; the admitted manifest also pins the exact Kubernetes node name, Node UID, and node architecture, and the sidecar verifies all three against host-witness/containerd runtime observations before activation; the sidecar pins exactly `runAsNonRoot: true`, `runAsUser: 65532`, `runAsGroup: 65532`; Bun pins exactly `runAsNonRoot: true`, `runAsUser: 65531`, `runAsGroup: 65531`; neither UID is root and the UIDs and primary groups are not shared. Both containers set `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, and `capabilities.drop: [ALL]`. Bun uses the reviewed `seccompProfile.type: Localhost` basename `cortexkit-chaos-aimock-bun.json`; the authority sidecar uses the distinct reviewed Localhost basename `cortexkit-chaos-aimock-authority.json`, explicitly including no `SYS_PTRACE`, `SYS_ADMIN`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `CHOWN`, or `FOWNER`. The sidecar also sets `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`. The two production application profiles are independently deny-by-default and deny ptrace and `process_vm_*`. For each admitted architecture, the runner stages policy-reviewed architecture-specific profile bytes under those fixed basenames before Pod creation, authenticates their SHA-256 digests in admission, and host-witness verifies the runtime-loaded profile digests and architecture; a basename without exact staged-byte and runtime-conformance digest equality is not admission. Conformance uses only the separately named `cortexkit-chaos-aimock-conformance-permissive.json` profile for the syscall-level positive control described below and never for production admission. The socket directory is sidecar-owned `0750` with owner `65532:65531`, and the socket is sidecar-created `0660` with owner `65532:65531`; Bun can connect but cannot create, replace, or enumerate any other writable sidecar path. The host runner listens on the fixed host socket `/run/cortexkit-chaos/runner-authority.sock` with `SOCK_STREAM`. A fixed read-only hostPath mount exposes that socket at the identical path only inside the authority container; Bun does not mount it. The sidecar opens exactly that fixed path after hardening, never accepts a caller path, and a new sidecar process starts a new session rather than reconnecting in-process.

At process entry, before key generation, marker access, authority reads, or Store replay, the sidecar enumerates `/proc/self/fd` and allows only reviewed diagnostics `0`, `1`, and `2`, each verified against the fixed logging policy. Any other inherited regular file, memfd, socket, pipe, directory, or unknown descriptor is a hard activation failure: the sidecar closes it, emits no authority decision, and does not bind either socket. The sidecar opens the runner socket, marker, Store, lock, authority journal, and every later file itself with `CLOEXEC` (and `O_NOFOLLOW` where a path is used). The conformance launcher injects a secret memfd and a socketpair before exec; the proof requires rejection before key generation, enrollment, Store/marker read, `AuthorityReady`, or Bun-socket bind, with no secret bytes or inherited descriptor retained.

The host-side and container-side handshakes are separate but join the same existing trust roots. Before any key generation or authority-journal read, the sidecar performs the inherited-FD gate defined below and then the host runner presents a versioned pre-lock session hello over `/run/cortexkit-chaos/runner-authority.sock`. The host runner observes its own host PID and start/executable; the hello binds that observation together with host machine ID, boot ID, Node UID, host-witness enrollment, campaign, admission head, and a fresh connection challenge. The host-witness-signed binding proves the runner's host cgroup and selected host; no socket peer PID claim replaces it. Bun connects only after `AuthorityReady`, echoes the fresh challenge, and presents the exact host-witness-signed `ProcessActivation` bytes plus its digest. The host runner/host-witness observes Bun's host PID and start rather than relying on its namespace PID, and that activation binds campaign, boot ID, Pod UID, container start, receiver incarnation, host PID and start, executable digest, and current freshness/head. The sidecar verifies the full signed chain, challenge, campaign, boot ID, Pod UID, container start, host PID and start, executable digest, and freshness before accepting the Bun session. `SO_PEERCRED` is checked only for connection-local UID/GID; its PID can be unmapped or zero and is never authority. Neither handshake carries a path, FD, keyring object, private key, boolean verdict, or new root.

Every read on both Unix `SOCK_STREAM` sockets goes through one `recvmsg` state machine; there is no `recv`/`read` bypass. It rejects ancillary data: `msg_controllen != 0`, `MSG_CTRUNC`, `SCM_RIGHTS`, and `SCM_CREDENTIALS` are all fatal protocol errors. Connections use a fixed 64-bit big-endian total-frame-length prefix followed by one canonical versioned UTF-8 JSON frame. The state machine handles transport fragmentation and coalescing, allocates only after the declared length is nonzero and within the applicable bound, and processes no application frame until all declared bytes arrive. It rejects zero or oversize lengths, truncated EOF, trailing bytes after the canonical JSON within the declared frame, duplicate or unknown JSON fields, noncanonical UTF-8 JSON, compression, and duplicate or out-of-order request IDs. Request IDs are strictly increasing per authenticated connection. Frames contain no file descriptors or path fields. Bootstrap/session/control-setup frames are at most 1 MiB; command frames are at most 16 MiB; provider/delivery frames are at or below the inclusive 6 MiB maximum; one bootstrap epoch is at most 16 MiB. Each connection has at most 16 MiB of aggregate payload buffered across both directions plus its 8-byte prefix, and a fixed 5-second deadline starts before reading the prefix or allocating payload and resets only on forward progress; no unbounded allocation occurs before length validation. `SO_PEERCRED` is retained only as a UID/GID connection check and never binds a PID. The runner channel supplies exact public bytes, never a path or authority decision; all such bytes remain untrusted until the sidecar independently verifies them against the fixed active marker, full signatures, transitive release joins, host-witness enrollment, and compiled/reviewed policy.

The chart pins the security context and mount ownership rather than accepting values. Before creating the chaos-aimock Pod, the external runner provisions the sidecar Store PVC with owner `65532:65532`, directory mode `0750`, and journal/file mode `0640`, then records a host-witness-signed ownership/inode/mode attestation. No root Store init or `fsGroup` mechanism is used. The sidecar opens the PVC only after independently checking that attestation and refuses activation on any ownership, mode, inode, or mount mismatch. The dedicated `authority-run-init` is pinned to the reviewed static binary `cortexkit-authority-run-init@sha256:<release-artifact-digest>`; the release manifest records that immutable digest and its review. The reviewed OCI image configuration has an empty `Env` list, and the admitted Pod manifest forbids both `env` and `envFrom` on this init container. The binary has the fixed authority-run path `/run/cortexkit/chaos-aimock`, UID/GID `65532:65531`, mode `0750`, and operation in compiled constants. Its container securityContext is exact: `runAsUser: 0`, `runAsGroup: 0`, `runAsNonRoot: false`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, then `capabilities.add: [CHOWN]`, and `automountServiceAccountToken: false`. It has no Store, marker, runner-socket, Secret, projected token, service-account-token, or any other mount; only the `authority-run` emptyDir is mounted. The fixed command contains only the binary path: the binary requires `argc == 1` and admits no caller arguments. It treats unavoidable OCI runtime environment bytes as untrusted: it reads none, clears the environment immediately on entry before any filesystem mutation, and derives every security input solely from compiled constants. Conformance varies those runtime-environment bytes and proves identical behavior with no environment read. The init container uses the third reviewed Localhost basename `cortexkit-chaos-aimock-init.json`, with the same architecture-specific staging, admission digest, and runtime-conformance checks. That runtime profile must allow the one initial OCI `execve` used to enter the static init binary. At the first instruction boundary supported by the binary, before any filesystem mutation, it sets `PR_SET_NO_NEW_PRIVS` and installs a second `SECCOMP_FILTER_FLAG_TSYNC` filter across all threads. The second filter denies `socket`, `connect`, `accept`, `accept4`, `send`, `sendto`, `sendmsg`, `recv`, `recvfrom`, `recvmsg`, all `mount`/`umount*`, `ptrace`, `process_vm_*`, `keyctl`/`add_key`/`request_key`, and subsequent `execve`/`execveat`. Its only post-filter allowlist is the exact fixed-directory metadata/file operations (`openat2`/`openat` constrained to the compiled path, `fstat`/`newfstatat`, `fchown`, `fchmod`, `close`), fixed diagnostic `write` on reviewed descriptors, and the loader/runtime, seccomp-install, signal, memory, and `exit`/`exit_group` calls required to perform that one operation. No container-specific NetworkPolicy is part of this guarantee: the seccomp deny list and absence of network syscalls enforce no network. The one-shot binary opens the mounted directory, verifies its mount/path identity, `fchown`s `65532:65531`, `fchmod`s `0750`, emits only fixed diagnostics, and exits. The runner proves the init container terminated successfully before Bun/sidecar start, credentials, listener bind, or admission. The fixed marker is a read-only `type: File` hostPath owned `root:65532`, mode `0640`, and opened with `O_NOFOLLOW`; the runner socket hostPath is read-only to the Pod, owned `root:65532`, mode `0660`, and mounted only in the sidecar. The `authority-run` emptyDir is the only shared writable mount: its directory is `65532:65531` mode `0750`, and only the sidecar may create or unlink entries. Bun receives only that directory, never the Store, marker, runner socket, campaign journals, or receiver lock. Conformance proves Bun's group can connect to the sidecar-created `0660` socket but cannot create, unlink, or replace any directory entry. It also injects attempted init command arguments, manifest `env`/`envFrom`, varied unavoidable OCI runtime-environment bytes, alternate file/path mounts, Secret/SA-token mounts, and network/socket inputs; the admitted manifest rejects the extra environment fields, the binary clears runtime environment bytes without reading them and uses only compiled security inputs, its seccomp filter denies all network and post-start exec paths, and the attempts cannot alter the compiled path or permissions. The harness proves `authority-run-init` exits successfully before either application container starts, before credentials, before listener bind, and before admission. The chart records these numeric IDs, modes, mount flags, init restrictions, seccomp allow/deny set, and ownership checks in topology evidence.

The fixed local paths and channels are:

| Fixed path or channel | Contract |
| --- | --- |
| `/var/lib/cortexkit-chaos/active-campaign.json` | fixed read-only hostPath `type: File` mount at the identical path in the authority container only; sidecar opens with `O_NOFOLLOW` and verifies fixed owner/mode/inode plus campaign/release/SPKI digests; it is not the full trust chain and is never substituted by a runner-streamed marker |
| `/var/lib/cortexkit-chaos/campaigns/<campaign>/` | runner-owned host campaign journals outside every PVC; the sidecar never opens or receives this as a path |
| `/var/lib/cortexkit-chaos/campaigns/<campaign>/volume-enrollment-heads.jsonl` | runner-owned monotonic signed `chaos.aimock-volume-enrollment-head/v1` ledger outside the Store PVC; the sidecar receives exact signed bytes, never this path |
| `/var/lib/cortexkit/chaos-aimock` | sidecar-only Store root |
| `/var/lib/cortexkit/chaos-aimock/receiver.lock` | sidecar-owned lock for every Store transaction |
| `/var/lib/cortexkit/chaos-aimock/aimock-authority.v1.jsonl` | sole sidecar-owned authority stream for enrollment, activation, volume-head acknowledgments, supersession/revocation, recovery seals/readiness receipts, and public-key facts |
| `/run/cortexkit-chaos/runner-authority.sock` | fixed hostPath-mounted runner `SOCK_STREAM` socket, mounted only in the sidecar |
| `/run/cortexkit/chaos-aimock/authority.sock` | fixed sidecar-to-Bun `SOCK_STREAM` socket on the shared `authority-run` emptyDir |
| `/run/cortexkit/chaos-aimock/authority-probe.sock` | fixed sidecar-served `SOCK_STREAM` probe socket on the same emptyDir; see 6.0.2 |

There are no caller-selected paths, keyrings, signers, clocks, configuration inputs, or authority verdicts. At exec, the inherited-FD gate runs before key generation, marker reads, Store reads, or authority replay; fixed non-secret diagnostics may use only the reviewed standard descriptors. The sidecar never receives a secret through arguments, environment, files, or Bun-owned descriptors. Socket ownership and mode are fixed by reviewed policy. Connection-local UID/GID checks are only a local access check; signed activation and host-witness/runner records bind the code identity and host. No peer credential is a trusted-code root.

The runner streams the exact public signed `campaign.json` and admission chain, exact campaign public-key records, host-witness enrollment chain, current signed freshness/admission-head records, current signed volume-enrollment head, and challenge/activation/supersession responses over the fixed host socket. The sidecar independently opens the fixed read-only File hostPath marker with `O_NOFOLLOW`, verifies fixed owner/mode/inode and received byte digests/SPKI hashes against it, and verifies full signature and transitive release joins against the received bytes and compiled/reviewed policy. The streamed bytes never substitute for the mounted marker. Raw field caps are: canonical control request 1 MiB, command bundle 10 MiB, each action/control, witness, freshness, and prepared-attestation envelope and each embedded death envelope/proof/freshness field 192 KiB, response script 4 MiB, and provider/request body 4 MiB. With worst-case base64 expansion, the 10 MiB bundle contributes at most 13.334 MiB, the 1 MiB control request at most 1.334 MiB, the four command-path 192 KiB fields at most 1 MiB, and fixed canonical metadata/framing at most 256 KiB: the total is below the 16 MiB command-frame cap. A 4 MiB script or body plus at most 2 MiB of bounded encoding/metadata fits at or below the inclusive 6 MiB provider/delivery-frame cap. The bootstrap framing is `chaos.aimock-authority-bootstrap/v1`: its 64-bit big-endian length prefix declares the complete canonical frame, whose fixed schema/version, type, sequence, byte length, and payload digest are checked before processing. Each encoded bootstrap frame is at most 1 MiB and one bootstrap epoch is at most 16 MiB; exact frame bytes and sequence order are retained. Stream fragmentation and coalescing are transport details handled only by the framing state machine. The runner-owned campaign journal path is never a sidecar input path. The channel supplies bytes, never a path, keyring object, boolean verdict, private key, or new root.

The cryptographic API boundary is structural. TypeScript and any Rust API that accepts caller-supplied public keys are offline/parity utilities only: every such function is named `verify...AgainstSuppliedKeys` and can return only the non-authoritative type `CryptographicallyVerifiedAgainstSuppliedKeys`. That result is unusable by production Store mutation, readiness, receiver signing, transition, or evidence-promotion APIs and is not convertible to an authority token or `Validated*` value. Bun sends bounded opaque bytes and receives bounded opaque results; it never supplies a parsed authority object, keyring, signer, clock, path, or verdict.

Production Rust exposes authority operations only as methods on an opaque private `AuthorityContext`. Neither the context nor any member keyring, signer, clock, path, boolean verdict, token brand, or `Validated*` authority value is public or caller-constructible. The sole private constructor uses compiled fixed paths and policy, opens the fixed marker itself inside the sidecar, independently verifies the exact streamed public bytes, acquires `receiver.lock` and replays the Store heads, verifies signed enrollment and activation, and reads the native live clock. It rechecks all context predicates at every operation and again immediately before signing. No offline/parity result can enter this constructor or any method receiver.

Production dispatch is a closed mapping from each operation or runner-frame type to exactly one expected schema constant and one exact parser. The compiled dispatcher has no generic versioned-document route, fallback parser, blacklist, substring test, or caller-selected schema. Its startup self-check proves the complete closed mapping contains only the schemas listed below before key generation, Store open or mutation, or either socket bind; an unknown or v2 entry fails by absence. After bind, an unrecognized type or a recognized type carrying any other schema is rejected by the same absence before operation-specific parsing or side effects.

The following cap registry is exhaustive. Every limit is inclusive over the exact decoded or encoded bytes named. Wire-frame and decoded-artifact caps reject `limit + 1` before allocating or parsing the bounded artifact. The embedded pre-recovery inventory sum is checked only after the outer 1 MiB recovery-plan frame has been bounded and its canonical JSON and schema have parsed, but before plan authority or append. The physical-inventory content-scan aggregate is checked before each file read. Each rejection preserves its typed cap error and occurs before authority, signature-dependent mutation, or Store mutation.

| Schema/frame class | Exact inclusive maximum |
| --- | --- |
| exact artifact bytes for each action/control signature envelope, witness envelope, and freshness envelope, plus decoded exact artifact bytes in each prepared receiver-attestation, death-envelope, death-proof, or death-freshness embedded field | 192 KiB independently |
| canonical `chaos.aimock-control-request/v3` bytes | 1 MiB |
| canonical `chaos.aimock-command-bundle/v3` bytes | 10 MiB |
| each native P0, T1, T2, T3, `CommandRejected`, or `CommandPreparationAbandoned` transaction frame | 16 MiB |
| each `chaos.aimock-authority-bootstrap/v1`, `chaos.aimock-authority-record/v1`, `chaos.aimock-receiver-enrollment/v1`, `chaos.aimock-process-activation/v1`, `chaos.aimock-freshness-head/v1`, `chaos.aimock-volume-enrollment-head/v1`, `chaos.aimock-store-replay-head-receipt/v1`, `chaos.aimock-store-replay-head-attestation/v1`, `chaos.aimock-receiver-supersession/v1`, `chaos.aimock-revocation/v1`, `chaos.aimock-no-prior-enrollment/v1`, `chaos.aimock-client-death-attested/v1`, `chaos.aimock-client-replacement-eligibility/v1`, `chaos.aimock-recovery-plan/v1`, `chaos.aimock-repair-intent/v1`, `chaos.aimock-repair-completion/v1`, `chaos.aimock-recovery-inventory/v1`, `chaos.aimock-safe-prefix-recovery-completed/v1`, or `chaos.aimock-authority-readiness/v1` frame | 1 MiB |
| sum of the four `C(PreRecoveryInventoryRootPreimage)` byte lengths embedded in one recovery plan | 256 KiB (`MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES = 262144`), independently of the 1 MiB frame cap |
| aggregate command-bundle plus ingress-body content examined while building the pre-recovery physical inventories | 128 MiB (`MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES = 134217728`), in addition to the 10 MiB bundle and 4 MiB ingress-body per-file caps |
| each provider-ingress or delivery request/response frame | 6 MiB, with each raw provider body or response script independently limited to 4 MiB |
| aggregate payload buffered per authenticated connection across both directions | 16 MiB, plus only the current 8-byte length prefix |

The smaller exact `Inspect`, duplicate, completion, and close limits in the operation table remain mandatory. One bootstrap epoch remains 16 MiB inclusive. There is no default 16 MiB cap or other fallback for an unclassified schema: absence from this registry is rejection. TypeScript parity and production Rust share a generated limit corpus with exact-boundary acceptance and `+1` rejection for every table row, but only Rust enforces production authority.

The following generated domain-separation registry is the complete non-signature aimock-v3 semantic digest family. Each row hashes `UTF8(domain) || 0x00 || encodedLength(C(value)) || C(value)` with SHA-256, where `encodedLength` is exactly the listed unsigned big-endian encoding. TypeScript and Rust semantic validators select both the domain and framing by row ID; callers cannot supply either value.

| Domain row ID | Exact domain | Length encoding |
| --- | --- | --- |
| `deathProof` | `cortexkit-chaos-aimock-death-proof/v1` | `U32BE` |
| `providerRequest` | `cortexkit-chaos-aimock-provider-request/v1` | `U32BE` |
| `handlerClosureProof` | `cortexkit-chaos-aimock-handler-closure-proof/v1` | `U32BE` |
| `quiescenceEvidence` | `cortexkit-chaos-aimock-quiescence-evidence/v1` | `U32BE` |
| `deliveryRequest` | `cortexkit-chaos-aimock-delivery-request/v1` | `U32BE` |
| `requiredFsyncVector` | `cortexkit-chaos-aimock-required-fsync-vector/v1` | `U32BE` |
| `historicalIntendedDisposition` | `cortexkit-chaos-historical-intended-disposition/v1` | `U64BE` |
| `preRecoveryInventoryVector` | `cortexkit-chaos-aimock-pre-recovery-inventory-vector/v1` | `U64BE` |
| `preRecoveryInventoryRoot` | `cortexkit-chaos-aimock-pre-recovery-inventory-root/v1` | `U64BE` |

This registry excludes signatures and signed-control preimages, whose signer-specific algorithms and framing remain in their signing tables. It also excludes the native Store head chain and ordinary raw-byte SHA-256 joins. No repair-completion-vector domain digest is currently consumed by the TypeScript validator, Rust validator, or fixture generator; adding one requires a new generated row before use.

All authority numeric forms are closed. Episode, accepted or prospective ordinal, host PID, executor term, witness epoch, root generation, volume generation, concrete storage generation, and every attempt-specific ordinal are strictly positive. Zero is reserved only for explicitly typed genesis positions, a nullable generation represented as `null`, counters whose schema explicitly starts at zero, and pre-handler attempt `0`; no other numeric field acquires a zero exception. Decimal-u64 strings are ASCII `0` or `[1-9][0-9]*` as permitted by the field's zero rule and reject a negative sign, `+` prefix, leading zero, non-digit, or value above `18446744073709551615`. JSON safe-integer fields reject fractions, negative values where unsigned, and values outside `[-9007199254740991,9007199254740991]` before coercion.

Every signed interval requires `notBefore < expiresAt`. Production validity is bound to the signed boot ID and native `CLOCK_BOOTTIME`, with `notBefore <= now < expiresAt`; equality at expiry rejects. The private `AuthorityContext` reads and checks that clock during construction, at every operation, immediately before signing, and again after expensive hashing, signature, replay, or file verification before any mutation or response release. A TypeScript value, caller value, wall clock, or offline parity verdict can never authorize or extend validity.

Receiver key generation occurs only inside the sidecar. The lifecycle schema roster, exact fields, wrappers, signers/preimages, prior receipts, volume/EAD/process joins, and no-self-receipt rules are exclusively the tables in section 5.5.3.7. Enrollment and activation remain distinct durable cuts; only activation plus current freshness/admission may construct private `AuthorityContext`, which rechecks native BOOTTIME, UID/GID, challenge, process, volume, marker, admission, and freshness before every operation/signature.

`ReceiverEnrollment` is the exact host-witness-signed payload/envelope in section 5.5.3.7, not an unsigned authority-frame claim. Its digest hashes the complete canonical envelope bytes; its authority record stores those exact bytes/digest, and its external post-fsync Store receipt alone establishes enrollment durability. `ProcessActivation` is separately the exact section 5.5.3.7 payload/envelope and can only follow enrollment plus the replay/attestation/runner-ack sequence.

The authority journal retains the exact received public campaign/admission bytes, signed volume-enrollment heads, public keys, signed ReceiverEnrollment and supersession envelopes plus their digests, host-witness enrollment chain, freshness/admission-head records, challenge/activation responses, recovery seals and their subsequent readiness receipts, and public enrollment facts for the full PVC and campaign-evidence retention period, including superseded and revoked enrollments. These exact bytes and frame digests permit offline verification after rotation; compaction may only archive exact hash-chained bytes with all evidence joins intact. A sidecar restart rotates receiver key, incarnation, enrollment, and freshness. A host reboot or new campaign cannot sign for an old receiver. Bun or sidecar session loss does not reconnect in-process: after external revocation/death/lock-release proof, the new sidecar performs its pre-lock handshake, acquires the lock, fully replays old authority and Store, alone persists signed `ReceiverSuperseded`, and only then enrolls and activates its new session.

If the runner socket closes, errors, or loses its authenticated session, the sidecar immediately closes the Bun authority socket and public admission, records the loss, and enters poisoned shutdown. It cannot continue on cached activation/freshness, open a replacement channel, or reconnect to a caller-selected socket. The fixed diagnostic sink may report the shutdown but cannot keep admission open.

The Bun socket exposes seven Bun operations, all bounded, versioned, request-ID-bearing, canonical, and path/FD-free. Every Bun operation rechecks receiver/campaign identity, live process activation, and freshness; no response leaks records across campaigns or receiver incarnations. The runner socket additionally carries asynchronous authority/event frames; these are not Bun operations and do not increase the command operation count.

| Runner-channel frame | Schema | Exact encoded maximum | Durable effect |
| --- | --- | --- | --- |
| Bootstrap/public authority bytes | `chaos.aimock-authority-bootstrap/v1` | 1 MiB per frame; 16 MiB per epoch | Pre-lock challenge/public-byte exchange only; no authority-journal write. |
| Freshness/admission head | `chaos.aimock-freshness-head/v1` | 1 MiB | Under `receiver.lock`, verify campaign, host-witness, head, strict freshness, and monotonic sequence; persist the accepted authority fact. |
| Revocation/quiescence | `chaos.aimock-revocation/v1` | 1 MiB | Under `receiver.lock`, verify revocation and prior-action/quiescence joins; close admission or advance the replacement barrier. |
| Volume enrollment head | `chaos.aimock-volume-enrollment-head/v1` | 1 MiB | Verify the runner signature, marker/admission-head join, PVC identity, monotonic generation/sequence/prior digest, `everEnrolled`, and non-regressing authority/Store heads; persist only through a sidecar-owned authority frame. |
| Receiver supersession | `chaos.aimock-receiver-supersession/v1` | 1 MiB | Cache the exact signed bytes during the new pre-lock handshake; only the new sidecar may verify them after lock acquisition and full replay and append/fsync `ReceiverSuperseded`. |
| Receiver enrollment | `chaos.aimock-receiver-enrollment/v1` | 1 MiB | Under `receiver.lock`, verify the host-witness signature and the exact field joins of section 5.5.3.7: the issued challenge, sidecar process and volume identities, the host-witness and campaign enrollment digests, and a `priorAuthorityReceipt` that is the exact no-prior or supersession receipt; then append/fsync `ReceiverEnrollment`. Admissible at `GenesisProof` or `Superseded` only. |
| Process activation | `chaos.aimock-process-activation/v1` | 1 MiB | Under `receiver.lock`, verify the host-witness signature and the exact field joins of section 5.5.3.7: the `receiverEnrollmentDigest` with its `receiverEnrollmentReceipt`, the issued challenge, sidecar and Bun process identities, and the signed volume-head envelope bytes with their digest and acknowledgment; then append/fsync `ProcessActivation`. Admissible at `VolumeAcknowledged` only. |
| Genesis no-prior enrollment | `chaos.aimock-no-prior-enrollment/v1` | 1 MiB | Cache the exact dual-signed bytes during the new pre-lock handshake; only the new sidecar may verify them after lock acquisition, and only against `everEnrolled:false`, both signatures, the EAD/marker/PVC/generation/provisioning joins, and a complete empty replay through its own FDs, then append/fsync `NoPriorEnrollment`. A bare local claim is never genesis authority, and an `everEnrolled:true`, lower-generation, or lower-head Store quarantines rather than proving genesis. Mutually exclusive with receiver supersession; admission legality of each arm is the lifecycle transition table’s: `NoPriorEnrollment` at `Empty` only, `ReceiverSuperseded` at `Empty` or `Revoked`. |
| `ClientDeathAttested` | `chaos.aimock-client-death-attested/v1` | 1 MiB; each envelope/proof/freshness byte field at most 192 KiB | No command nonce, ordinal, P0, or control acceptance. Under `receiver.lock`, verify the complete closed outer wire identity, its exact death-envelope/proof/freshness bytes and digests, every cross-join, current authority, exact prior receipt, attempt receipts, and event idempotency, then apply the exact reducer death fact. |
| `ClientReplacementEligibility` | `chaos.aimock-client-replacement-eligibility/v1` | 1 MiB; each embedded death envelope/proof/freshness field at most 192 KiB | C12 attempt 2 only. Under `receiver.lock`, verify the host-witness signature and complete attempt-1 death, replacement-process, Arm T0, provider, prior-state, freshness, admission, campaign, and receiver chain. It is not a control command and reserves no nonce or ordinal. |

The death/replacement family uses only the exact closed tables below. `DeathAttempt` is enum `0`, `1`, or `2`; `DeathPriorState` is enum `Armed`, `Held`, `ReleaseAuthorized`, `AbortAuthorized`, or `DeliveryStarted`; `ReplacementPriorState` is enum `Held` or `ReleaseAuthorized`. Every object has `additionalProperties:false`, fields in listed order, and no omitted/extra field.

| `ClientDeathAttested` ordered field | Exact type / null rule |
| --- | --- |
| `schemaVersion:literal("chaos.aimock-client-death-attested/v1")` | required |
| `tag:literal("ClientDeathAttested")` | required |
| `eventId:Id` | required |
| `campaignId:Id`; `scenarioId:Id`; `universe:NonnegativeInteger` | `Id`; `Id`; `NonnegativeInteger` |
| `episode:PositiveInteger`; `actionId:Id` | `PositiveInteger`; `Id` |
| `expectedPriorState:DeathPriorState`; `expectedPriorStoreReceipt:StoreAppendReceipt` | exact episode-state enum; `StoreAppendReceipt` strictly prior |
| `attempt:DeathAttempt`; `clientHostPid:PositiveInteger`; `clientHostStart:PositiveU64` | enum `0`, `1`, or `2`; `PositiveInteger`; `PositiveU64` |
| `receiverEnrollmentDigest:Sha256`; `processActivationDigest:Sha256`; `admissionHeadDigest:Sha256`; `volumeEnrollmentHeadDigest:Sha256` | `Sha256`; `Sha256`; `Sha256`; `Sha256` |
| `deathEnvelopeBytesBase64:CanonicalBase64`; `deathEnvelopeSha256:Sha256` | `CanonicalBase64` of exact signed death envelope; `Sha256` of decoded envelope bytes |
| `aimockDeathProofBytesBase64:CanonicalBase64`; `aimockDeathProofSha256:Sha256` | `CanonicalBase64` of exact `AimockDeathProof`; `Sha256` of decoded proof bytes |
| `freshnessLeaseEnvelopeBytesBase64:CanonicalBase64`; `freshnessLeaseEnvelopeSha256:Sha256` | `CanonicalBase64` of exact signed `chaos.aimock-freshness-lease/v3` envelope; `Sha256` |

The exact host-witness death observation inner payload is:

| `ClientDeathEnvelope` ordered field | Exact type / null rule |
| --- | --- |
| `schemaVersion:literal("chaos.aimock-client-death-envelope/v1")`; `tag:literal("ClientDeathEnvelope")` | required |
| `eventId:Id`; `campaignId:Id`; `scenarioId:Id`; `universe:NonnegativeInteger` | `Id`; `Id`; `Id`; `NonnegativeInteger` |
| `episode:PositiveInteger`; `actionId:Id`; `expectedPriorState:DeathPriorState`; `expectedPriorStoreReceipt:StoreAppendReceipt`; `attempt:DeathAttempt` | `PositiveInteger`; `Id`; episode-state enum; `StoreAppendReceipt`; enum `0`, `1`, or `2` |
| `boundClientRef:Id`; `clientBindingId:Id`; `clientRef:Id`; `clientIncarnationRef:Id` | `Id`; `Id`; `Id`; `Id` |
| `handlerRef:Id or null`; `processRef:Id or null`; `handlerIncarnationRef:Id or null` | `Id or null`; `Id or null`; `Id or null` |
| `lockedProviderIdentityDigest:Sha256 or null` | `Sha256 or null` |
| `handlerEnteredReceipt:StoreAppendReceipt or null`; `currentAttemptReceipt:StoreAppendReceipt or null` | `StoreAppendReceipt or null`; `StoreAppendReceipt or null` |
| `clientHostPid:PositiveInteger`; `clientHostStart:PositiveU64` | `PositiveInteger`; `PositiveU64` |
| `receiverEnrollmentDigest:Sha256`; `processActivationDigest:Sha256`; `admissionHeadDigest:Sha256`; `volumeEnrollmentHeadDigest:Sha256` | `Sha256`; `Sha256`; `Sha256`; `Sha256` |

`ClientDeathEnvelopeSigned` has exactly, in order, `schemaVersion:"chaos.aimock-client-death-envelope-signed/v1"`, `tag:"ClientDeathEnvelopeSigned"`, `innerPayloadSchemaVersion:"chaos.aimock-client-death-envelope/v1"`, `innerPayloadTag:"ClientDeathEnvelope"`, `signerRole:"host-witness"`, `signerKeyId:Id`, `signerSpkiSha256:Sha256`, `payloadBase64:CanonicalBase64`, `payloadSha256:Sha256`, and `signatureBase64:CanonicalBase64` (64 decoded bytes). Decoded payload is exactly `C(ClientDeathEnvelope)`. The signature preimage is `UTF8("cortexkit-chaos-aimock-client-death-envelope/v1") || 0x00 || U32BE(len(payloadBytes)) || payloadBytes`.

`AimockDeathProof` has exactly `schemaVersion:"chaos.aimock-death-proof/v1"`, `tag:"AimockDeathProof"`, `proofPayload:AimockDeathProofPayload`, and `proofDigest:Sha256`. Its payload is:

| `AimockDeathProofPayload` ordered field | Exact type / null rule |
| --- | --- |
| `schemaVersion:literal("chaos.aimock-death-proof-payload/v1")`; `tag:literal("AimockDeathProofPayload")` | required |
| `proofId:Id`; `enrollmentId:Hex32`; `witnessRef:Id`; `outcome:literal("conclusive-death")` | `Id`; `Hex32`; `Id`; literal `"conclusive-death"` |
| `campaignId:Id`; `scenarioId:Id`; `universe:NonnegativeInteger`; `episode:PositiveInteger`; `actionId:Id` | `Id`; `Id`; `NonnegativeInteger`; `PositiveInteger`; `Id` |
| `expectedPriorState:DeathPriorState`; `expectedPriorStoreReceipt:StoreAppendReceipt`; `attempt:DeathAttempt` | episode-state enum; `StoreAppendReceipt`; enum `0`, `1`, or `2` |
| `boundClientRef:Id`; `clientBindingId:Id`; `clientRef:Id`; `clientIncarnationRef:Id` | `Id`; `Id`; `Id`; `Id` |
| `handlerRef:Id or null`; `processRef:Id or null`; `handlerIncarnationRef:Id or null` | `Id or null`; `Id or null`; `Id or null` |
| `lockedProviderIdentityDigest:Sha256 or null` | `Sha256 or null` |
| `handlerEnteredReceipt:StoreAppendReceipt or null`; `currentAttemptReceipt:StoreAppendReceipt or null` | `StoreAppendReceipt or null`; `StoreAppendReceipt or null` |
| `clientHostPid:PositiveInteger`; `clientHostStart:PositiveU64` | `PositiveInteger`; `PositiveU64` |
| `receiverEnrollmentDigest:Sha256`; `processActivationDigest:Sha256`; `admissionHeadDigest:Sha256`; `volumeEnrollmentHeadDigest:Sha256` | `Sha256`; `Sha256`; `Sha256`; `Sha256` |
| `deathEnvelopeSha256:Sha256`; `freshnessLeaseEnvelopeSha256:Sha256` | `Sha256`; `Sha256` |

For attempt 0, state is Armed; handler, process, handler-incarnation, provider-digest, handler-entered, and current-attempt fields are null, while bound client, client reference/incarnation, binding, PID and start are non-null. For attempts 1/2 every ref, digest, and receipt is non-null and cross-joins the exact observed attempt. `proofDigest=H(UTF8("cortexkit-chaos-aimock-death-proof/v1") || 0x00 || U32BE(len(C(proofPayload))) || C(proofPayload))`. Outer death, signed envelope, proof, freshness envelope, prior receipt, all four authority/volume digests, and every repeated identity are byte-identical joins. The outer payload has no own append receipt. Exact duplicate is NoOp; any drift conflicts.

`chaos.aimock-client-replacement-eligibility/v1` is this exact inner payload:

| Ordered field | Exact type / null rule |
| --- | --- |
| `schemaVersion:literal("chaos.aimock-client-replacement-eligibility/v1")`; `tag:literal("ClientReplacementEligibility")` | required |
| `replacementEventId:Id`; `campaignId:Id`; `scenarioId:Id`; `universe:NonnegativeInteger` | `Id`; `Id`; `Id`; `NonnegativeInteger` |
| `episode:PositiveInteger`; `actionId:Id`; `attempt:literal(2)` | `PositiveInteger`; `Id`; literal `2` |
| `receiverId:Id`; `receiverIncarnation:Hex32`; `receiverEnrollmentDigest:Sha256`; `processActivationDigest:Sha256` | `Id`; `Hex32`; `Sha256`; `Sha256` |
| `newClientRef:Id`; `newProcessRef:Id`; `newClientHostPid:PositiveInteger`; `newClientHostStart:PositiveU64`; `newClientIncarnationRef:Id`; `clientBindingId:Id` | `Id`; `Id`; `PositiveInteger`; `PositiveU64`; `Id`; `Id` |
| `attempt1DeathEnvelopeBytesBase64:CanonicalBase64`; `attempt1DeathEnvelopeSha256:Sha256` | `CanonicalBase64` of exact signed death envelope; `Sha256` |
| `attempt1DeathProofBytesBase64:CanonicalBase64`; `attempt1DeathProofSha256:Sha256`; `attempt1DeathReceipt:StoreAppendReceipt` | `CanonicalBase64` of exact `AimockDeathProof`; `Sha256`; `StoreAppendReceipt` |
| `priorState:ReplacementPriorState`; `priorPayloadBytesBase64:CanonicalBase64`; `priorPayloadSha256:Sha256`; `priorStateReceipt:StoreAppendReceipt` | enum `Held` or `ReleaseAuthorized`; `CanonicalBase64` of exact prior payload; `Sha256`; `StoreAppendReceipt` |
| `armCommandBundleSha256:Sha256`; `armT0PublicationReceipt:ArmT0PublicationReceipt` | `Sha256`; `ArmT0PublicationReceipt` |
| `responseScriptSha256:Sha256`; `responseScriptByteLength:U64`; `responseStatus:ResponseStatus`; `responseContentType:ResponseContentType` | `Sha256`; `U64`; `ResponseStatus`; `ResponseContentType` |
| `providerRequestIdentitySha256:Sha256` | `Sha256` |
| `freshnessLeaseEnvelopeBytesBase64:CanonicalBase64`; `freshnessLeaseEnvelopeSha256:Sha256` | `CanonicalBase64`; `Sha256` |
| `admissionHeadDigest:Sha256`; `volumeEnrollmentHeadDigest:Sha256`; `executorTerm:PositiveInteger`; `phaseAdmissionSha256:Sha256` | `Sha256`; `Sha256`; `PositiveInteger`; `Sha256` |

No replacement field is nullable. The standard `SingleSignerEnvelope` wraps exactly `C(ClientReplacementEligibility)` with inner schema/tag, signer role `host-witness`, host-witness key/SPKI, and domain `cortexkit-chaos-aimock-client-replacement-eligibility/v1`. Attempt-1 death, prior payload/receipt, Arm publication/response/provider, freshness/admission/volume/executor/phase fields cross-join exactly. Unknown/unsigned/wrong encoding/tag/schema/signer/domain rejects before parser/effect. It reserves no nonce/ordinal and performs no release/delivery.

| Operation | Request / response schemas | Max request / response / body | Preconditions and durable effects | Response |
| --- | --- | --- | --- | --- |
| `Inspect` | `chaos.aimock-inspect-request/v1` / `chaos.aimock-inspect-response/v1` | 64 KiB / 256 KiB / 0 | Read-only current state, authority, activation, and freshness inspection; no mutation. | Bounded inspection for the authenticated receiver/campaign only. |
| `LookupDuplicate` | `chaos.aimock-lookup-duplicate/v1` / `chaos.aimock-lookup-duplicate-response/v1` | 128 KiB / 1 MiB / 0 | Call-time activation/freshness and exact nonce/ordinal/request joins; no mutation. | Exact stored `resultBytesBase64` bytes, `resultSha256`/status, and exact v3 attestation, copied without parsing, reserialization, or resigning. |
| `AcceptControlCommand` | `chaos.aimock-accept-control-command/v1` / `chaos.aimock-accept-control-command-response/v1` | 16 MiB / 16 MiB / 1 MiB | Arm/Release/Abort signed raw components; validates authority, freshness, prior state, then executes P0 through T3 below. Command frames have the 16 MiB cap to carry the reviewed 1 MiB request body and 10 MiB command bundle plus bounded canonical/base64 overhead. | Exact stored `resultBytesBase64` bytes and v3 attestation, exact persisted preparation-abandonment result bytes, or durable rejection. |
| `ProviderIngress` | `chaos.aimock-provider-ingress/v1` / `chaos.aimock-provider-ingress-response/v1` | 6 MiB / 6 MiB / 4 MiB | Bounded request metadata/body; sidecar spools ingress and applies matching, `HandlerEntered`, and `Held` facts under the lock. | Exact admitted script identity or bounded rejection/hold result. |
| `BeginDelivery` | `chaos.aimock-begin-delivery/v1` / `chaos.aimock-begin-delivery-response/v1` | 6 MiB / 6 MiB / 4 MiB | Requires the exact Held/ReleaseAuthorized/replacement cut; sidecar appends and fsyncs `DeliveryStarted` before returning approved script bytes. | Approved exact script bytes only after the delivery watermark. |
| `CompleteDelivery` | `chaos.aimock-complete-delivery/v1` / `chaos.aimock-complete-delivery-response/v1` | 256 KiB / 64 KiB / 0 | Listener reports exact response digest/status plus independent received-byte evidence digest from the client-side Broca WAL/observer; the observation is non-authoritative but must join the approved script and `DeliveryStarted` watermark before the sidecar appends the legal terminal fact. | Exact terminal result or durable ambiguity/rejection. |
| `CloseClient` | `chaos.aimock-close-client/v1` / `chaos.aimock-close-client-response/v1` | 64 KiB / 64 KiB / 0 | Closes this connection only; no state mutation and never an abort. | Close acknowledgement. |

The accepted Arm T0 command bundle is the sole source of response-script bytes. `ArmT0PublicationReceipt` is an opaque native content receipt created only after write-all to the content-addressed temporary file, file fsync, exact same-descriptor reread, stable file identity/length/mode/link metadata, atomic no-replace publication, parent-directory fsync, safe-descriptor reopen, and exact byte equality; it binds file identity, parent-directory identity, canonical byte length, `commandBundleSha256`, and completion of both fsync cuts. The Store retains the exact canonical T0 bytes and this completed receipt, and the accepted Arm T1 payload binds the complete prior receipt without embedding the receipt into the T0 file itself. Normatively, `armCommandBundleSha256 = H(exact canonical chaos.aimock-command-bundle/v3 bytes of the episode's accepted ArmLatch T0 bundle)`. Its immutable descriptor is required and exact: `responseScriptSha256` is `H(raw response-script bytes)`, `responseScriptByteLength` is the decoded byte count as canonical decimal u64, `responseStatus` is the integer HTTP status in `100..599`, and `responseContentType` is the canonical lowercase ASCII type/subtype with no parameters, whitespace, obs-fold, or duplicate syntax. At `ArmLatch`, under `receiver.lock`, the sidecar opens `command-bundles/sha256/<commandBundleSha256>.json` relative to a preopened fixed directory with `openat2` resolution constraints and `O_NOFOLLOW`, requires the file identity to equal `ArmT0PublicationReceipt`, rereads exact canonical bytes, recomputes their digest and descriptor, and requires `commandBundleSha256 = armCommandBundleSha256` before T1. The pointer is computed by the sidecar and is absent from caller-controlled request fields.

Under `receiver.lock`, at every ReleaseLatch, AbortLatch, provider ingress, delivery operation, replay, evidence read, C12 replacement, and exact-duplicate lookup, the sidecar loads the prior `Armed` pointer and `ArmT0PublicationReceipt`, reopens that exact immutable T0 through the preopened safe directory descriptor with identity and metadata equality, and recomputes `armCommandBundleSha256` and all four response identity fields from its exact bytes and requires equality with every persisted copy before any transition, return, or proof. A missing, mutable, noncanonical, symlinked, wrong-digest, or descriptor-drifted bundle is corruption and closes admission. No later command, caller, duplicate, or replacement may supply, introduce, or modify the pointer or script identity.

`BeginDelivery` accepts only episode/attempt and connection binding fields. It has no caller script, script digest, byte length, status, or content-type field. Under `receiver.lock`, the sidecar follows the prior `Armed` pointer and publication receipt, safely reopens the immutable T0 arm bundle through the preopened directory descriptor, verifies exact file identity/metadata, and recomputes its canonical digest and descriptor, appends and fsyncs `DeliveryStarted` with the exact arm pointer and descriptor only after all persisted copies agree, and only then returns those bytes. `CompleteDelivery` cannot override identity: it reports observed status/digest and independent Broca received-byte evidence, and the sidecar accepts a terminal only when those observations join the persisted descriptor and watermark. C12 replacement uses the same arm bundle and descriptor; a same-nonce duplicate returns the stored identity/result without a new delivery, while a different script/digest is rejected before transition.

`AcceptControlCommand` with signed `AbortLatch` follows the same P0-T3 contract into `AbortAuthorized`. While delivery has not started, under `receiver.lock` the sidecar reopens and verifies the prior Armed T0 bundle, then appends and fsyncs exactly one terminal `Aborted` episode frame with the required embedded `completeAuthorizedAbortProof`; only after that single terminal fsync may it close a live handler and later append `EpisodeBoundary` before T4 response release. A stale abort after `DeliveryStarted` is rejected or yields the existing ambiguous disposition. `CloseClient`, runner shutdown, process shutdown, or an unterminalized `AbortAuthorized` can never authorize or imply successful abort completion; recovery of the latter uses `Abandoned{CrashRecoveredBeforeAbortTerminal}`.

Every mutating operation is composite and reducer-constrained. There is no generic `ApplyEvent`, `Sign`, `Hash`, or `Append`; Bun cannot ask the sidecar to perform a cryptographic primitive or arbitrary journal mutation. The sidecar withholds any signed or approved script until `DeliveryStarted` is durable. A compromised Bun can still write arbitrary network bytes through its HTTP listener; this split listener cannot physically prevent those bytes. Such bytes lack the sidecar receipt, approved-script digest, terminal joins, and exact evidence required for campaign promotion and therefore fail evidence/campaign admission. The listener must also return independent client-side received-byte evidence, such as a Broca WAL/observer digest, joined to the sidecar's `DeliveryStarted` record, approved script digest, exact response digest/status, and reported completion. `CompleteDelivery` alone is a non-authoritative observation and can never prove delivery or promotion. If physical prevention becomes a threat requirement, the HTTP listener must move into Rust.

The production wire is a clean v3 cutover. The current strict v2 command and receiver-attestation schemas do not contain the four new authority digests or the response-script/T1 joins, so v2 is not extended in place. The exact accepted-command schemas are `chaos.aimock-command-record/v3` and `chaos.aimock-receiver-attestation/v3`; no production parser, fixture, journal reader, or configuration accepts a v2 command or receiver-attestation document after native cutover. The local C03 vocabulary is a separate local schema and may retain legacy names only inside its isolated local binary.

##### 5.5.3.1 v3 canonical bytes, digests, and signatures

`C(x)` means RFC 8785 JSON Canonicalization Scheme over an object with no duplicate keys, no BOM, no insignificant whitespace, only finite JSON numbers within the declared safe-integer bounds, and UTF-8 output. A parser rejects a noncanonical encoding rather than normalizing it. `H(b)` means lowercase hexadecimal SHA-256 of the exact bytes `b`. Base64 is RFC 4648 standard alphabet with required padding and no whitespace; a digest of a base64 field is over the decoded bytes unless the field explicitly says `*EnvelopeSha256`, in which case it is over the exact signed envelope bytes. Every schema-declared decimal u64 field is a canonical ASCII decimal string. An “exact ordered fields” table fixes schema declaration/review order only; it does not override JSON object-key order. Every canonical JSON object on wire or disk uses RFC 8785 key ordering exclusively. Only array element order and an explicitly written non-JSON signature-preimage concatenation preserve their stated order.

The exact digest meanings are fixed: `actionIdentitySha256 = H(C(action-identity payload))`; `actionEnvelopeSha256 = H(exact signed action envelope bytes)`; `controlRequestSha256 = H(C(exact v3 control request))`; `witnessEnvelopeSha256 = H(exact signed host-witness envelope bytes)`; `freshnessLeaseEnvelopeSha256 = H(exact signed freshness-lease envelope bytes)`; `commandBundleSha256 = H(exact C(chaos.aimock-command-bundle/v3) bytes)`; `armCommandBundleSha256 = H(exact canonical chaos.aimock-command-bundle/v3 bytes of the episode's accepted ArmLatch T0 bundle)` and equals `commandBundleSha256` for ArmLatch; `receiverEnrollmentDigest = H(exact signed ReceiverEnrollment envelope bytes)`; `processActivationDigest = H(exact signed ProcessActivation bytes)`; `signingFreshnessLeaseDigest = H(exact signed lease bytes used at the signing cut)`; and `signingAdmissionHeadDigest = H(exact signed admission-head bytes used at the signing cut)`. These are independent values even when two source objects happen to contain the same semantic fields.

Exact duplicate results are persisted, not reconstructed. In each `CommandPrepared`, `CommandCommitted`, and `AttestationStored` wrapper, `resultBytesBase64` is required, bounded to 1 MiB decoded bytes, and contains the exact canonical response/result bytes that the operation would return; `resultSha256 = H(decoded resultBytesBase64)`, and `resultStatus` is copied alongside it. The sidecar verifies the digest before each wrapper append, copies the exact base64 bytes through T2/T3, and returns the decoded bytes without parsing, reserializing, or rebuilding them. The inner command record and signed receiver attestation carry only `resultStatus` and `resultSha256`; raw result bytes are forbidden there and their digest points to the wrapper's exact bytes.

The command-record bytes are exactly `C(commandRecordWithoutSignature)`. Its digest is `commandRecordSha256 = H(commandRecordBytes)`. The command record contains no `commandRecordSha256`, `receiverAttestationSha256`, an actual T1 receipt, T2 receipt, T3 receipt, signature, wall-clock timestamp, response-script bytes, `resultBytesBase64`, raw result bytes, private key, or caller-selected path. Thus computing its digest has no self-reference. The v3 receiver-attestation signature preimage is exactly:

```text
UTF8("cortexkit-chaos-receiver-attestation/v3") || 0x00 ||
U32BE(len(signingKeyId)) || UTF8(signingKeyId) ||
U32BE(len(commandRecordSha256)) || ASCII(commandRecordSha256) ||
U32BE(len(attestationPayloadBytes)) || attestationPayloadBytes
```

`attestationPayloadBytes` is `C(receiverAttestationPayload)` with the signature fields excluded; it contains exact independently fixed T1 payload bytes only, never a T1 preview, receipt, head, position, frame digest, or payload digest. The v3 document carries `signingKeyId` and the Ed25519 `signatureBase64`; it carries no digest of itself. The signed action/control/witness/freshness envelopes use their own versioned domain-separated preimages and are hashed as received; the sidecar never signs a caller-provided digest. The native Store frame is acyclic and deterministic. Let `P` be the exact canonical payload bytes supplied before append, `J = UTF8(journalId)`, `S = U64BE(sequence)`, and `D` be the 32 decoded bytes of `previousHeadDigest` (all zero only for an explicit genesis head). Compute `payloadSha256 = H(P)` and `headDigest = H(UTF8("cortexkit-chaos-native-store-head/v3") || 0x00 || U32BE(len(J)) || J || S || D || U64BE(len(P)) || P)`. The complete frame object is exactly `C({version:"chaos.native-store-frame/v3",journalId,sequence:<canonical-decimal-u64>,previousHeadDigest,payloadBase64:<RFC4648(P)>,payloadSha256,headDigest})`; the exact framed bytes are that canonical object followed by the single byte `0x0a`. `sequence` is the prior sequence plus one and is strictly positive; only the typed empty-journal genesis position uses sequence and offsets zero with the all-zero previous head. No append-time wall clock, random value, file identity, offset, receipt, or other nondeterministic field exists in this envelope. For fixed `P`, `journalId`, `sequence`, and `previousHeadDigest`, the encoder is pure and returns byte-identical output; `receiver.lock` fixes those inputs and the prospective offsets. The in-frame `headDigest` is only this precomputable chain checksum and is not a persistence receipt. `frameDigest = H(exact framed bytes including 0x0a)` is outside the frame.

**NO ARTIFACT MAY TRANSITIVELY CONTAIN ANY RECEIPT, PREVIEW, DIGEST, HEAD, POSITION, OR RECEIPT-SHAPED/BRANDED FIELD OF ITS OWN CURRENT APPEND OR ANY FUTURE APPEND.** This prohibition applies through every nested object and every canonical/base64/opaque byte field. Each encoded field must declare its exact inner schema, or an exact opaque producer/type with no parser; undeclared inner content fails closed. Schema closure and self-reference conformance decode and recursively inspect every declared canonical/base64 field for current/future receipt-shaped content before mutation. A post-hoc offline corpus/evidence container may pair already-completed payload bytes with their past external receipt only because that container is never a production append/wire payload or authority input; it still cannot contain a receipt that was current/future when the paired payload was encoded.

The opaque native `StoreAppendReceipt` exists only after write-all, file `fsync`, exact range reread from the same descriptor, byte equality, and stable pre/post-reread `fstat` metadata. Its complete fields are `journalId`, `fileIdentity` (exact device and inode), `sequence`, `startOffset`, `endOffset`, `framedLength`, `previousHeadDigest`, `payloadSha256`, `frameDigest`, and `headDigest`; offsets and lengths are canonical u64 values and end is exclusive. It is never serialized into the frame or payload it identifies. Replay reads exact framed bytes from an already verified stable descriptor, validates canonical base64/payload/digests/chain/offsets, and deterministically reconstructs the same receipt. Under `receiver.lock`, the same encoder can preview exact prospective framed bytes and predicted receipt fields from the current stable descriptor and journal head, but that runtime-ephemeral preview is never serialized before the append and is not evidence of persistence. When an append has a preview, the writer may release its post-fsync receipt only after the reconstructed actual receipt equals the preview field-for-field across `journalId`, `fileIdentity`, `sequence`, `startOffset`, `endOffset`, `framedLength`, `previousHeadDigest`, `payloadSha256`, `frameDigest`, and `headDigest`. Any mismatch poisons the writer, returns no receipt, grants no authority, and requires quarantine/replay; comparing only bytes, digest, or head is insufficient. Bun and TypeScript never encode production frames; offline parity recomputes bytes and receipts without authority.

##### 5.5.3.2 Required v3 command record

`chaos.aimock-command-record/v3` is an object with `additionalProperties: false`. Its complete required field set is:

```text
schemaVersion = "chaos.aimock-command-record/v3"
tag = "CommandRecord"
commandBundleSha256, armCommandBundleSha256, armT0PublicationReceipt
responseScriptSha256, responseScriptByteLength, responseStatus, responseContentType
campaignId, scenarioId, universe, phaseAdmissionSha256
actionId, actionIdentitySha256, actionEnvelopeSha256, controlRequestSha256
providerRequestIdentitySha256 (sha256 or null)
witnessEnvelopeSha256, freshnessLeaseEnvelopeSha256
receiverEnrollmentDigest, processActivationDigest
signingFreshnessLeaseDigest, signingAdmissionHeadDigest
pvcUid, volumeHandle, volumeGeneration, volumeEnrollmentHeadDigest
executorTerm, leaseAcquisitionId, leaseAcquisitionTokenSha256
witnessValidityEpoch, rootGeneration, storageGeneration (PositiveU64 or null)
preparationId
nonce, operation, episode, prospectiveAcceptedOrdinal
priorJournal, plannedT1PayloadBytesBase64
resultingState, resultStatus, resultSha256, terminalCause (enum or null)
```

`nonce` is 32 decoded bytes represented as 64 lowercase hex characters; `operation` is exactly `ArmLatch`, `ReleaseLatch`, or `AbortLatch`; `episode` and `prospectiveAcceptedOrdinal` are positive safe integers; `resultStatus` is exactly `Accepted` for a newly committed T1; and `resultSha256` hashes the exact decoded `resultBytesBase64` bytes persisted by the wrappers. Rejected and duplicate requests return their persisted result or audit fact and never instantiate a command record. `priorJournal` is the complete already-observed receipt for the prior `aimock-episodes.v3.jsonl` frame plus its episode state. `plannedT1PayloadBytesBase64` decodes to the exact canonical `CommandApplied/v3` payload bytes, capped at 16 MiB; it contains no receipt-shaped field. Under the lock, recovery recomputes append framing from the then-current observed head only after P0 is durable. `terminalCause` is null except for a command whose resulting state is terminal and uses the closed cause enum in section 5.5.1. No field is optional; nullable fields must be present as JSON `null`.

##### 5.5.3.3 `CommandApplied/v3` T1 frame

`CommandApplied/v3` is the T1 episode payload, with `additionalProperties: false`. Its payload bytes are exactly `C(payload)` and the native encoder deterministically frames them as specified above; the post-fsync `StoreAppendReceipt` is external and is not a field in this payload. It is independently fixed before P0 and contains exactly: `kind:"CommandApplied"`, `schemaVersion:"chaos.aimock-command-applied/v3"`, `campaignId`, `scenarioId`, `universe`, `phaseAdmissionSha256`, `actionId`, `commandBundleSha256`, `armCommandBundleSha256`, complete prior `armT0PublicationReceipt`, `actionIdentitySha256`, `actionEnvelopeSha256`, `controlRequestSha256`, `providerRequestIdentitySha256` (sha256 or null), `witnessEnvelopeSha256`, `freshnessLeaseEnvelopeSha256`, `receiverEnrollmentDigest`, `processActivationDigest`, `signingFreshnessLeaseDigest`, `signingAdmissionHeadDigest`, `pvcUid:Id`, `volumeHandle:OpaqueId`, `volumeGeneration:PositiveU64`, `volumeEnrollmentHeadDigest:Sha256`, `preparationId`, `nonce`, `operation`, `episode`, `prospectiveAcceptedOrdinal`, `priorJournal`, all four immutable response identity fields, `resultingState`, and `reducerFact`. `preparationId` is generated by the sidecar as exactly 32 random bytes before P0, represented as 64 lowercase hex characters, and is unique for the receiver incarnation. Every digest in this T1 payload hashes an independently received artifact whose canonical bytes exclude P0 receipts, prepared artifact hashes, and actual T1 receipts.

`reducerFact` is the closed canonical fact for the selected `ArmLatch`, `ReleaseLatch`, or `AbortLatch` transition and contains no journal coordinates or derived artifact digests. T1 explicitly forbids `commandRecordBase64`, `commandRecordSha256`, `receiverAttestationBase64`, `receiverAttestationSha256`, a P0 receipt, `plannedT1PayloadBytesBase64`, an actual T1 receipt, `sequence`, `startOffset`, `endOffset`, `framedLength`, `payloadSha256`, `frameDigest`, `headDigest`, or any T2/T3 receipt, any field whose hash or signature preimage includes a prospective/actual T1 position, raw result bytes, a private key, or a caller path. T1 therefore contains no P0 bytes or prepared hashes and cannot participate in a hash fixed-point. The append path computes physical framing transiently from the then-current observed head and stores no prediction; it appends only the exact P0-stored T1 payload bytes.

##### 5.5.3.4 Required v3 receiver attestation

`chaos.aimock-receiver-attestation/v3` is also `additionalProperties: false`. Its complete required field set is every command-record field above, with `schemaVersion` set to the attestation constant and `tag:"ReceiverAttestation"` instead of the command-record tag, copied byte-for-byte, plus these additional fields:

```text
receiverId, receiverIncarnation, receiverRole
receiverKeyId, receiverSpkiSha256
commandRecordSha256
signingKeyId, signatureBase64
```

The attestation adds no command choice or script bytes. It copies `preparationId` from the command record and its inherited `plannedT1PayloadBytesBase64` is exact T1 payload bytes, not a preview; T2 and T3 later cross-join the actual T1 receipt. `H(commandRecordBytes)` must equal `commandRecordSha256`. `receiverRole` is exactly `authority-sidecar`; `receiverKeyId` and `receiverSpkiSha256` are the enrolled sidecar key identity; `signingKeyId` must equal `receiverKeyId`; and `signatureBase64` is the only signature field. The attestation forbids command-record bytes, response-script bytes, `resultBytesBase64`, raw result bytes, an actual T1 receipt, a T2/T3 receipt, private material, caller paths, wall-clock freshness, and any field not listed above.

##### 5.5.3.5 v3 wrappers and cross-joins

The command wrappers are payloads, never frame-plus-receipt objects. Their sole exact ordered field definitions are the typed `CommandPrepared`, `CommandPreparationAbandoned`, `CommandRejected`, `CommandCommitted`, and `AttestationStored` declarations in section 5.5.3.8. For every wrapper, the current append's `journalId:JournalId`, `fileIdentity:StoreFileIdentity`, `sequence:PositiveU64`, `startOffset:U64`, `endOffset:U64`, `framedLength:U64`, `previousHeadDigest:Sha256`, `payloadSha256:Sha256`, `frameDigest:Sha256`, and `headDigest:Sha256` exist only in the external post-fsync `StoreAppendReceipt` and replay index. No wrapper field list is redefined or abbreviated here.

P0 writes `CommandPrepared` only after parsing and independently verifying all authenticated bytes. It contains exact canonical T1 payload, record, and attestation bytes but no T1 preview/receipt/head/position/digest; by itself reserves no accepted ordinal, nonce, state, or effect. The P0 content does not contain a `preparationReceipt` or any copy of its own receipt; only the post-fsync native append output establishes that receipt after the frame is written. T1 is the only acceptance frame: its `CommandApplied/v3` payload contains only the independently fixed fields listed above, and its exact bytes must equal the P0-predicted T1 bytes. T1 contains neither prepared artifact nor P0 reference. T2 and T3 carry the complete actual `preparationReceipt` returned after P0 and the complete actual `committedT1Receipt`; T3 additionally carries the complete actual `commandCommittedT2Receipt`. They copy those post-fsync values exactly, and no one serializes its own current receipt. Neither the P0 receipt nor any prepared artifact hash is present in T1. `CommandPrepared` has no self-receipt or T1/T2/T3 self-reference, the command record has no P0/T2/T3 reference, the attestation signature has no T2/T3 reference, and no payload or wrapper hashes or serializes its own receipt. A mismatch in any byte, digest, position, authority digest, nonce, ordinal, response identity, or result is corruption and refuses admission. If recovery cannot legally complete T1, the fsynced `CommandPreparationAbandoned` remains non-accepting but conflict-reserves its authenticated nonce against its exact stored request bytes: the same nonce plus identical bytes returns the exact persisted `abandonmentResultBytesBase64` without reconstruction, the same nonce plus different bytes conflicts, and retry requires a newly signed fresh nonce.

All accepted-control mutations use one receiver-locked sequence with no interleaving:

| Cut | Required durable fact |
| --- | --- |
| T0 | Publish the exact canonical v3 command bundle at the fixed content-addressed name through the preopened safe directory descriptor; write all, fsync, same-descriptor reread, verify stable metadata and exact bytes, atomically publish no-replace, fsync the parent entry, safely reopen, and retain the exact bytes plus `ArmT0PublicationReceipt`. T0 is not acceptance and reserves no accepted nonce/ordinal/state. |
| P0 / Prepare | Validate the signed action/control/witness/freshness inputs, marker joins, exact prior state, and arm-script descriptor; construct exact canonical T1 payload bytes and the exact v3 command record, v3 receiver attestation, and bounded exact `resultBytesBase64`/`resultSha256`/`resultStatus`. Append and fsync `CommandPrepared` in `aimock-commands.v3.jsonl`. Its payload binds only exact T1 payload bytes and no preview/head/position; its actual P0 receipt is the external append output, returns no response, performs no effect, and is consumed only by T2. |
| T1 | Append and fsync the exact independently fixed `CommandApplied/v3` payload through the same native encoder in `aimock-episodes.v3.jsonl`; require its payload bytes to equal P0's exact stored T1 payload bytes; framing uses only the current observed head and its receipt is external after fsync. T1 contains no command-record/attestation bytes, P0/prepared hash, or own receipt. This is the first accepted ordinal/state mutation; its actual receipt is consumed only by T2. |
| T2 | Append and fsync `CommandCommitted` with schema `chaos.aimock-command-committed/v3`, copying `resultBytesBase64`, `resultSha256`, and `resultStatus` exactly and cross-joining the actual P0 and T1 receipts, exact T1 bytes, exact v3 command record/attestation bytes, every authority digest, and every response-script identity field. T2 contains no own receipt; its actual post-fsync receipt is consumed only by T3. |
| T3 | Re-verify P0, T1, T2, v3 command record, v3 attestation, enrollment, activation, freshness, head, immutable arm bundle, and `H(decoded resultBytesBase64) = resultSha256`; append and fsync `AttestationStored` with schema `chaos.aimock-attestation-stored/v3` by copying the actual T2 receipt, exact prepared result bytes, and all cross-joins. T3 contains no own receipt; its actual post-fsync receipt is consumed only by duplicate, evidence, and readiness indexes. |
| T4 | Release `receiver.lock`, then return the already stored exact `resultBytesBase64` bytes and exact v3 attestation without parsing or reserialization. |

The receipt-consumption graph is closed: exact T1 payload bytes are data in P0, with no T1 preview; the actual P0 and actual T1 receipts appear first in T2; the actual T2 receipt appears first in T3; and the actual T3 receipt appears only in replay-built duplicate, evidence, and readiness indexes. `CommandRejected` and `CommandPreparationAbandoned` payloads likewise contain no receipt for their own current frame: their external post-fsync append outputs populate the rejection/abandonment indexes during replay. Operational episode payloads, authority lifecycle payloads, recovery plan/intent/completion/inventory payloads, and the recovery seal follow the same rule. A recovery seal may bind completed prior receipts; only a subsequent readiness payload may bind the seal's post-fsync receipt.

The exhaustive v3 command-authority family roster is:

| Family member | Schema |
| --- | --- |
| native journal envelope and append output | `chaos.native-store-frame/v3`; opaque Rust `StoreAppendReceipt` (post-fsync only, never serialized into its frame) |
| native content publication output | opaque Rust `ArmT0PublicationReceipt` (post-file-and-parent-fsync only, stored beside the accepted immutable bundle identity) |
| immutable command bundle | `chaos.aimock-command-bundle/v3` |
| canonical control request | `chaos.aimock-control-request/v3` |
| action identity | `chaos.action-identity/v3` |
| signed control envelope | `chaos.signed-control-envelope/v3` |
| inner command record | `chaos.aimock-command-record/v3` |
| signed receiver attestation | `chaos.aimock-receiver-attestation/v3` |
| P0 preparation | `chaos.aimock-command-prepared/v1` |
| P0 abandonment | `chaos.aimock-command-preparation-abandoned/v1` |
| T1 applied episode frame | `chaos.aimock-command-applied/v3` |
| T2 committed wrapper | `chaos.aimock-command-committed/v3` |
| T3 stored-attestation wrapper | `chaos.aimock-attestation-stored/v3` |
| rejected-command audit | `chaos.aimock-command-rejected/v3` |

This roster is exhaustive for the v3 command-authority family, not for every receiver protocol. The separate authority/bootstrap family is recorded here explicitly:

| Separate family | Schemas |
| --- | --- |
| authority/bootstrap | `chaos.aimock-authority-bootstrap/v1`, `chaos.aimock-authority-record/v1` |
| receiver enrollment/lifecycle | `chaos.aimock-receiver-enrollment/v1`, `chaos.aimock-process-activation/v1`, `chaos.aimock-freshness-head/v1`, `chaos.aimock-revocation/v1`, `chaos.aimock-receiver-supersession/v1`, `chaos.aimock-safe-prefix-recovery-completed/v1`, `chaos.aimock-authority-readiness/v1`, `chaos.aimock-client-death-attested/v1`, `chaos.aimock-client-replacement-eligibility/v1`, `chaos.aimock-no-prior-enrollment/v1` |
| runner volume-enrollment ledger | `chaos.aimock-volume-enrollment-head/v1` (runner-owned outside the PVC; exact signed bytes and digest are joined by authority records) |
| volume replay acknowledgment | `chaos.aimock-store-replay-head-receipt/v1`, `chaos.aimock-store-replay-head-attestation/v1` (sidecar and host-witness signed exact bytes; runner verifies but never opens Store) |
| durable recovery audit | `chaos.aimock-recovery-plan/v1`, `chaos.aimock-repair-intent/v1`, `chaos.aimock-repair-completion/v1`, `chaos.aimock-recovery-inventory/v1` (all sidecar-owned in `aimock-audit.v3.jsonl` under `receiver.lock`) |
| episode terminal/closure payloads | v3 `Aborted`, `Abandoned`, `DeliveryAmbiguous`, handler closure/death, and `EpisodeBoundary`; `completeAuthorizedAbortProof` exists only embedded in the one `Aborted` terminal and there is no separate completion schema |
| signed witness/freshness protocol | `chaos.host-witness/v1`, `chaos.aimock-witness/v3`, `chaos.aimock-freshness-lease/v3` |
| Bun/runner operations | exactly the seven request/response pairs in the operation table above, plus the separately listed runner-channel frames |

Those authority/bootstrap and operation schemas are not command-authority family members. Local C03 schemas are a third, structurally separate family.

At native cutover, production clean-deletes parsers, fixtures, embedded schemas, journal readers, and configuration branches for every v2 production member: `chaos.aimock-command-bundle/v2`, `chaos.aimock-control-request/v2`, `chaos.action-identity/v2`, `chaos.signed-control-envelope/v2`, `chaos.aimock-command-record/v2`, `chaos.receiver-attestation/v2` and any `chaos.aimock-receiver-attestation/v2` alias, `chaos.aimock-witness/v2`, `chaos.aimock-freshness-lease/v2`, `aimock-episodes.v2.jsonl`, `aimock-commands.v2.jsonl`, `aimock-audit.v2.jsonl`, and all v2 command/attestation wrapper identifiers. Production rejects a canonical-looking, correctly signed v2 member before key generation, Store/journal mutation, or socket bind. Local legacy/C03 records remain structurally separate and never enter the production parser or evidence path.

| Schema/test table row | Required conformance |
| --- | --- |
| `chaos.native-store-frame/v3`, native `StoreAppendReceipt`, and native `ArmT0PublicationReceipt` | exact domain/framing bytes, no append-time clock/random/file/offset/receipt field, deterministic preview, write-all+fsync+descriptor-reread+metadata-stability receipt creation, replay reconstruction, and rejection of any payload containing its own receipt; Arm T0 publication additionally proves exact bytes, same-descriptor reread/stability, no-replace publication, file fsync, parent fsync, and safe reopen |
| `ClientDeathAttested`, signed death envelope, `AimockDeathProof`, and `ClientReplacementEligibility` | mutate every field/missing/extra/null/type/tag/schema/volume digest/repeated join; death wrapper signer/key/SPKI/payload bytes/digest/signature/domain; attempt-0 null matrix and attempt-1/2 non-null matrix; replacement inner field, standard SingleSignerEnvelope encoding, signer/preimage, attempt-1 death/prior Held-or-ReleaseAuthorized/Arm/response/provider/freshness/admission/volume/executor joins; reject unsigned/CanonicalPayload/wrong encoding before parse/effect; no own receipt, nonce, or ordinal |
| `chaos.aimock-command-record/v3` | exact field-set/forbidden-field validation, RFC 8785 byte equality, all digest recomputation, exact planned-T1 payload-byte binding, `preparationId`, no self-reference, response-script identity joins, and mutation of every authority digest |
| `chaos.aimock-receiver-attestation/v3` | exact copied command fields, exact planned-T1 payload-byte binding, `commandRecordSha256` recomputation, Ed25519 preimage/domain test without an actual-T1 hash, signing-key/SPKI join, later T2/T3 actual-receipt cross-joins after fsync, no T2/T3 self-reference, and mutation of every authority digest |
| `CommandPrepared/v1` and `CommandPreparationAbandoned/v1` | P0 itself reserves nothing; exact prepared bytes, no own receipt field, and no actual T1 receipt; durable abandonment preserves the authenticated nonce, exact request bytes/digest, and exact abandonment result bytes/digest as unaccepted-but-conflict-reserved, returns those persisted result bytes only for same bytes, conflicts on different bytes, requires a newly signed fresh nonce to retry, and never gains an accepted ordinal/state/effect |
| `CommandRejected/v3` and `CommandPreparationAbandoned/v1` | every exact reason/discriminator/status/conflict enum, authenticated request/bundle/result bytes and digests, current authority/volume observations, same-byte replay/different-byte conflict, fresh-nonce abandonment retry, and no acceptance/state/ordinal/effect/self receipt |
| `CommandApplied/v3` | independently fixed T1 field set; exhaustive Arm/Release/Abort reducer-fact tags; AbortHandlerPlanIdentity without self preview/receipt; preparation uniqueness; absence of prepared artifacts/P0/future receipts; exact P0-stored T1 payload byte equality and post-fsync external receipt |
| `CommandCommitted/v3` and `AttestationStored/v3` | staged P0 identity with T1 payload bytes and no future preview, plus recipe-only T2/T3 fixed historical inputs/receipt slots with no future digest/preview and no future wrapper bytes/receipt shape; exact historical-or-intra-plan dependencies, intent-only payload materialization, producer fsync/completion before resolved consumer intent, resolved receipt=producer Applied-effect receipt; T2 inserts actual T1; T3 inserts actual T2 and validates, but does not separately serialize, T2's nested T1; exact historical copies, one wrapper materialization, no signing/second materialization |
| v2 production inputs | canonical-looking and correctly signed v2 bundles/records/wrappers from the generated negative corpus are rejected before Store mutation, journal mutation, key generation, or socket bind; no v2 fixture is linked or shipped in the production runtime |
| local C03 legacy inputs | accepted only by the local-posix-c03-only binary/schema and never deserialized, linked, configured, or promoted by production |
| action/control authority family | every signed-control/action variant/control variant/bundle/witness/freshness field, volume/EAD/receiver joins, exact signer-role/SPKI/preimage, operation-state/null matrix, cap, and supplied-key offline-only no-conversion |
| episode/handler/provider family | every state/cause/evidence arm, abort plan/materialized handler arm, match, HandlerAttemptPlanIdentity-only HandlerEntered, post-fsync materialized HandlerAttemptIdentity, Held/closure/death/C12/boundary cardinality, ingress body/reference/matcher identity, delivery watermark/write/flush/observer ordering, path-free identity, and body/response cap |
| bootstrap/record/runner/Bun transport | complete kind-payloadEncoding-envelope-inner-schema/tag/signer allowlists; six gapless runner events including ClientDeathAttested/CanonicalPayload and ClientReplacementEligibility/SingleSignerEnvelope; seven request/response/success/error unions; request ID, framing, aggregate cap, close behavior, authority recheck, and no generic payload/data arm |
| lifecycle artifact family | all exact enrollment/activation/freshness/volume/replay/attestation/supersession/revocation/no-prior/readiness payload/envelope/nested QuiescenceEvidence/opaque-native/empty-root proof tables, every signer/preimage/prior receipt/head, CurrentAdmission exact FreshnessHead-or-initial-ProcessActivation acknowledgment join, artifact-specific crash atomicity, genesis exclusivity, and partial-family API absence |
| `chaos.aimock-volume-enrollment-head/v1` plus `chaos.aimock-no-prior-enrollment/v1` | exact runner signature/sequence/prior digest, marker/admission/provisioning/PVC/generation/head joins, post-enrollment `everEnrolled:true` acknowledgment, and wipe/rollback/snapshot no-re-genesis negatives |
| `chaos.aimock-store-replay-head-receipt/v1` plus `chaos.aimock-store-replay-head-attestation/v1` | exact sidecar and independent host-witness signatures, lock/PVC/mount/generation/enrollment/head/root joins, crash replacement replay order, and proof that runner receives bytes only and never opens, reads, replays, repairs, or writes Store |
| `chaos.aimock-receiver-supersession/v1` | exact old enrollment/activation/revocation/head, Bun/sidecar death, lock release, new challenge/campaign/volume joins; new-sidecar-only append after lock and full replay; genesis omission |
| `chaos.aimock-recovery-plan/v1` | exact pre-recovery heads/roots, full topologically ordered intent list, all 17 exact targets/dispositions, observed-prior-or-earlier-producer dependency xor, dependent recipe without wrapper bytes/future receipt shape, path-free identities, unique IDs, external plan receipt, and rejection of forward/cyclic/duplicate dependency, generic/fallback/path/extra/null drift, `planDigest`, own receipt, omitted/extra/reordered repair, or self-reference |
| `chaos.aimock-repair-intent/v1` plus `chaos.aimock-repair-completion/v1` | all 17 operations with canonical plan equality; sole resolved-dependency expansion after producer Applied completion; resolved receipt=producer Applied-effect receipt; exact plan/repair/intent/effect receipts; all authority prerequisites verify-only→NoOp and real effects→Applied matrix; shared-operation gapless fsync vector; no fake journal fsync item; rejection of duplicate/unplanned/out-of-order artifacts |
| `chaos.aimock-recovery-inventory/v1` | exactly one record per four exact tagged item types, canonical identity sort/no duplicates, count/bytes/vector digest, fixed-key complete-prior `SourceJournalPrefixHeads`, observed audit receipt, no own/later-inventory inclusion, and final audit receipt only after all four records |
| `chaos.aimock-safe-prefix-recovery-completed/v1` | exact closed field set, prior authority receipt, genesis-capable final episodes/commands head bindings plus non-null final audit receipt, observed plan identity, exact canonical completion entries, four complete inventory receipts, fixed-order signed-byte prerequisite entries, exact terminal/handler/boundary entries, zero pending repairs, no self-receipt, and subsequent-readiness receipt binding |
| v3 death/replacement/terminal/handler/boundary payloads | exact death/C12 chain; exhaustive `NoHandlerArmed` null fields and no-Matched/HandlerEntered replay proof versus full `ExactHandlerAttempt`; both bind exact AbortAuthorized/Arm/authority cuts; one proof-bearing `Aborted` append; crash-before-terminal abandonment; all-handler closure/death proofs; terminal-before-close; exactly one boundary; no separate abort completion or reducer completion fact |

##### 5.5.3.6 Production corpus and test-only normalization

The corpus has two strictly separated layers. First, the production Rust encoder and journal emit and verify the complete closed `ProductionActualStoreCorpus` object with exactly `schemaVersion:"chaos.aimock-production-actual-store-corpus/v1"`, `tag:"ProductionActualStoreCorpus"`, and `chain:ProductionActualChainEntry[]`, with `additionalProperties:false`. Each entry has exactly `schemaVersion:"chaos.aimock-production-actual-chain-entry/v1"`, `tag:"ProductionActualChainEntry"`, `appendOrdinal:PositiveU64`, `journalId:JournalId`, `payloadBytes:CanonicalBytes`, `framedBytes:CanonicalBytes`, `preview:StoreAppendPreview or null`, `receipt:StoreAppendReceipt`, `descriptorFstatBefore:FileMetadata`, `descriptorFstatAfter:FileMetadata`, and `reopenedFstat:FileMetadata`; entries are in gapless global append-ordinal order across all journals, and preview is null only when no production preview preceded that append. The actual chain retains actual kernel `device/inode` tuples in every outer and embedded identity, all complete prior receipts inside the exact payloads, exact payload bytes/digests, exact framed bytes/digests, chain heads, previews, and reconstructed receipts. It uses the production append path and proves write-all, `fsync`, same-descriptor exact range reread, `fstat` before and after reread, close, reopen, full replay, and reopened `fstat` equality before it exports the chain. A tuple, outer or embedded identity, payload, frame, head, offset, metadata, or nonidentity mutation fails this production verification before normalization runs. Fabricated `position()`, `journalBase()`, hand-authored offsets, synthetic receipts, and synthetic frame/head digests are forbidden.

Only already-verified production output may enter the test-only namespace. `NormalizedKernelSlot` has exactly `schemaVersion:"chaos.test-only.aimock-normalized-kernel-slot/v1"`, `tag:"NormalizedKernelSlot"`, `semanticRole:NormalizedSemanticRole`, and `slot:NormalizedSlot` matching `^slot-[0-9]{8}$`, with `additionalProperties:false`. Semantic role is exactly `directory:<DirectoryRole>`, `journal:<JournalId>`, `content:CommandBundleTemporary:<Hex32-tempNonce>:<Sha256>`, `content:ImmutableCommandBundleT0:<Sha256>`, `content:ImmutableIngressBody:<PositiveU64-ingressOrdinal>:<Sha256>`, or `content:QuarantineArtifact:<Sha256-sourceIdentity>:<Hex32-repairId>:<Sha256-content>`. The `directory:`, `journal:`, and `content:` prefixes are disjoint literal namespaces, so even identical suffix bytes cannot collide. The normalizer sorts unique `C({semanticRole})` bytes and assigns gapless slots from `slot-00000000`; roles above 100,000,000 reject.

The test-only scalar namespace is also disjoint: `NormalizedCanonicalBase64`, `NormalizedU64`, `NormalizedPositiveU64`, `NormalizedSha256`, `NormalizedId`, `NormalizedDirectoryRole`, `NormalizedFileRole`, `NormalizedEntryName`, and `NormalizedJournalId` have the same byte/value validation and closed literal sets as their production namesakes but are distinct non-convertible types. `NormalizedSemanticRole` is the exact role-grammar string above and `NormalizedSlot` matches `^slot-[0-9]{8}$`; no production scalar is assignable to any normalized scalar.

Every normalized object below has `additionalProperties:false`, exact listed order, its shown test-only schema/tag, and no production trait/conversion:

| Test-only normalized type | Exact ordered fields retained | Production fields necessarily absent |
| --- | --- | --- |
| `NormalizedCanonicalBytes` / `chaos.test-only.aimock-normalized-canonical-bytes/v1` | `schemaVersion`, `tag:"NormalizedCanonicalBytes"`, `bytesBase64:NormalizedCanonicalBase64`, `byteLength:NormalizedU64`, `sha256:NormalizedSha256` | production CanonicalBytes/scalars/branding |
| `NormalizedContentIdentity` / `chaos.test-only.aimock-normalized-content-identity/v1` | `schemaVersion`, `tag:"NormalizedContentIdentity"`, `contentSha256:NormalizedSha256`, `byteLength:NormalizedU64` | production ContentIdentity/scalars/branding |
| `NormalizedFileMetadata` / `chaos.test-only.aimock-normalized-file-metadata/v1` | `schemaVersion`, `tag:"NormalizedFileMetadata"`, `kernelSlot:NormalizedKernelSlot`, `objectType` enum `RegularFile` or `Directory`, `requiredMode:NormalizedU64`, `linkClass` enum `JournalSingleLink`, `ImmutableSingleLink`, `TemporaryLinkCut`, or `EnrolledDirectory` | device, inode, size, mtimeNs, ctimeNs, nlink, blocks, allocationUnit |
| `NormalizedObservedDirectoryIdentity` / `chaos.test-only.aimock-normalized-observed-directory-identity/v1` | `schemaVersion`, `tag:"NormalizedObservedDirectoryIdentity"`, `directoryRole:NormalizedDirectoryRole`, `metadata:NormalizedFileMetadata` | production directory role/type and all real tuple/time/size/link/allocation fields |
| `NormalizedObservedFileIdentity` / `chaos.test-only.aimock-normalized-observed-file-identity/v1` | `schemaVersion`, `tag:"NormalizedObservedFileIdentity"`, `fileRole:NormalizedFileRole`, `metadata:NormalizedFileMetadata`, `contentIdentity:NormalizedContentIdentity` | production file role/type and every real tuple/time/block/allocation field |
| `NormalizedDirectoryEntryIdentity` / `chaos.test-only.aimock-normalized-directory-entry-identity/v1` | `schemaVersion`, `tag:"NormalizedDirectoryEntryIdentity"`, `directoryIdentity:NormalizedObservedDirectoryIdentity`, `entryName:NormalizedEntryName`, `fileIdentity:NormalizedObservedFileIdentity or null` | production entry/directory/file identity/scalars |
| `NormalizedContentDestinationIdentity` / `chaos.test-only.aimock-normalized-content-destination-identity/v1` | `schemaVersion`, `tag:"NormalizedContentDestinationIdentity"`, `directoryRole:NormalizedDirectoryRole`, `entry:NormalizedDirectoryEntryIdentity`, `intendedFileRole:NormalizedFileRole`, `contentIdentity:NormalizedContentIdentity` | production destination/metadata/scalars |
| `NormalizedFileFsyncReceipt` / `chaos.test-only.aimock-normalized-file-fsync-receipt/v1` | `schemaVersion`, `tag:"NormalizedFileFsyncReceipt"`, `operationSequence:NormalizedPositiveU64`, `processActivationDigest:NormalizedSha256`, `directoryRole:NormalizedDirectoryRole`, `entryName:NormalizedEntryName`, `fileRole:NormalizedFileRole`, `preMetadata:NormalizedFileMetadata`, `postMetadata:NormalizedFileMetadata`, `contentIdentity:NormalizedContentIdentity`, `sameDescriptorRereadSha256:NormalizedSha256`, `syscall:"fsync"`, `success:true` | production fsync type, operation ID, native evidence, real metadata/scalars |
| `NormalizedDirectoryFsyncReceipt` / `chaos.test-only.aimock-normalized-directory-fsync-receipt/v1` | `schemaVersion`, `tag:"NormalizedDirectoryFsyncReceipt"`, `operationSequence:NormalizedPositiveU64`, `processActivationDigest:NormalizedSha256`, `directoryRole:NormalizedDirectoryRole`, `preDirectoryIdentity:NormalizedObservedDirectoryIdentity`, `postDirectoryIdentity:NormalizedObservedDirectoryIdentity`, `mutation` enum `PublishNoReplace`, `RemoveTemporaryAfterDestinationProof`, or `QuarantineNoReplace`, `entryName:NormalizedEntryName`, `preEntry:NormalizedDirectoryEntryIdentity`, `postEntry:NormalizedDirectoryEntryIdentity`, `preEntryVectorDigest:NormalizedSha256`, `postEntryVectorDigest:NormalizedSha256`, `syscall:"fsync"`, `success:true` | production fsync type, operation ID, native evidence, real directory metadata/scalars |
| `NormalizedArmT0PublicationReceipt` / `chaos.test-only.aimock-normalized-arm-t0-publication-receipt/v1` | `schemaVersion`, `tag:"NormalizedArmT0PublicationReceipt"`, `directoryIdentity:NormalizedObservedDirectoryIdentity`, `entryName:NormalizedEntryName`, `bundleBytes:NormalizedCanonicalBytes`, `commandBundleSha256:NormalizedSha256`, `publishedFileIdentity:NormalizedObservedFileIdentity`, `sameDescriptorRereadSha256:NormalizedSha256`, `reopenedFileIdentity:NormalizedObservedFileIdentity`, `publicationClass:"NoReplaceContentAddressed"`, `fileFsyncReceipt:NormalizedFileFsyncReceipt`, `directoryFsyncReceipt:NormalizedDirectoryFsyncReceipt` | every production publication/identity/metadata/fsync/scalar type |
| `NormalizedStoreAppendPreview` / `chaos.test-only.aimock-normalized-store-append-preview/v1` | `schemaVersion`, `tag:"NormalizedStoreAppendPreview"`, `journalId:NormalizedJournalId`, `fileSlot:NormalizedKernelSlot`, `sequence:NormalizedPositiveU64`, `startOffset:NormalizedU64`, `endOffset:NormalizedU64`, `framedLength:NormalizedU64`, `previousHeadDigest:NormalizedSha256`, `payloadSha256:NormalizedSha256`, `frameDigest:NormalizedSha256`, `headDigest:NormalizedSha256` | production StoreFileIdentity, preview type, scalars |
| `NormalizedStoreAppendReceipt` / `chaos.test-only.aimock-normalized-store-append-receipt/v1` | `schemaVersion`, `tag:"NormalizedStoreAppendReceipt"`, `journalId:NormalizedJournalId`, `fileSlot:NormalizedKernelSlot`, `sequence:NormalizedPositiveU64`, `startOffset:NormalizedU64`, `endOffset:NormalizedU64`, `framedLength:NormalizedU64`, `previousHeadDigest:NormalizedSha256`, `payloadSha256:NormalizedSha256`, `frameDigest:NormalizedSha256`, `headDigest:NormalizedSha256` | production StoreFileIdentity, receipt branding/type/scalars |
| `NormalizedProductionChainEntry` / `chaos.test-only.aimock-normalized-production-chain-entry/v1` | `schemaVersion`, `tag:"NormalizedProductionChainEntry"`, `appendOrdinal:NormalizedPositiveU64`, `journalId:NormalizedJournalId`, `normalizedPayloadBytes:NormalizedCanonicalBytes`, `normalizedFramedBytes:NormalizedCanonicalBytes`, `normalizedPreview:NormalizedStoreAppendPreview or null`, `normalizedReceipt:NormalizedStoreAppendReceipt`, `descriptorFstatBefore:NormalizedFileMetadata`, `descriptorFstatAfter:NormalizedFileMetadata`, `reopenedFstat:NormalizedFileMetadata` | all production chain/fstat/kernel/native/scalar types |

Every `NormalizedObservedDirectoryIdentity.metadata.kernelSlot.semanticRole` is exactly `directory:<that directoryRole>`; each enrolled directory role has one slot and no directory may use a journal/content role. Normalized metadata uses decimal mode `416` (`0640`) for RegularFile and `488` (`0750`) for Directory; link class is derived only from semantic role/operation, never actual nlink. Content byte length exists only in `NormalizedContentIdentity`, never the metadata projection.

`NormalizedStoreCorpus` has exactly `schemaVersion:"chaos.test-only.aimock-normalized-store-corpus/v1"`, `tag:"NormalizedStoreCorpus"`, `slotBindings:NormalizedSlotBinding[]`, `chain:NormalizedProductionChainEntry[]`, `fixedNonKernelInputs:FixedCorpusInput[]`, and `fixedNonKernelInputsSha256:NormalizedSha256`, with `additionalProperties:false`. `NormalizedSlotBinding` has exactly `schemaVersion:"chaos.test-only.aimock-normalized-slot-binding/v1"`, `tag:"NormalizedSlotBinding"`, `semanticRole:NormalizedSemanticRole`, and `slot:NormalizedSlot`, in canonical-key order with no duplicates. `FixedCorpusInput` has exactly `schemaVersion:"chaos.test-only.aimock-fixed-corpus-input/v1"`, `tag:"FixedCorpusInput"`, `inputName:NormalizedId`, and `exactBytes:NormalizedCanonicalBytes`; vector order is input-name UTF-8 and its domain-separated digest recomputes.

Before projection, production verifies every actual outer/embedded identity and metadata field, content reread, type/mode/link/allocation rule, fsync cut, and pre/post/reopen equality. The projection uses the exhaustive type mapping above for every occurrence, proves role↔actual-object bijection including every enrolled `directory:<DirectoryRole>`, rejects any cross-prefix/directory-role alias, recomputes every affected normalized payload/digest/frame/head/preview/receipt from genesis in global append order, and rejects any unlisted identity-bearing production type. It cannot retain device, inode, mtimeNs, ctimeNs, blocks, allocation unit, actual directory size/nlink, native syscall evidence, or an omitted embedded object. Traversal permutation must be byte-identical.

The normalized projection is fixture-comparison data only. No constructor, trait implementation, deserializer, conversion, `From`/`Into`, union, or exported function converts a normalized identity, metadata, directory entry, destination, fsync receipt, Arm receipt, receipt, frame, preview, payload, or chain into production `StoreFileIdentity`, `StoreAppendReceipt`, native Store frame/parser, `AuthorityContext`, signature input, replay input, or append input. Production verification never consumes normalized data. Checked fixture equality covers the full normalized chain plus fixed non-kernel inputs. Any fixed private signing key is generated solely in the test-only fixture namespace, is labeled by `FixedCorpusInput.inputName` prefix `test-only-private-key:`, never enters an image/artifact/runtime configuration, and has no conversion or loader path to production key material; production secrets are forbidden corpus inputs. Persistent repository metadata, host-specific allowlists, omission, wildcard matching, and partial-chain equality are forbidden.

The corpus executes real P0/T1/T2/T3 appends, one-plan P0→T1→T2→T3 dependency resolution, materialized-payload/actual-receipt mismatch negatives, and crashes at every cut; includes every nested recovery type in section 5.5.5.1; mutates every receipt and every `ClientDeathAttested` outer/byte/digest/repeated-join field, plus every `NoHandlerArmed` null/lineage/no-intervening-fact and `ExactHandlerAttempt` identity/receipt/Arm/authority join; isolates caller-supplied-key parity from private `AuthorityContext` methods; uses distinct accepted Arm, Release, and Abort bundles; runs the complete C12 attempt-0/attempt-1 death/replacement-attempt-2 sequence; proves abort-crash semantics; exercises every cap, numeric, and native-clock boundary; and presents correctly signed v2 and unknown dispatch values before any key, Store, or socket side effect. TypeScript/Rust offline parity vectors remain useful but non-authoritative and can never be the only trust-root test. Named conformance tests are mandatory for: HandlerEntered rejection of any own receipt/preview/digest and legal post-fsync plan→materialized identity; dependent T2/T3 recipe-only plans with future receipt-shaped JSON hidden in any base64/canonical field rejected; wrapper payloadEncoding/inner-schema/tag/signer mismatch; zero episodes/commands head seal without synthetic receipts; authority prerequisite append attempts; every normalized roster type/forbidden kernel field; recursive nested current/future self-reference decoding; actual tuple and every metadata field equality with same-descriptor pre/post and reopen `fstat`; outer/embedded identity or metadata mutation rejection before projection; regular/directory type-bit, special-bit, link, sparse/allocation mutation; same-role/same-object and same-slot consistency; one `directory:<DirectoryRole>` slot per enrolled role; directory-vs-journal/content prefix collision and alias rejection; distinct-directory-role and distinct-journal separation; equal-byte distinct-temp-nonce separation; equal-byte distinct-ingress-ordinal separation; quarantine source/effect separation; tuple-to-slot and slot-to-tuple alias rejection; global append-ordinal preservation; traversal-permutation determinism; nonidentity mutation; full transitive payload/digest/frame/head/preview/receipt recomputation; normalized forbidden-field scans for device/inode/timestamps/blocks/directory size/nlink/native evidence; deterministic test-key containment; and compile-time absence of every normalized-to-production conversion or leak.

A P0 crash before T1 is handled before any new admission. Replay completes the exact T1 only when the same receiver incarnation and process activation remain live, strict freshness remains valid, and the exact prior receipt/state and immutable arm bundle still match. Otherwise it appends `CommandPreparationAbandoned`, preserves the authenticated nonce plus exact `AcceptControlCommand` request bytes/digest and exact abandonment result bytes/digest as non-authorizing evidence, and leaves ordinal, state, and effects unaccepted. The abandonment conflict-reserves that nonce: same nonce/same bytes returns the exact persisted abandonment result bytes without reconstruction, same nonce/different bytes conflicts, and retry requires a newly signed fresh nonce. An old prepared signature can never authorize a different T1; a new incarnation never signs or uses old preparation. A T1 without its exact prior `CommandPrepared` is corruption. A valid P0 yields one topologically ordered recovery plan whose T1 receipt resolves T2 and whose T2 receipt resolves T3; the plan carries only dependent recipes and producer repair references, with no future digest/preview/head/position or T2/T3 wrapper bytes; each consumer intent waits for the real fsynced producer receipt and Applied completion, then alone materializes canonical wrapper bytes and no signing occurs. Accepted duplicates are based only on exact T1/T2/T3 v3 records and return the copied `resultBytesBase64` plus exact attestation; preparation or abandonment is not a successful duplicate and abandonment never creates an accepted nonce.

An authenticated rejected command never creates T1. Under `receiver.lock`, the sidecar appends and fsyncs an exact `CommandRejected` audit record with schema `chaos.aimock-command-rejected/v3` in `aimock-audit.v3.jsonl`, binding the authenticated raw bytes or immutable rejected bundle. It burns that nonce, changes no episode position, advances no accepted ordinal, and performs no effect. An exact duplicate returns the persisted rejection result bytes and attestation exactly as stored; different bytes conflict. Malformed or unauthenticated input reserves nothing.

The acyclic command chain is authority enrollment/activation/freshness -> independently fixed T1 inputs -> P0 `CommandPrepared` holding exact v3 T1 payload/command-record/attestation bytes without any future preview -> exact T1 `CommandApplied/v3` append -> T2 observed P0/T1 joins -> T3 exact copy; a recovery abandonment terminates at a separate exact-request nonce reservation and cannot re-enter this acceptance chain. T1 never references P0, prepared hashes, or its own prospective/actual receipt. P0, T1, T2, and T3 contain no command or internal-fact interleaving. Replay and evidence cross-join authority-journal receipts, the actual P0/T1/T2/T3 receipts, exact `resultBytesBase64`/`resultSha256`/status bytes, ingress, immutable arm bundle, delivery, and terminal facts before admission.

##### 5.5.3.7 Exact authority lifecycle family

This subsection supersedes every abbreviated lifecycle field list elsewhere in section 5.5; those lists remain ordering rationale and cannot add, omit, or rename a field. It is normative for the entire lifecycle family: `chaos.aimock-authority-bootstrap/v1`, `chaos.aimock-authority-record/v1`, `ReceiverEnrollment`, `ProcessActivation`, `FreshnessHead`, `VolumeEnrollmentHead`, `StoreReplayHeadReceipt`, `StoreReplayHeadAttestation`, `ReceiverSupersession`, `Revocation`, `NoPriorEnrollment`, and `AuthorityReadiness`. Every object and envelope below has `additionalProperties:false`, fields in the listed order, and no omitted field; null is legal only where explicitly stated. Every payload, envelope, and wrapper is at most 1 MiB canonical UTF-8 JSON; bootstrap epochs additionally total at most 16 MiB. IDs are NFC, 1-256 UTF-8 bytes, and control/NUL-free; opaque volume/container IDs may be 1-512 bytes but are not paths. Digests are `Sha256`, canonical counters/BOOTTIME/PID-start values are `U64` or `PositiveU64` as marked, positive JSON integers are `1..2^53-1`, `NonnegativeInteger` is `0..2^53-1`, challenges decode to exactly 32 bytes, Ed25519 signatures to 64 bytes, and SPKI/public-key bytes to at most 1 KiB. All base64 is canonical padded RFC 4648. Every `volumeGeneration` is `PositiveU64`; every `storageGeneration` is `PositiveU64 or null`, including repeated action, command, recovery, and lifecycle fields.

The following exact closed components preserve field order wherever expanded:

| Component | Exact ordered fields and validation |
| --- | --- |
| `LifecycleScope` | `campaignId:Id`, `scenarioId:Id`, `universe:NonnegativeInteger`, `activeMarkerDigest:Sha256`, `admissionHeadDigest:Sha256`; every field joins mounted marker and opaque verified EAD/admission evidence |
| `LifecycleReceiverIdentity` | `receiverRole:"authority-sidecar"`, `receiverId:Id`, `receiverIncarnation:Hex32`, `enrollmentId:Hex32`, `receiverKeyId:Id`, `receiverSpkiSha256:Sha256`; incarnation/enrollment/key are unique within campaign/PVC generation |
| `LifecycleVolumeIdentity` | `pvcUid:Id`, `volumeHandle:OpaqueId`, `volumeGeneration:PositiveU64`, `volumeEnrollmentHeadDigest:Sha256`, `rootGeneration:PositiveU64`, `storageGeneration:PositiveU64 or null`; all values equal current runner ledger/host evidence and never regress |
| `LifecycleProcessIdentity` | `hostPid:PositiveInteger`, `hostStart:PositiveU64`, `bootId:Id`, `executableSha256:Sha256`, `podUid:Id`, `containerName` enum `authority`, `bun`, or `runner`, `containerId:OpaqueId`, `containerStart:PositiveU64`, `pidNamespaceIdentitySha256:Sha256`, `containerNamespaceIdentitySha256:Sha256`, `runAsUid:PositiveInteger`, `runAsGid:PositiveInteger`; authority requires `65532/65532`, Bun `65531/65531`, runner uses the host-attested positive UID/GID from fixed runner policy, and host-witness observation covers all fields |
| `LifecycleValidity` | `bootId:Id`, `notBefore:U64`, `expiresAt:U64`; exact signed boot ID and `notBefore < expiresAt`, checked with native `notBefore <= CLOCK_BOOTTIME < expiresAt` |
| `LifecycleHeadVector` | `authorityReceipt:StoreAppendReceipt or null`, `authorityHead:JournalHeadBinding`, `episodesReceipt:StoreAppendReceipt or null`, `episodesHead:JournalHeadBinding`, `commandsReceipt:StoreAppendReceipt or null`, `commandsHead:JournalHeadBinding`, `auditReceipt:StoreAppendReceipt or null`, `auditHead:JournalHeadBinding`; `immutableBundleRoot:Sha256`, `ingressBodyRoot:Sha256`, `handlerClosureRoot:Sha256`, `episodeBoundaryRoot:Sha256`; receipt null iff its binding is the canonical proved zero genesis head; otherwise receipt is complete/strictly prior and head equals its projection; no synthetic receipt |
| `LifecyclePublicKeyRecord` | `keyRole:LifecycleKeyRole` from enum `campaign-ca`, `admission-signer`, `runner`, or `host-witness`, `keyId:Id`, `spkiSha256:Sha256`, `spkiBase64:CanonicalBase64`; digest equals decoded bytes, vector sorted by role/key ID, no duplicate |

The remaining lifecycle nested proofs are closed under `schemaVersion:"chaos.aimock-lifecycle-nested/v1"`. `OpaqueNativeEvidence` has exactly `schemaVersion:"chaos.aimock-lifecycle-nested/v1"`, `tag:"OpaqueNativeEvidence"`, `producer:OpaqueEvidenceProducer` from enum `AuthoritySidecarNative`, `HostWitness`, `Runner`, or `ExecutorAdmissionVerifier`, `evidenceType:OpaqueEvidenceType` from enum `FcntlLockHeld`, `StoreMountObserved`, `ProcessDeathObserved`, `LockReleaseObserved`, `QuiescenceObserved`, `EadDecision`, `EadNativeEvidence`, `ActiveCampaignBytes`, or `HostWitnessEnrollmentBytes`, `bytesBase64:CanonicalBase64`, `byteLength:U64`, and `sha256:Sha256`; decoded cap 192 KiB and digest/length verify, but bytes are an explicitly opaque native producer record with no JSON parser or authority conversion.

`HeldReceiverLockProof` has exactly `schemaVersion:"chaos.aimock-lifecycle-nested/v1"`, `tag:"HeldReceiverLockProof"`, `lockDevice:U64`, `lockInode:U64`, `ownerProcess:LifecycleProcessIdentity`, `acquiredAtBoottime:U64`, `lockMode:"ExclusiveFcntl"`, and `nativeEvidence:OpaqueNativeEvidence` fixed to AuthoritySidecarNative/FcntlLockHeld. `StoreMountIdentity` has exactly `schemaVersion:"chaos.aimock-lifecycle-nested/v1"`, `tag:"StoreMountIdentity"`, `pvcUid:Id`, `volumeHandle:OpaqueId`, `mountDevice:U64`, `mountInode:U64`, `filesystemType:FilesystemType` from enum `ext4` or `xfs`, `rootDirectoryIdentity:ObservedDirectoryIdentity`, and `hostWitnessEvidence:OpaqueNativeEvidence` fixed to HostWitness/StoreMountObserved. `SupersessionDeathComponent` has exactly `schemaVersion:"chaos.aimock-lifecycle-nested/v1"`, `tag:"SupersessionDeathComponent"`, `subject:SupersessionSubject` from enum `OldBun` or `OldSidecar`, `process:LifecycleProcessIdentity`, `outcome:"ConclusiveDeath"`, `observedAtBoottime:U64`, and `nativeEvidence:OpaqueNativeEvidence` fixed to HostWitness/ProcessDeathObserved. `SupersessionLockReleaseComponent` has exactly `schemaVersion:"chaos.aimock-lifecycle-nested/v1"`, `tag:"SupersessionLockReleaseComponent"`, `oldOwnerProcess:LifecycleProcessIdentity`, `lockDevice:U64`, `lockInode:U64`, `releasedAtBoottime:U64`, and `nativeEvidence:OpaqueNativeEvidence` fixed to HostWitness/LockReleaseObserved.

`QuiescenceEvidence` has exactly `schemaVersion:"chaos.aimock-lifecycle-nested/v1"`, `tag:"QuiescenceEvidence"`, `processActivationDigest:Sha256`, `revocationReason:RevocationReason` from the revocation enum, `priorAcceptedActionReceipts:StoreAppendReceipt[]`, `terminalReceipts:StoreAppendReceipt[]`, `handlerClosureReceipts:StoreAppendReceipt[]`, `episodeBoundaryReceipts:StoreAppendReceipt[]`, `openDeliveryCount:U64`, `finalJournalHeads:LifecycleHeadVector`, `runnerObservation:OpaqueNativeEvidence`, `hostWitnessObservation:OpaqueNativeEvidence`, and `quiescenceEvidenceSha256:Sha256`. Vectors sort by action/episode/attempt from verified payloads with no duplicates; open count is zero; every accepted action is terminal/bounded and every entered handler is closed/death-proved. Runner observation is Runner/QuiescenceObserved and host observation is HostWitness/QuiescenceObserved. Let `Q=C(fields before digest)`; digest is `H(UTF8("cortexkit-chaos-aimock-quiescence-evidence/v1") || 0x00 || U32BE(len(Q)) || Q)`.

`EmptyStoreInventoryProof` has exactly `schemaVersion:"chaos.aimock-lifecycle-nested/v1"`, `tag:"EmptyStoreInventoryProof"`, `storeMountIdentity:StoreMountIdentity`, `sortedEntryCount:U64`, `sortedEntryVectorDigest:Sha256`, `emptyDirectoryDigest:Sha256`, and `emptyJournalHeads:LifecycleHeadVector`. Count is zero; with `E=C([])`, entry digest is `H(UTF8("cortexkit-chaos-aimock-empty-store-entries/v1") || 0x00 || U32BE(len(E)) || E)`, directory digest uses domain `cortexkit-chaos-aimock-empty-store-directory/v1`, and the four roots respectively use `cortexkit-chaos-aimock-empty-root/immutable-bundle/v1`, `cortexkit-chaos-aimock-empty-root/ingress-body/v1`, `cortexkit-chaos-aimock-empty-root/handler-closure/v1`, and `cortexkit-chaos-aimock-empty-root/episode-boundary/v1` over `E`; every journal receipt is null with canonical zero head known from replay. No other empty-root constant is accepted.

`VerifiedEadAdmissionBinding` is the exact closed recovery/lifecycle binding defined in section 5.5.5.1; it identifies opaque native evidence rather than inventing an external wire schema. Every lifecycle digest consumed later by command, death, replacement, or recovery paths is `H` of the exact complete canonical signed envelope or unsigned durable record bytes named here, independently fixed before the consuming command.

`SingleSignerEnvelope` has exactly `schemaVersion:"chaos.aimock-single-signer-envelope/v1"`, `tag:"SingleSignerEnvelope"`, `innerPayloadSchemaVersion:SchemaId`, `innerPayloadTag:Id`, `signerRole:SignerRole` (artifact allowlist literal), `signerKeyId:Id`, `signerSpkiSha256:Sha256`, `payloadBase64:CanonicalBase64`, `payloadSha256:Sha256`, and `signatureBase64:CanonicalBase64`. The volume head is committed by two distinct digests over two distinct byte sequences, and they are joined rather than interchangeable. `volumeEnrollmentHeadDigest` is `H(C(payload))` over the direct canonical payload bytes and is what the bootstrap exchange authenticates; `signedVolumeHeadEnvelopeSha256` is `H(C(envelope))` over the canonical signed envelope and is what the lifecycle family carries beside `signedVolumeHeadEnvelopeBytes`. A `SingleSignerEnvelope` embeds its payload as `payloadBase64`, which is base64 of the exact canonical payload bytes, so the embedding is byte-preserving and the envelope additionally carries `payloadSha256` over those same bytes. A verifier holding the signed envelope therefore checks two things: that the envelope is honest about its own payload (`H(base64-decode(payloadBase64))` equals `payloadSha256`), and that the envelope joins the bootstrap root (`payloadSha256` equals the bootstrap-authenticated `volumeEnrollmentHeadDigest`). The two failures are different and take different remedies: a dishonest envelope is malformed and closes the runner session and public admission before Store effect, while an honest envelope whose payload digest does not match the bootstrap-authenticated value is a join failure and quarantines. `H(C(envelope))` never equals `payloadSha256`, since the envelope strictly contains its payload; a reading that made them equal would collapse two committed quantities into one and is why the envelope-hash definition of `volumeEnrollmentHeadDigest` cannot stand.

`DualSignerEnvelope` has exactly `schemaVersion:"chaos.aimock-dual-signer-envelope/v1"`, `tag:"DualSignerEnvelope"`, `innerPayloadSchemaVersion:SchemaId`, `innerPayloadTag:Id`, `payloadBase64:CanonicalBase64`, `payloadSha256:Sha256`, `runnerKeyId:Id`, `runnerSpkiSha256:Sha256`, `runnerSignatureBase64:CanonicalBase64`, `hostWitnessKeyId:Id`, `hostWitnessSpkiSha256:Sha256`, `hostWitnessSignatureBase64:CanonicalBase64`. In either envelope, decoded payload is exactly `C(inner payload)` and its schema/tag equal envelope fields. Each signer signs `UTF8(domain) || 0x00 || U32BE(len(payloadBytes)) || payloadBytes`; wrong envelope kind, inner schema/tag, signer, or domain rejects.

| Signed artifact | Signer role(s), exact domain, and envelope digest name |
| --- | --- |
| `ReceiverEnrollment` | host-witness; `cortexkit-chaos-receiver-enrollment/v1`; `receiverEnrollmentDigest=H(C(envelope))` |
| `ProcessActivation` | host-witness; `cortexkit-chaos-process-activation/v1`; `processActivationDigest=H(C(envelope))` |
| `FreshnessHead` | host-witness; `cortexkit-chaos-freshness-head/v1`; `freshnessHeadDigest=H(C(envelope))` |
| `VolumeEnrollmentHead` | runner; `cortexkit-chaos-volume-enrollment-head/v1`; `volumeEnrollmentHeadDigest=H(C(payload))` over the direct canonical payload bytes, and is absent from its own payload; the envelope digest is the separate `signedVolumeHeadEnvelopeSha256=H(C(envelope))` |
| `StoreReplayHeadReceipt` | authority-sidecar receiver key; `cortexkit-chaos-aimock-store-replay-head-receipt/v1`; `storeReplayHeadReceiptDigest=H(C(envelope))` |
| `StoreReplayHeadAttestation` | host-witness; `cortexkit-chaos-aimock-store-replay-head-attestation/v1`; `storeReplayHeadAttestationDigest=H(C(envelope))` |
| `ReceiverSupersession` | runner and host-witness over identical payload bytes; `cortexkit-chaos-aimock-receiver-supersession/v1`; `receiverSupersessionDigest=H(C(envelope))` |
| `Revocation` | runner and host-witness over identical payload bytes; `cortexkit-chaos-aimock-revocation/v1`; `revocationDigest=H(C(envelope))` |
| `NoPriorEnrollment` | runner and host-witness over identical payload bytes; existing domain `cortexkit-chaos-no-prior-enrollment/v1`; `noPriorEnrollmentDigest=H(C(envelope))` |
| `AuthorityReadiness` | authority-sidecar receiver key; `cortexkit-chaos-aimock-authority-readiness/v1`; `authorityReadinessDigest=H(C(envelope))` |

The two pre-lock bootstrap payloads introduced by the already named bootstrap family are closed. `PreLockSessionHello` has exactly `schemaVersion:"chaos.aimock-pre-lock-session-hello/v1"`, `tag:"PreLockSessionHello"`, `LifecycleScope`, `machineIdSha256:Sha256`, `nodeUid:Id`, `nodeArchitecture:NodeArchitecture` from enum `amd64` or `arm64`, `hostWitnessEnrollmentDigest:Sha256`, `runnerProcess:LifecycleProcessIdentity`, `newSidecarProcess:LifecycleProcessIdentity`, `connectionChallengeBase64:CanonicalBase64`, `pvcUid:Id`, `volumeHandle:OpaqueId`, `volumeGeneration:PositiveU64`, `volumeEnrollmentHeadDigest:Sha256`, and `LifecycleValidity`, followed by `runnerKeyId:Id`, `runnerSpkiSha256:Sha256`, `runnerSignatureBase64:CanonicalBase64`, `hostWitnessKeyId:Id`, `hostWitnessSpkiSha256:Sha256`, and `hostWitnessSignatureBase64:CanonicalBase64`; both signatures cover all preceding fields with domains `cortexkit-chaos-aimock-pre-lock-runner-hello/v1` and `cortexkit-chaos-aimock-pre-lock-host-witness-hello/v1`. `PublicAuthorityInputs` has exactly `schemaVersion:"chaos.aimock-public-authority-inputs/v1"`, `tag:"PublicAuthorityInputs"`, `LifecycleScope`, `campaignJson:OpaqueNativeEvidence` fixed to Runner/ActiveCampaignBytes, `hostWitnessEnrollment:OpaqueNativeEvidence` fixed to HostWitness/HostWitnessEnrollmentBytes, `eadAdmission:VerifiedEadAdmissionBinding`, `signedVolumeHeadEnvelopeBytes:CanonicalBytes`, `signedVolumeHeadEnvelopeSha256:Sha256`, and `publicKeyRecords:LifecyclePublicKeyRecord[]`; every digest and repeated scope value joins.

`chaos.aimock-authority-bootstrap/v1` is a closed tagged union, not a generic wrapper. Every arm has exactly `schemaVersion:"chaos.aimock-authority-bootstrap/v1"`, `messageKind:BootstrapMessageKind`, `bootstrapEpochId:Hex32`, `sequence:PositiveU64`, `payloadEncoding:PayloadEncoding` from enum `CanonicalPayload`, `SingleSignerEnvelope`, or `DualSignerEnvelope`, `payloadSchemaVersion:SchemaId`, `payloadTag:Id`, `payloadBytesBase64:CanonicalBase64`, `payloadByteLength:U64`, and `payloadSha256:Sha256`. Sequence starts at 1 without gaps. `payloadBytesBase64` encodes exactly the selected encoding object: raw `C(inner)` for CanonicalPayload or canonical Single/Dual envelope bytes whose decoded inner has the mapped schema/tag. The exhaustive allowlist is:

| `messageKind` | Encoding | Inner schema / tag | Signer/domain |
| --- | --- | --- | --- |
| `PreLockSessionHello` | `CanonicalPayload` | `chaos.aimock-pre-lock-session-hello/v1` / `PreLockSessionHello` | embedded runner+host signatures/domains defined above |
| `PublicAuthorityInputs` | `CanonicalPayload` | `chaos.aimock-public-authority-inputs/v1` / `PublicAuthorityInputs` | unsigned public inputs, every nested signed artifact independently verified |
| `GenesisNoPriorEnrollment` | `DualSignerEnvelope` | `chaos.aimock-no-prior-enrollment/v1` / `NoPriorEnrollment` | runner+host witness / no-prior domain |
| `ReplacementReceiverSupersession` | `DualSignerEnvelope` | `chaos.aimock-receiver-supersession/v1` / `ReceiverSupersession` | runner+host witness / supersession domain |

Outer length/digest cover exact encoding bytes; envelope payload digest covers exact inner bytes. Unknown kind/schema/tag, a semantically valid payload under the wrong kind, or any extra key rejects before key generation, lock/Store access, `AuthorityContext`, or socket bind. Bootstrap is pre-lock public-byte/challenge exchange only, has no Store receipt/head field, performs no Store mutation, and cannot construct `AuthorityContext`.

Every lifecycle inner payload begins with its exact `schemaVersion` and `tag` equal to the artifact name shown below; both are fields in the signed/unsigned inner object. The exact remaining fields, in canonical object order after typed `schemaVersion:SchemaId` and `tag:LifecycleArtifactTag`, are:

| Artifact schema | Exact ordered payload fields after typed schema/tag | Null/cross-join rule |
| --- | --- | --- |
| `chaos.aimock-receiver-enrollment/v1` | `LifecycleScope`; `LifecycleReceiverIdentity`; `receiverPublicKeySpkiBase64:CanonicalBase64`; `challengeBase64:CanonicalBase64`; `sidecarProcess:LifecycleProcessIdentity`; `LifecycleVolumeIdentity`; `hostWitnessEnrollmentDigest:Sha256`; `campaignEnrollmentDigest:Sha256`; `priorAuthorityReceipt:StoreAppendReceipt`; `LifecycleValidity` | no null; prior receipt is exact no-prior or supersession record; challenge/public-key/SPKI/process/marker/admission/volume joins exact |
| `chaos.aimock-process-activation/v1` | `LifecycleScope`; `LifecycleReceiverIdentity`; `receiverEnrollmentDigest:Sha256`; `receiverEnrollmentReceipt:StoreAppendReceipt`; `challengeBase64:CanonicalBase64`; `sidecarProcess:LifecycleProcessIdentity`; `bunProcess:LifecycleProcessIdentity`; `LifecycleVolumeIdentity`; `signedVolumeHeadEnvelopeBytes:CanonicalBytes`; `signedVolumeHeadEnvelopeSha256:Sha256`; `volumeHeadAcknowledgementReceipt:StoreAppendReceipt`; `storeReplayHeadReceiptEnvelopeBytes:CanonicalBytes`; `storeReplayHeadReceiptDigest:Sha256`; `storeReplayHeadAttestationEnvelopeBytes:CanonicalBytes`; `storeReplayHeadAttestationDigest:Sha256`; `eadAdmission:VerifiedEadAdmissionBinding`; `currentFreshnessHeadDigest:Sha256`; `priorAuthorityReceipt:StoreAppendReceipt`; `LifecycleValidity` | no null; enrollment/replay/attestation/runner acknowledgment/process/challenge/freshness/EAD joins exact |
| `chaos.aimock-freshness-head/v1` | `LifecycleScope`; `LifecycleReceiverIdentity`; `receiverEnrollmentDigest:Sha256`; `processActivationDigest:Sha256`; `processActivationReceipt:StoreAppendReceipt`; `LifecycleVolumeIdentity`; `eadAdmission:VerifiedEadAdmissionBinding`; `sequence:PositiveU64`; `priorFreshnessHeadDigest:Sha256`; `priorAuthorityReceipt:StoreAppendReceipt`; `LifecycleValidity` | first sequence uses zero prior digest; later sequence increments one; activation remains live/unrevoked |
| `chaos.aimock-volume-enrollment-head/v1` | `campaignId:Id`; `scenarioId:Id`; `universe:NonnegativeInteger`; `pvcUid:Id`; `volumeHandle:OpaqueId`; `volumeGeneration:PositiveU64`; `everEnrolled:boolean`; `LifecycleHeadVector`; `provisioningRecordDigest:Sha256`; `activeMarkerDigest:Sha256`; `admissionHeadDigest:Sha256`; `sequence:PositiveU64`; `priorDigest:Sha256` | heads nullable only on first false head (read as a restriction this forces a synthetic receipt on later proved-zero heads, which the `LifecycleHeadVector` component forbids in the same clause that states its null-iff-proved-zero rule, so the component’s iff governs); sequence starts 1; generation/head never regress; no own envelope digest |
| `chaos.aimock-store-replay-head-receipt/v1` | `LifecycleScope`; `LifecycleReceiverIdentity`; `receiverEnrollmentDigest:Sha256`; `receiverEnrollmentReceipt:StoreAppendReceipt`; `LifecycleVolumeIdentity`; `heldLockProof:HeldReceiverLockProof`; `LifecycleHeadVector`; `sidecarProcess:LifecycleProcessIdentity`; `replayCompleted:true`; `LifecycleValidity` | no null except true empty heads; signer equals enrollment and lock/replay/roots exact |
| `chaos.aimock-store-replay-head-attestation/v1` | `LifecycleScope`; `storeReplayHeadReceiptEnvelopeBytes:CanonicalBytes`; `storeReplayHeadReceiptDigest:Sha256`; `pvcUid:Id`; `volumeHandle:OpaqueId`; `volumeGeneration:PositiveU64`; `volumeEnrollmentHeadDigest:Sha256`; `storeMountIdentity:StoreMountIdentity`; `LifecycleHeadVector`; `sidecarProcess:LifecycleProcessIdentity`; `LifecycleValidity` | no null except matching empty heads; independently observed mount/process/head/root equals receipt |
| `chaos.aimock-receiver-supersession/v1` | `LifecycleScope`; `LifecycleVolumeIdentity`; `oldReceiverEnrollmentDigest:Sha256`; `oldReceiverEnrollmentReceipt:StoreAppendReceipt`; `oldProcessActivationDigest:Sha256`; `oldProcessActivationReceipt:StoreAppendReceipt`; `oldRevocationEnvelopeBytes:CanonicalBytes`; `oldRevocationDigest:Sha256`; `oldRevocationReceipt:StoreAppendReceipt`; `finalOldAuthorityHead:StoreAppendReceipt`; `finalOldAdmissionHeadDigest:Sha256`; `oldBunProcess:LifecycleProcessIdentity`; `oldSidecarProcess:LifecycleProcessIdentity`; `oldBunDeath:SupersessionDeathComponent`; `oldSidecarDeath:SupersessionDeathComponent`; `receiverLockRelease:SupersessionLockReleaseComponent`; `newSidecarProcess:LifecycleProcessIdentity`; `newConnectionChallengeBase64:CanonicalBase64`; `eadAdmission:VerifiedEadAdmissionBinding`; `priorAuthorityReceipt:StoreAppendReceipt`; `LifecycleValidity` | no null; final old head equals revocation receipt/replay; new challenge/process/generation/EAD joins exact |
| `chaos.aimock-revocation/v1` | `LifecycleScope`; `LifecycleReceiverIdentity`; `receiverEnrollmentDigest:Sha256`; `processActivationDigest:Sha256`; `processActivationReceipt:StoreAppendReceipt`; `LifecycleVolumeIdentity`; `reason:RevocationReason`; `sequence:PositiveU64`; `priorRevocationDigest:Sha256`; `quiescenceEvidence:QuiescenceEvidence`; `finalAdmissionHeadDigest:Sha256`; `priorAuthorityReceipt:StoreAppendReceipt`; `LifecycleValidity` | reason enum is RunnerRevoked/FreshnessExpired/AdmissionClosed/ReplacementRequired/CampaignClosed; irreversible |
| `chaos.aimock-no-prior-enrollment/v1` | `LifecycleScope`; `receiverId:Id`; `receiverIncarnation:Hex32`; `newSidecarProcess:LifecycleProcessIdentity`; `pvcUid:Id`; `volumeHandle:OpaqueId`; `volumeGeneration:PositiveU64`; `signedVolumeHeadEnvelopeBytes:CanonicalBytes`; `volumeEnrollmentHeadDigest:Sha256`; `volumeEnrollmentHeadSequence:PositiveU64`; `everEnrolled:false`; `storeMountIdentity:StoreMountIdentity`; `heldLockProof:HeldReceiverLockProof`; `emptyStoreInventory:EmptyStoreInventoryProof`; `rootGeneration:PositiveU64`; `storageGeneration:PositiveU64 or null`; `eadAdmission:VerifiedEadAdmissionBinding`; `provisioningRecordDigest:Sha256`; `priorAuthorityReceipt:null`; `LifecycleValidity` | locked empty replay/current false envelope; mutually exclusive with supersession |
| `chaos.aimock-authority-readiness/v1` | `LifecycleScope`; `LifecycleReceiverIdentity`; `receiverEnrollmentDigest:Sha256`; `receiverEnrollmentReceipt:StoreAppendReceipt`; `processActivationDigest:Sha256`; `processActivationReceipt:StoreAppendReceipt`; `currentFreshnessHeadDigest:Sha256`; `currentFreshnessHeadReceipt:StoreAppendReceipt`; `eadAdmission:VerifiedEadAdmissionBinding`; `LifecycleVolumeIdentity`; `signedVolumeHeadEnvelopeBytes:CanonicalBytes`; `signedVolumeHeadEnvelopeSha256:Sha256`; `recoverySealReceipt:StoreAppendReceipt`; `LifecycleHeadVector`; `priorAuthorityReceipt:StoreAppendReceipt`; `ready:true`; `LifecycleValidity` | prior equals seal receipt; all cuts current/unexpired; no own readiness receipt/head |

Every `*Bytes` field above is `CanonicalBytes`; every `*EnvelopeBytes` decodes to the exact SingleSignerEnvelope or DualSignerEnvelope selected by the named artifact and its allowlist, never an undeclared inner object. Every untyped digest is `Sha256`, receipt is `StoreAppendReceipt`, process/scope/receiver/volume/validity expands exactly as defined, and booleans are literal JSON booleans. `VolumeEnrollmentHead`, replay receipt, and replay attestation may commit as three separate externally durable signed artifacts, but their order is inseparable: sidecar replay receipt first, independent host-witness attestation second, runner byte-only verification and external ledger fsync third, sidecar authority acknowledgment fourth. The runner never opens, reads, replays, repairs, or writes Store.

`chaos.aimock-authority-record/v1` is the closed durable authority-stream union. Every record has exactly `schemaVersion:"chaos.aimock-authority-record/v1"`, `recordKind:AuthorityRecordKind`, `payloadEncoding:PayloadEncoding` from the three-literal enum, `payloadSchemaVersion:SchemaId`, `payloadTag:Id`, `payloadBytesBase64:CanonicalBase64`, `payloadByteLength:U64`, `payloadSha256:Sha256`, and `priorAuthorityReceipt:StoreAppendReceipt or null`; outer bytes/digest/length cover the exact selected encoding, and the non-null prior receipt is the immediate authority head. Null is legal only for first genesis `NoPriorEnrollment`. The exhaustive allowlist is:

| `recordKind` | Encoding | Inner schema / tag | Signer/domain |
| --- | --- | --- | --- |
| `NoPriorEnrollment` | `DualSignerEnvelope` | `chaos.aimock-no-prior-enrollment/v1` / `NoPriorEnrollment` | runner+host witness / no-prior |
| `ReceiverSuperseded` | `DualSignerEnvelope` | `chaos.aimock-receiver-supersession/v1` / `ReceiverSupersession` | runner+host witness / supersession |
| `ReceiverEnrollment` | `SingleSignerEnvelope` | `chaos.aimock-receiver-enrollment/v1` / `ReceiverEnrollment` | host witness / enrollment |
| `StoreReplayHeadReceipt` | `SingleSignerEnvelope` | `chaos.aimock-store-replay-head-receipt/v1` / `StoreReplayHeadReceipt` | authority-sidecar / replay receipt |
| `VolumeEnrollmentHeadAcknowledged` | `SingleSignerEnvelope` | `chaos.aimock-volume-enrollment-head/v1` / `VolumeEnrollmentHead` | runner / volume head |
| `ProcessActivation` | `SingleSignerEnvelope` | `chaos.aimock-process-activation/v1` / `ProcessActivation` | host witness / activation |
| `FreshnessHead` | `SingleSignerEnvelope` | `chaos.aimock-freshness-head/v1` / `FreshnessHead` | host witness / freshness |
| `Revocation` | `DualSignerEnvelope` | `chaos.aimock-revocation/v1` / `Revocation` | runner+host witness / revocation |
| `SafePrefixRecoveryCompleted` | `CanonicalPayload` | `chaos.aimock-safe-prefix-recovery-completed/v1` / `SafePrefixRecoveryCompleted` | unsigned durable sidecar payload; Store receipt supplies durability, not authority minting |
| `AuthorityReadiness` | `SingleSignerEnvelope` | `chaos.aimock-authority-readiness/v1` / `AuthorityReadiness` | authority-sidecar / readiness |

For every record, `payloadSha256=H(decoded payloadBytesBase64)` and `payloadByteLength` equals decoded length. `CanonicalPayload` bytes are exactly `C(inner)`; signed encodings are exactly `C(SingleSignerEnvelope)` or `C(DualSignerEnvelope)`, whose own `payloadBase64` decodes to `C(inner)`. The parser performs outer encoding parse, envelope signature/domain verification when applicable, then exact inner schema/tag parse in that order. The selected payload parser validates its complete table before this wrapper is accepted. Unknown or mismatched kind/schema/tag, semantically valid unlisted bytes, generic JSON payloads, head regression, or payload/prior-receipt disagreement rejects before append. Neither wrapper nor nested payload contains its own current append receipt, file identity, sequence, offset, frame/payload/head digest, or resulting head.

Lifecycle atomicity is artifact-specific:

| Cut/family | Exact commit and crash rule |
| --- | --- |
| bootstrap | May exchange multiple gapless pre-lock frames; commits no Store state, generates no receiver key, and cannot construct `AuthorityContext`. Crash discards epoch/challenge. |
| genesis versus replacement | Exactly one of dual-signed no-prior or supersession is verified. No-prior follows locked empty replay/current `everEnrolled:false`; supersession follows external revocation/death/lock-release, new lock, and full replay. They are mutually exclusive. |
| supersession | Non-genesis new sidecar alone appends/fsyncs `ReceiverSuperseded`; old writer/runner never append. This separate commit is mandatory before enrollment. |
| enrollment | Receiver key generation, public-key digest, host-witness enrollment signature, exact append, fsync, and returned receipt are one inseparable authorization sequence. Crash before receipt discards the key/envelope and grants no enrollment; only the post-fsync receipt may feed replay/activation. |
| replay/volume family | Replay receipt, independent attestation, runner ledger `everEnrolled:true` fsync, and sidecar acknowledgment are separately durable but ordered and jointly mandatory; crash resumes verification from exact bytes and never skips/reorders a cut. |
| activation/context | Activation is a separate append only after enrollment receipt and the complete replay/attestation/runner-ack sequence. Private `AuthorityContext` requires activation plus current unexpired freshness and opaque EAD/admission binding; enrollment alone or any partial family has no constructor/API. |
| freshness | Each head is a separate monotonic append under the live activation. It may shorten/advance a live validity window but cannot revive revoked, expired, superseded, wrong-boot, stale-admission, or stale-volume context. |
| revocation | Revocation first closes Bun/public admission, then appends/fsyncs the irreversible record before replacement bootstrap. No later freshness or reconnect reverses it. |
| recovery/readiness | Recovery seal commits separately. Readiness may append only with the exact observed seal receipt as immediate prior authority receipt and current lifecycle joins; only readiness's own post-fsync receipt permits `AuthorityReady`, socket bind, Bun authentication, or listener admission. Crash before that receipt leaves sockets closed and never rewrites the seal. |

The shipped lifecycle corpus covers every field/extra/missing/null/type/cap mutation, canonical payload/envelope bytes, every signer role/key/SPKI/domain/preimage, prior receipt/head, digest cross-join, monotonic sequence/prior digest, BOOTTIME boundary, sidecar/Bun PID and start/boot/executable/Pod/container/namespace/UID-GID, marker/EAD/challenge/PVC/volume/root/storage join, replay root/head, and every lifecycle crash cut. It rejects genesis-plus-supersession, stale boot/challenge/volume/admission/freshness, old-writer append, runner Store access, readiness before exact seal receipt, enrollment-only/partial-family `AuthorityContext`, unknown wrapper kind/schema/tag, and any digest not computed from exact complete envelope/record bytes.

A systematic v3 schema-closure ledger governs remaining production prose:

| Production family | Closure status / blocking gate |
| --- | --- |
| native Store, command P0-T3, lifecycle, and recovery | closed by sections 5.5.3.1-5.5.3.7 and 5.5.5.1; all exact tables must pass their registered corpus gates |
| `ClientDeathAttested`, `AimockDeathProof`, and complete abort handler identity | closed by sections 5.5.2 and 5.5.3; field/type/null/digest mutation corpus mandatory |
| `chaos.aimock-client-replacement-eligibility/v1` | exact field/type/signature/cardinality table is in section 5.5.3.9; parser/API/source cutover absent until `SUBCONSCIOUS-aimock-client-replacement-wire` passes it |
| seven Bun request/response pairs | exact request/response/success/error tables are in section 5.5.3.10; all production parsers remain absent until `SUBCONSCIOUS-aimock-operation-wire` passes every field and mutation |
| operational terminal/handler/boundary payloads | exact state/cause/proof/cardinality tables are in section 5.5.3.9 and gated by `SUBCONSCIOUS-aimock-episode-wire`; no partial parser or emitted frame |
| ingress/audit/reference outer payloads | exact body/reference/matcher/delivery tables are in section 5.5.3.9 and gated by `SUBCONSCIOUS-aimock-ingress-wire`; no partial parser or append route |

No production lifecycle parser, corpus promotion, `AuthorityContext`, source cutover, or listener admission may exist until every lifecycle table here passes the targeted `SUBCONSCIOUS` lifecycle-family gate. An enrollment-only parser, fixture, or API is forbidden; the family lands and cuts over as one parser/corpus surface. The named family gates remain fail-closed against the exact tables below and cannot be inferred or widened by an implementation worker.

##### 5.5.3.8 Exact action/control and command transaction family

This subsection supersedes the abbreviated field blocks in sections 5.5.3.2-5.5.3.5. In its ordered wire tables, a bare component name such as `ActionAuthorityJoin`, `LifecycleScope`, `LifecycleReceiverIdentity`, `LifecycleVolumeIdentity`, or `ResponseScriptIdentity` expands its previously listed fields in place; it is nested only when written as `fieldName:ComponentType`. Every object below has `additionalProperties:false`, every listed field is required and ordered, and only explicit ` or null` accepts JSON null. `NonnegativeInteger` is a JSON integer in `0..9007199254740991`; universe uses it. `PriorEpisodeCut` has exactly `schemaVersion:"chaos.aimock-prior-episode-cut/v3"`, `tag:"PriorEpisodeCut"`, `episodeState:EpisodeState` from the exact enum `NoEpisode`, `Armed`, `Held`, `ReleaseAuthorized`, `AbortAuthorized`, `DeliveryStarted`, `Delivered`, `Aborted`, `Abandoned`, or `DeliveryAmbiguous`, and `storeAppendReceipt:StoreAppendReceipt or null`; receipt is null iff state is `NoEpisode`, otherwise it is the complete latest prior episode receipt. `ActionAuthorityJoin` has exactly `campaignId:Id`, `scenarioId:Id`, `universe:NonnegativeInteger`, `phaseAdmissionSha256:Sha256`, `receiverEnrollmentDigest:Sha256`, `processActivationDigest:Sha256`, `signingFreshnessLeaseDigest:Sha256`, `signingAdmissionHeadDigest:Sha256`, `pvcUid:Id`, `volumeHandle:OpaqueId`, `volumeGeneration:PositiveU64`, and `volumeEnrollmentHeadDigest:Sha256`; every copy equals the current private `AuthorityContext` cut.

`chaos.signed-control-envelope/v3` has exactly `schemaVersion:"chaos.signed-control-envelope/v3"`, `protocolVersion:3`, `payloadType:SignedControlPayloadType` from enum `action-identity`, `aimock-witness`, or `aimock-freshness-lease`, `signerRole:SignerRole` from enum `controller`, `host-witness`, or `admission-signer`, `signerKeyId:Id`, `signerSpkiSha256:Sha256`, `payloadBase64:CanonicalBase64`, `payloadSha256:Sha256`, and `signatureBase64:CanonicalBase64`. Payload is at most 192 KiB; this envelope maps only action identity, witness, and freshness lease, never the unsigned 10 MiB aggregate command bundle; signature is exactly 64 decoded bytes. The only mappings are `action-identity`→`chaos.action-identity/v3`/`controller`, `aimock-witness`→`chaos.aimock-witness/v3`/`host-witness`, and `aimock-freshness-lease`→`chaos.aimock-freshness-lease/v3`/`admission-signer`. The Ed25519 preimage is `UTF8("cortexkit-chaos-control-envelope/v3") || 0x00`, then `U32BE(len(value)) || value` for exact UTF-8 values of `schemaVersion`, decimal `protocolVersion`, `payloadType`, `signerRole`, `signerKeyId`, and `signerSpkiSha256` in that order, then `U32BE(len(payloadBytes)) || payloadBytes`. Unknown type/role/schema fails before supplied-key lookup or payload parsing.

`chaos.action-identity/v3` is the following closed discriminated union. Every arm begins, in order, with `schemaVersion:"chaos.action-identity/v3"`, `tag:ActionIdentityTag` from the three exact arm tags, `ActionAuthorityJoin`, `actionId:Id`, `executorTerm:PositiveInteger`, `leaseAcquisitionId:Id`, `leaseAcquisitionTokenSha256:Sha256`, `witnessValidityEpoch:PositiveInteger`, `rootGeneration:PositiveU64`, `storageGeneration:PositiveU64 or null`, `operation:Operation`, `episode:PositiveInteger`, `nonce:Hex32`, `prospectiveAcceptedOrdinal:PositiveInteger`, `expectedPriorJournal:PriorEpisodeCut`, and `controlRequestSha256:Sha256`.

| Action arm | Exact additional ordered fields and state rules |
| --- | --- |
| `ArmLatchActionIdentity` | `operation:"ArmLatch"`, `providerRequestIdentitySha256:null`, `matcherSha256:Sha256`; prior is `NoEpisode`, ordinal is next accepted ordinal, and no handler/provider identity exists |
| `ReleaseLatchActionIdentity` | `operation:"ReleaseLatch"`, `providerRequestIdentitySha256:Sha256`, `heldReceipt:StoreAppendReceipt`, `armCommandBundleSha256:Sha256`; prior state/receipt is exact `Held` and provider/Arm identity equals that payload |
| `AbortLatchActionIdentity` | `operation:"AbortLatch"`, `providerRequestIdentitySha256:Sha256 or null`, `abortHandlerPlanIdentity:AbortHandlerPlanIdentity`, `armCommandBundleSha256:Sha256`; prior state is exactly `Armed`, `Held`, or `ReleaseAuthorized`, and provider nullability equals the handler union |

`chaos.aimock-control-request/v3` is a matching three-arm union. All arms have `schemaVersion:"chaos.aimock-control-request/v3"`, `tag:ControlRequestTag` from the three exact arm tags, `actionId:Id`, `episode:PositiveInteger`, `operation:Operation`, `nonce:Hex32`, `prospectiveAcceptedOrdinal:PositiveInteger`, `providerRequestIdentitySha256:Sha256 or null`, and `expectedPriorJournal:PriorEpisodeCut`; `ArmControlRequest` adds `matcherBytesBase64:CanonicalBase64` (decoded cap 1 MiB, opaque producer/type `ControllerSignedArm/MatcherProgramBytes`, no JSON/authority parser) and `matcherSha256:Sha256`; `ReleaseControlRequest` adds `heldReceipt:StoreAppendReceipt` and `armCommandBundleSha256:Sha256`; `AbortControlRequest` adds `abortHandlerPlanIdentity:AbortHandlerPlanIdentity` and `armCommandBundleSha256:Sha256`. Arm provider is null, Release provider non-null, Abort follows its handler arm. `controlRequestSha256=H(C(request))`; no signer, authority digest, path, receipt for its own use, response bytes, or unlisted matcher field exists.

The remaining authenticated inputs begin with their exact schemaVersion and tag `CommandBundle`, `AimockWitness`, or `AimockFreshnessLease`; missing/different tags reject.

| Schema | Exact ordered fields after typed `schemaVersion:SchemaId` and `tag:ArtifactTag` | Cap/null/preimage rule |
| --- | --- | --- |
| `chaos.aimock-command-bundle/v3` | `actionIdentityBase64:CanonicalBase64`, `actionIdentitySha256:Sha256`, `actionEnvelopeBase64:CanonicalBase64`, `actionEnvelopeSha256:Sha256`, `controlRequestBase64:CanonicalBase64`, `controlRequestSha256:Sha256`, `witnessEnvelopeBase64:CanonicalBase64`, `witnessEnvelopeSha256:Sha256`, `freshnessLeaseEnvelopeBase64:CanonicalBase64`, `freshnessLeaseEnvelopeSha256:Sha256`, `responseScriptBytesBase64:CanonicalBase64`, `ResponseScriptIdentity`, `nonce:Hex32`, `operation:Operation`, `episode:PositiveInteger` | canonical bundle ≤10 MiB; script ≤4 MiB; every digest/operation/nonce/episode cross-joins; Release/Abort repeat accepted Arm pointer and cannot replace script bytes |
| `chaos.aimock-witness/v3` | `ActionAuthorityJoin`, `actionId:Id`, `episode:PositiveInteger`, `operation:Operation`, `nonce:Hex32`, `prospectiveAcceptedOrdinal:PositiveInteger`, `providerRequestIdentitySha256:Sha256 or null`, `controlRequestSha256:Sha256`, `witnessValidityEpoch:PositiveInteger` | ≤192 KiB; provider null only Arm/no-handler Abort; exact host-witness envelope required |
| `chaos.aimock-freshness-lease/v3` | `campaignId:Id`, `scenarioId:Id`, `universe:NonnegativeInteger`, `receiverEnrollmentDigest:Sha256`, `processActivationDigest:Sha256`, `pvcUid:Id`, `volumeHandle:OpaqueId`, `volumeGeneration:PositiveU64`, `volumeEnrollmentHeadDigest:Sha256`, `bootId:Id`, `leaseId:Id`, `notBefore:U64`, `expiresAt:U64`, `signingAdmissionHeadDigest:Sha256`, `witnessValidityEpoch:PositiveInteger`, `rootGeneration:PositiveU64`, `storageGeneration:PositiveU64 or null` | ≤192 KiB; admission-signer envelope; native exclusive-expiry rule; cannot revive revoked/expired context |

In `CommandBundle`, `responseScriptBytesBase64` is declared opaque producer/type `ControllerSignedArm/HttpResponseBodyBytes`; it is not JSON-parsed or authority-bearing, is bounded by its response identity, and recursive receipt-shape negatives still reject canonical JSON that masquerades as current/future Store evidence.

Production verification is only a private method on `AuthorityContext`: it selects the exact envelope/payload parser, verifies compiled campaign/controller/runner/host-witness/admission/receiver key roots and every marker/receiver/volume/freshness join, then returns an unexported operation-specific value. Supplied-key functions are named `verify...AgainstSuppliedKeys`, are offline-only, accept only `SuppliedPublicKeyVector{schemaVersion:"chaos.offline.aimock-supplied-public-keys/v1",tag:"SuppliedPublicKeyVector",items:SuppliedPublicKey[]}` with `additionalProperties:false`; each `SuppliedPublicKey` item has exactly `schemaVersion:"chaos.offline.aimock-supplied-public-key/v1"`, `tag:"SuppliedPublicKey"`, `role:SuppliedKeyRole` from enum `controller`, `runner`, `host-witness`, `admission-signer`, or `authority-sidecar`, `keyId:Id`, `spkiSha256:Sha256`, and `publicKeyBase64:CanonicalBase64` (≤1 KiB), sorted by `(role,keyId)` with no duplicates, and return only `CryptographicallyVerifiedAgainstSuppliedKeys`. That type has no constructor/conversion/trait/API into `AuthorityContext`, Store append, reducer, signer, readiness, or evidence promotion.

`ReceiptFreeCommandResult` has exactly `schemaVersion:"chaos.aimock-receipt-free-command-result/v1"`, `tag:"ReceiptFreeCommandResult"`, `resultDiscriminator:ResultDiscriminator` from enum `Accepted`, `Rejected`, or `PreparationAbandoned`, matching `resultStatus:ResultStatus`, `valueProducer:"AuthoritySidecarReducer"`, `valueType` enum `AcceptedCommandValue`, `RejectedCommandValue`, or `AbandonedCommandValue` matching discriminator, `valueBytesBase64:CanonicalBase64`, `valueByteLength:U64`, and `valueSha256:Sha256`, with decoded cap 1 MiB and `additionalProperties:false`. Value bytes are an exact opaque reducer value with no parser/authority conversion; if they decode as canonical JSON, the recursive self/future receipt-shape scanner still applies. The result object contains no receipt, attestation, preview, head, position, append frame/payload digest, or authority decision. Every transaction's `resultBytesBase64` is exactly base64 of `C(ReceiptFreeCommandResult)` and `resultSha256=H(decoded resultBytesBase64)`; operation responses add the already-observed `resultReceipt` and optional attestation outside those immutable bytes.

`CommandArmResponse` expands exactly to `commandBundleSha256:Sha256`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `responseScriptSha256:Sha256`, `responseScriptByteLength:U64`, `responseStatus:ResponseStatus`, and `responseContentType:ResponseContentType`. `FourAuthorityDigests` expands exactly, in order, to `receiverEnrollmentDigest:Sha256`, `processActivationDigest:Sha256`, `signingFreshnessLeaseDigest:Sha256`, and `signingAdmissionHeadDigest:Sha256`. `AuthenticatedArtifactDigests` expands exactly to `actionIdentitySha256:Sha256`, `actionEnvelopeSha256:Sha256`, `controlRequestSha256:Sha256`, `witnessEnvelopeSha256:Sha256`, and `freshnessLeaseEnvelopeSha256:Sha256`. `PreparedCommandArtifacts` expands exactly to `commandRecordBase64:CanonicalBase64`, `commandRecordSha256:Sha256`, `receiverAttestationBase64:CanonicalBase64`, and `receiverAttestationSha256:Sha256`. `AuthenticatedControlBytes` expands exactly, in order, to `actionIdentityBase64:CanonicalBase64`, `actionIdentitySha256:Sha256`, `actionEnvelopeBase64:CanonicalBase64`, `actionEnvelopeSha256:Sha256`, `controlRequestBase64:CanonicalBase64`, `controlRequestSha256:Sha256`, `witnessEnvelopeBase64:CanonicalBase64`, `witnessEnvelopeSha256:Sha256`, `freshnessLeaseEnvelopeBase64:CanonicalBase64`, and `freshnessLeaseEnvelopeSha256:Sha256`; base64 decodes to the exact canonical/signed bytes and each digest recomputes.

For transactions, `CommandCoreV3` expands in this exact order: `commandBundleSha256:Sha256`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `ResponseScriptIdentity`, `ActionAuthorityJoin`, `actionId:Id`, `providerRequestIdentitySha256:Sha256 or null`, `executorTerm:PositiveInteger`, `leaseAcquisitionId:Id`, `leaseAcquisitionTokenSha256:Sha256`, `witnessValidityEpoch:PositiveInteger`, `rootGeneration:PositiveU64`, `storageGeneration:PositiveU64 or null`, `actionIdentitySha256:Sha256`, `actionEnvelopeSha256:Sha256`, `controlRequestSha256:Sha256`, `witnessEnvelopeSha256:Sha256`, `freshnessLeaseEnvelopeSha256:Sha256`, `preparationId:Hex32`, `nonce:Hex32`, `operation:Operation`, `episode:PositiveInteger`, `prospectiveAcceptedOrdinal:PositiveInteger`, `priorJournal:PriorEpisodeCut`, `plannedT1PayloadBytesBase64:CanonicalBase64`, `resultingState:EpisodeState`, `resultStatus:"Accepted"`, `resultSha256:Sha256`, and `terminalCause:TerminalCause or null`. Provider and terminal-cause nullability follow operation/result state; all prior receipts/journal IDs and exact bytes/digests cross-join; no future preview exists.

Every transaction table payload begins with `schemaVersion` followed by exact `tag`: `CommandRecord`, `ReceiverAttestation`, `CommandPrepared`, `CommandCommitted`, or `AttestationStored`; a missing/different tag rejects. `CommandApplied` separately uses `kind:"CommandApplied"` and has no `tag` field.

| Transaction payload | Exact ordered fields after typed `schemaVersion:SchemaId` and `tag:ArtifactTag` | Exact rule |
| --- | --- | --- |
| `chaos.aimock-command-record/v3` | `CommandCoreV3` | canonical record ≤16 MiB; no raw result bytes, signature, actual T1, P0/T2/T3 receipt, or self digest |
| `chaos.aimock-receiver-attestation/v3` | `CommandCoreV3`, `receiverId:Id`, `receiverIncarnation:Hex32`, `receiverRole:"authority-sidecar"`, `receiverKeyId:Id`, `receiverSpkiSha256:Sha256`, `commandRecordSha256:Sha256`, `signingKeyId:Id`, `signatureBase64:CanonicalBase64` | copies core byte-for-byte; exact preimage in section 5.5.3.1; signing key equals enrolled receiver; no actual receipt/self digest |
| `chaos.aimock-command-prepared/v1` | `preparationId:Hex32`, `AuthenticatedControlBytes`, `CommandArmResponse`, `priorJournal:PriorEpisodeCut`, `plannedT1PayloadBytesBase64:CanonicalBase64`, `PreparedCommandArtifacts`, `FourAuthorityDigests`, `nonce:Hex32`, `prospectiveAcceptedOrdinal:PositiveInteger`, `episode:PositiveInteger`, `operation:Operation`, `resultBytesBase64:CanonicalBase64`, `resultSha256:Sha256`, `resultStatus:"Accepted"` | P0 ≤16 MiB; result ≤1 MiB; no accepted state/ordinal reservation/effect/P0 receipt/future actual receipt |
| `chaos.aimock-command-committed/v3` | `preparationId:Hex32`, `preparationReceipt:StoreAppendReceipt`, `CommandArmResponse`, `priorJournal:PriorEpisodeCut`, `plannedT1PayloadBytesBase64:CanonicalBase64`, `committedT1Receipt:StoreAppendReceipt`, `PreparedCommandArtifacts`, `FourAuthorityDigests`, `nonce:Hex32`, `acceptedOrdinal:PositiveInteger`, `episode:PositiveInteger`, `operation:Operation`, `resultBytesBase64:CanonicalBase64`, `resultSha256:Sha256`, `resultStatus:"Accepted"` | T2 ≤16 MiB; P0/T1 receipts complete/prior; T1 payload equals P0-stored exact planned bytes and actual receipt remains external; no own/T3 receipt or signing |
| `chaos.aimock-attestation-stored/v3` | `preparationId:Hex32`, `preparationReceipt:StoreAppendReceipt`, `CommandArmResponse`, `committedT1Receipt:StoreAppendReceipt`, `commandCommittedT2Receipt:StoreAppendReceipt`, `commandRecordSha256:Sha256`, `receiverAttestationBase64:CanonicalBase64`, `receiverAttestationSha256:Sha256`, `FourAuthorityDigests`, `nonce:Hex32`, `acceptedOrdinal:PositiveInteger`, `episode:PositiveInteger`, `operation:Operation`, `resultBytesBase64:CanonicalBase64`, `resultSha256:Sha256`, `resultStatus:"Accepted"` | T3 ≤16 MiB; all P0/T1/T2 receipts complete/prior; no own receipt, new signature, separate T1 field, or changed byte |

`chaos.aimock-command-applied/v3` has exactly `kind:"CommandApplied"`, `schemaVersion:"chaos.aimock-command-applied/v3"`, `ActionAuthorityJoin`, `actionId:Id`, `commandBundleSha256:Sha256`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `AuthenticatedArtifactDigests`, `providerRequestIdentitySha256:Sha256 or null`, `preparationId:Hex32`, `nonce:Hex32`, `operation:Operation`, `episode:PositiveInteger`, `prospectiveAcceptedOrdinal:PositiveInteger`, `priorJournal:PriorEpisodeCut`, `ResponseScriptIdentity`, `resultingState:EpisodeState`, and `reducerFact:ReducerFact`. Each `ReducerFact` arm has `additionalProperties:false`, its exact kind, and only typed fields: `ArmLatchAccepted{matcherSha256:Sha256}`→Armed; `ReleaseLatchAccepted{heldReceipt:StoreAppendReceipt}`→ReleaseAuthorized; or `AbortLatchAccepted{abortHandlerPlanIdentity:AbortHandlerPlanIdentity}`→AbortAuthorized. The actual T1 receipt remains external; only the later proof materializes `AbortHandlerIdentity` after receipt equality, so T1 has no self preview/receipt. All arms are ≤16 MiB, contain no P0/prepared hashes/raw result/future receipt, and actual T1 payload bytes equal P0-stored T1 payload bytes; receipt/framing remains external.

The two non-accepting records are exact. `chaos.aimock-command-rejected/v3` has, in order: `schemaVersion:"chaos.aimock-command-rejected/v3"`, `tag:"CommandRejected"`, `nonce:Hex32`, `acceptControlCommandRequestBytesBase64:CanonicalBase64`, `acceptControlCommandRequestSha256:Sha256`, `rejectedCommandBundleBase64:CanonicalBase64`, `rejectedCommandBundleSha256:Sha256`, `rejectionResultBytesBase64:CanonicalBase64`, `rejectionResultSha256:Sha256`, `resultDiscriminator:"CommandRejected"`, `rejectionResultStatus:"Rejected"`, `rejectionReason:CommandRejectionReason` from the exact enum, `conflictSemantics:"SameBytesExactResultDifferentBytesConflict"`, `priorJournal:PriorEpisodeCut`, `operation:Operation`, `episode:PositiveInteger`, `observedReceiverEnrollmentDigest:Sha256`, `observedProcessActivationDigest:Sha256`, `observedFreshnessLeaseDigest:Sha256`, `observedAdmissionHeadDigest:Sha256`, and `observedVolumeEnrollmentHeadDigest:Sha256`. `CommandRejectionReason` is exactly `AuthorityJoinMismatch`, `FreshnessExpired`, `AdmissionHeadMismatch`, `VolumeHeadMismatch`, `PriorStateConflict`, `NonceConflict`, `OrdinalConflict`, `ImmutableArmMismatch`, or `OperationNotLegal`. `chaos.aimock-command-preparation-abandoned/v1` has, in order: `schemaVersion:"chaos.aimock-command-preparation-abandoned/v1"`, `tag:"CommandPreparationAbandoned"`, `preparationId:Hex32`, `commandBundleSha256:Sha256`, `commandRecordSha256:Sha256`, `receiverAttestationSha256:Sha256`, `priorJournal:PriorEpisodeCut`, `plannedT1PayloadBytesBase64:CanonicalBase64`, `nonce:Hex32`, `acceptControlCommandRequestBytesBase64:CanonicalBase64`, `acceptControlCommandRequestSha256:Sha256`, `abandonmentResultBytesBase64:CanonicalBase64`, `abandonmentResultSha256:Sha256`, `resultDiscriminator:"CommandPreparationAbandoned"`, `abandonmentResultStatus:"PreparationAbandoned"`, `episode:PositiveInteger`, `operation:Operation`, `abandonmentReason:AbandonmentReason` from the exact enum, `conflictSemantics:"SameBytesExactResultDifferentBytesConflictFreshNonceRetry"`, `observedReceiverEnrollmentDigest:Sha256`, `observedProcessActivationDigest:Sha256`, `observedFreshnessLeaseDigest:Sha256`, `observedAdmissionHeadDigest:Sha256`, and `observedVolumeEnrollmentHeadDigest:Sha256`. `AbandonmentReason` is exactly `ReceiverIncarnationChanged`, `ProcessActivationChanged`, `FreshnessExpired`, `AdmissionHeadChanged`, `PriorEpisodeChanged`, or `ArmBundleChanged`. Each record/result is ≤16 MiB, result ≤1 MiB, exact same bytes replay exact result, different bytes conflict, malformed/unauthenticated input reserves nothing, and neither has acceptance/state/ordinal/effect/self receipt.

P0/T1/T2/T3 use the exact receipt graph in sections 5.5.3.5 and 5.5.5.1. Recovery plans contain no T2/T3 wrapper bytes at all; they carry only dependent recipes and producer repair references, with no future digest/preview/head/position or encoded wrapper bytes. A consumer intent is appended only after producer fsync and Applied completion, carries the sole `ResolvedRepairDependency`, and proves its actual receipt equals the producer completion's externally observed effect receipt. Every serialized actual receipt is complete and strictly prior; no transaction payload contains its own append receipt/head/frame coordinates.

##### 5.5.3.9 Exact episode, handler, and provider/delivery family

Every episode/audit object in this subsection has `additionalProperties:false`, all fields required in listed order, cap 1 MiB unless body/response bytes use the 4 MiB cap, and no own append receipt/head. `EpisodeFactPrefix` expands to `kind:EpisodeFactKind`, `schemaVersion:SchemaId`, `LifecycleScope`, `actionId:Id`, `episode:PositiveInteger`, `priorJournal:PriorEpisodeCut`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `ResponseScriptIdentity`, `receiverEnrollmentDigest:Sha256`, `processActivationDigest:Sha256`, `currentFreshnessHeadDigest:Sha256`, and `currentAdmissionHeadDigest:Sha256`. `HandlerAttemptPlanIdentity` has exactly `schemaVersion:"chaos.aimock-episode-nested/v1"`, `tag:"HandlerAttemptPlanIdentity"`, `actionId:Id`, `episode:PositiveInteger`, `attempt:Attempt` from enum 1 or 2, `handlerId:Id`, `handlerIncarnationId:Id`, `clientId:Id`, `clientIncarnationId:Id`, `clientBindingId:Id`, `processIdentitySha256:Sha256`, `providerRequestIdentitySha256:Sha256`, `matchedReceipt:StoreAppendReceipt`, `matchedPayloadSha256:Sha256`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `responseScriptIdentity:ResponseScriptIdentity`, and `currentAuthorityCut:AuthorityCutIdentity`; it contains no HandlerEntered receipt/preview/payload digest. `HandlerAttemptIdentity` has exactly `schemaVersion:"chaos.aimock-episode-nested/v1"`, `tag:"HandlerAttemptIdentity"`, `planIdentity:HandlerAttemptPlanIdentity`, `handlerEnteredReceipt:StoreAppendReceipt`, and `handlerEnteredPayloadSha256:Sha256`; it is materialized only after HandlerEntered append+fsync and receipt reconstruction, and receipt payload digest equals the digest field. The exact schemaVersion literals are `chaos.aimock-matched/v3`, `chaos.aimock-handler-entered/v3`, `chaos.aimock-held/v3`, `chaos.aimock-handler-closed/v3`, `chaos.aimock-episode-boundary/v3`, `chaos.aimock-delivery-started/v3`, `chaos.aimock-response-flushed/v3`, `chaos.aimock-delivered/v3`, `chaos.aimock-aborted/v3`, `chaos.aimock-abandoned/v3`, and `chaos.aimock-delivery-ambiguous/v3`. Each payload's `kind` equals its table name and schemaVersion equals that listed literal.

| Episode/handler payload | Exact ordered fields after prefix or schema | Cardinality/order/null rule |
| --- | --- | --- |
| `Matched` | `EpisodeFactPrefix`, `matcherSha256:Sha256`, `providerRequestIdentity:ProviderRequestIdentity`, `ingressAuditReceipt:StoreAppendReceipt`, `attempt:1` | only from Armed; one match per episode; audit receipt strictly precedes match |
| `HandlerEntered` | `EpisodeFactPrefix`, `matchedReceipt:StoreAppendReceipt`, `handlerAttemptPlanIdentity:HandlerAttemptPlanIdentity` | exactly one per attempt; contains no own preview/receipt/digest; Matched precedes attempt 1; replacement eligibility/death closure precedes attempt 2 |
| `Held` | `EpisodeFactPrefix`, `handlerAttemptIdentity:HandlerAttemptIdentity`, `providerRequestIdentitySha256:Sha256` | atomic Armed→Held frame; all identities exact and non-null |
| `HandlerClosed` | `EpisodeFactPrefix`, `handlerAttemptIdentity:HandlerAttemptIdentity`, `terminalReceipt:StoreAppendReceipt`, `closureReason:HandlerClosureReason` where enum is `ResponseCompleted`, `AbortCompleted`, `PreDeliveryAbandoned`, `PostStartAmbiguous`, or `ClientConnectionClosed`, `closureProof:HandlerClosureProof` | terminal strictly precedes close; exactly one close per live attempt; never substitutes for death proof |
| `ClientDeathAttested` | exact `ClientDeathAttested` ordered table in section 5.5.3, expanded in place | canonical outer payload embeds/verifies signed death envelope; attempt null matrix exact; duplicate NoOp/drift conflict; no own receipt |
| `ClientReplacementEligibility` | exact `ClientReplacementEligibility` ordered table in section 5.5.3, expanded in place | standard host-witness SingleSignerEnvelope; only C12; no nonce/ordinal; ReleaseAuthorized required before delivery |
| `EpisodeBoundary` | prefix, `terminalState:TerminalState`, `terminalCause:TerminalCause`, `terminalReceipt:StoreAppendReceipt`, `closureOrDeathReceipts:StoreAppendReceipt[]`, `closureReceiptVectorDigest:Sha256`, `closureReceiptCount:U64`, `retainedSummarySha256:Sha256` | receipts sorted by attempt, exactly one per entered attempt, terminal first, boundary last, one boundary per episode |

Every `EpisodeFactPrefix.priorJournal.storeAppendReceipt` is the exact immediate prior episode-journal transition anchor: Matched→Armed, HandlerEntered→its Matched receipt, Held→its materialized HandlerEntered receipt, HandlerClosed→its terminal receipt, DeliveryStarted→its Held/ReleaseAuthorized receipt, ResponseFlushed→DeliveryStarted, Delivered→ResponseFlushed, Aborted→AbortAuthorized, each Abandoned/DeliveryAmbiguous arm→the cause table's stated current receipt, and EpisodeBoundary→its terminal receipt. The prefix state equals that receipt payload's state; no unrelated valid receipt is accepted. Repeated joins are exact canonical equality: HandlerEntered's outer `matchedReceipt` equals its plan identity's receipt; Held's provider digest equals its materialized plan identity; HandlerClosed's handler/terminal/reason equals `HandlerClosureProof`; DeliveryStarted's provider/attempt equals its materialized handler identity; ResponseFlushed uses the write result unchanged, and Delivered's `deliveryStartedReceipt` equals the one inside its prior ResponseFlushed receipt payload. Any disagreement rejects before append.

`HandlerClosureProof` has exactly `schemaVersion:"chaos.aimock-handler-closure-proof/v1"`, `tag:"HandlerClosureProof"`, `handlerAttemptIdentity:HandlerAttemptIdentity`, `terminalReceipt:StoreAppendReceipt`, `closureReason:HandlerClosureReason` from the HandlerClosed enum, `producer:"AuthoritySidecarNative"`, `nativeCloseOutcome:NativeCloseOutcome` from enum `Closed`, `AlreadyClosed`, or `PeerGone`, and `proofSha256:Sha256`; the proof digest uses domain `cortexkit-chaos-aimock-handler-closure-proof/v1` over all preceding canonical fields and contains no HandlerClosed receipt/preview/digest.

The standalone exact death-envelope, signed-wrapper, proof, and replacement-inner tables in section 5.5.3 are the sole definitions; this episode table does not restate or widen them. Each embedded envelope/proof is ≤192 KiB and each outer event is ≤1 MiB.

Every `causeEvidence` arm below has `schemaVersion:"chaos.aimock-episode-nested/v1"`, its shown tag, only shown typed fields, and `additionalProperties:false`; every `...Receipt` field is `StoreAppendReceipt` and every `...Sha256` field is `Sha256`.

The remaining state payloads are closed:

| State payload | Exact additional fields and cause/evidence union | State/order rule |
| --- | --- | --- |
| `DeliveryStarted` | `EpisodeFactPrefix`, `attempt:Attempt`, `handlerAttemptIdentity:HandlerAttemptIdentity`, `providerRequestIdentitySha256:Sha256`, `deliveryRequestSha256:Sha256`, `authorizedPriorReceipt:StoreAppendReceipt` (exact Held replacement or ReleaseAuthorized), `watermarkId:Hex32` | append/fsync immediately before any response side effect |
| `ResponseFlushed` | `EpisodeFactPrefix`, `deliveryWriteResult:DeliveryWriteResult` with outcome Complete | exact length/digest equals approved script; no separate opaque evidence field |
| `Delivered` | `EpisodeFactPrefix`, `terminalState:"Delivered"`, `cause:"ResponseFlushed"`, `responseFlushedReceipt:StoreAppendReceipt`, `deliveryStartedReceipt:StoreAppendReceipt`, `observerEvidenceProducer:"BrocaDeliveryObserver"`, `observerEvidenceType:"chaos.aimock-broca-delivery-observation/v1"`, `observerEvidenceBytesBase64:CanonicalBase64`, `observerEvidenceSha256:Sha256`, `diagnosticDetail:string or null` | both receipts prior; detail ≤512 bytes; observer decoded ≤64 KiB; exact bytes/flush/observer joins |
| `Aborted` | `EpisodeFactPrefix` with prior `AbortAuthorized`, `terminalState:"Aborted"`, `cause:"SignedAbortBeforeDelivery"`, `diagnosticDetail:string or null`, `completeAuthorizedAbortProof:CompleteAuthorizedAbortProof` | `NoHandlerArmed` and `ExactHandlerAttempt` exactly as section 5.5.2; no delivery-start receipt; one fsynced terminal only |
| `Abandoned` | `EpisodeFactPrefix`, `terminalState:"Abandoned"`, `cause:AbandonedCause`, `diagnosticDetail:string or null`, `causeEvidence:AbandonedCauseEvidence` | cause/evidence tags: `UpstreamFailedBeforeDelivery{upstreamFailureSha256:Sha256}`, `ClientLostBeforeDelivery{clientDeathReceipt:StoreAppendReceipt}`, `ServiceShutdownBeforeDelivery{shutdownEvidenceSha256:Sha256}`, `CrashRecoveredBeforeDelivery{oldWriterEvidence:OldWriterEvidence}`, `CrashRecoveredBeforeAbortTerminal{abortAuthorizedReceipt:StoreAppendReceipt,abortHandlerIdentity:AbortHandlerIdentity,oldWriterEvidence:OldWriterEvidence}`, or `AuthorityRevokedBeforeDelivery{revocationReceipt:StoreAppendReceipt}`; no other pairing |
| `DeliveryAmbiguous` | `EpisodeFactPrefix` with prior DeliveryStarted, `terminalState:"DeliveryAmbiguous"`, `cause:DeliveryAmbiguousCause`, `diagnosticDetail:string or null`, `deliveryStartedReceipt:StoreAppendReceipt`, `causeEvidence:DeliveryAmbiguousCauseEvidence` | exact tags: `UpstreamFailedAfterDeliveryStarted{upstreamFailureSha256:Sha256}`, `ClientLostAfterDeliveryStarted{clientDeathReceipt:StoreAppendReceipt}`, `ServiceShutdownAfterDeliveryStarted{shutdownEvidenceSha256:Sha256}`, `CrashRecoveredAfterDeliveryStarted{oldWriterEvidence:OldWriterEvidence}`, or `AuthorityRevokedAfterDeliveryStarted{revocationReceipt:StoreAppendReceipt}` |

`IngressBodyIdentity` has exactly `schemaVersion:"chaos.aimock-provider-evidence/v1"`, `tag:"IngressBodyIdentity"`, `ingressOrdinal:PositiveU64`, `bodyEntry:DirectoryEntryIdentity` under `IngressBodyDirectory`, `contentIdentity:ContentIdentity`, and `sameDescriptorRereadSha256:Sha256`; entry name is `<ordinal>-<digest>.bin`, file role is `ImmutableIngressBody`, and bytes are bounded/read/fsynced before reference. `ProviderHeader` has exactly `schemaVersion:"chaos.aimock-provider-evidence/v1"`, `tag:"ProviderHeader"`, `name:string` as lower-case RFC token (≤128 bytes) and `value:string` as canonical unfolded UTF-8 (≤8 KiB); vector sorted by `(name,value)` is ≤64 KiB with no duplicate name except reviewed comma-joinable headers. `ProviderRequestIdentity` has exactly `schemaVersion:"chaos.aimock-provider-evidence/v1"`, `tag:"ProviderRequestIdentity"`, `method:ProviderMethod` from enum `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, or `OPTIONS`, `rawTarget:string` (1-8192 bytes, origin-form, no control/NUL), `normalizedHeaders:ProviderHeader[]`, `bodyIdentity:IngressBodyIdentity`, and `providerRequestIdentitySha256:Sha256`; letting `Q=C({method,rawTarget,normalizedHeaders,bodyIdentity})`, `providerRequestIdentitySha256=H(UTF8("cortexkit-chaos-aimock-provider-request/v1") || 0x00 || U32BE(len(Q)) || Q)`. Body decoded cap is 4 MiB.

`IngressAuditReference` has exactly `schemaVersion:"chaos.aimock-ingress-audit-reference/v1"`, `tag:"IngressAuditReference"`, `LifecycleScope`, `ingressOrdinal:PositiveU64`, `providerRequestIdentity:ProviderRequestIdentity`, `bodyFileFsyncReceipt:FileFsyncReceipt`, `bodyDirectoryFsyncReceipt:DirectoryFsyncReceipt`, `bodyContentSha256:Sha256`, `bodyByteLength:U64`, `priorAuditReceipt:StoreAppendReceipt or null`, `priorAuditHead:JournalHeadBinding`, `episodeReferenceReceipt:null`, and `matcherOutcome:MatcherOutcome`; both fsync receipts cover the exact body/entry, share native operation/activation, use sequences 1 then 2, and precede append. Body length/digest equal ProviderRequestIdentity and are at most 4 MiB. Prior audit receipt is null only with the exact proved audit genesis head, otherwise complete and strictly prior. `matcherOutcome` is exactly `Matched{tag:"Matched",actionId:Id,episode:PositiveInteger,matcherSha256:Sha256}`, `Unmatched{tag:"Unmatched",reason:"NoArmedMatcher"}`, or `Rejected{tag:"Rejected",reason:IngressRejectionReason}` where reason is `InvalidMethod`, `InvalidTarget`, `HeaderPolicyRejected`, `BodyIdentityMismatch`, or `LockedProviderIdentityConflict`. Over-4-MiB input is rejected/connection-closed by transport before file creation or Store bytes and cannot produce an ingress identity/outcome. `IngressEpisodeReference` has exactly `schemaVersion:"chaos.aimock-ingress-episode-reference/v1"`, `tag:"IngressEpisodeReference"`, `LifecycleScope`, `ingressOrdinal:PositiveU64`, `providerRequestIdentitySha256:Sha256`, `auditReceipt:StoreAppendReceipt`, `matchedOrHeldReceipt:StoreAppendReceipt`, and no body bytes; it follows the episode receipt. Contradictory bytes never get a reference and use recovery quarantine.

`DeliveryRequest` has exactly `schemaVersion:"chaos.aimock-delivery-evidence/v1"`, `tag:"DeliveryRequest"`, `LifecycleScope`, `actionId:Id`, `episode:PositiveInteger`, `attempt:Attempt`, `handlerAttemptIdentity:HandlerAttemptIdentity`, `providerRequestIdentitySha256:Sha256`, `authorizedPriorReceipt:StoreAppendReceipt`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `armCommandBundleSha256:Sha256`, `ResponseScriptIdentity`, `requestId:PositiveU64`, and `deliveryRequestSha256:Sha256`; letting `D=C(all preceding fields)`, `deliveryRequestSha256=H(UTF8("cortexkit-chaos-aimock-delivery-request/v1") || 0x00 || U32BE(len(D)) || D)`, and it contains no response bytes. `DeliveryWriteResult` has exactly `schemaVersion:"chaos.aimock-delivery-evidence/v1"`, `tag:"DeliveryWriteResult"`, `deliveryStartedReceipt:StoreAppendReceipt`, `watermarkId:Hex32`, `ResponseScriptIdentity`, `bytesWritten:U64`, `flushOutcome:FlushOutcome` from enum `Complete`, `WriteFailed`, `FlushFailed`, or `ConnectionLost`, `actualResponseSha256:Sha256 or null`, `nativeEvidenceProducer:"BunDeliveryObserver"`, `nativeEvidenceType:"chaos.aimock-bun-write-flush-observation/v1"`, `nativeEvidenceBytesBase64:CanonicalBase64`, and `nativeEvidenceSha256:Sha256`; evidence decoded cap is 64 KiB and is opaque Bun-produced observation, never parsed as authority. `Complete` requires bytesWritten equal expected response length and digest equal expected response digest. Non-Complete with zero bytes requires null digest; non-Complete with positive partial/full bytes requires non-null digest of exactly those bytes, with partial strictly below expected length. After DeliveryStarted, Complete maps only to `Delivered{ResponseFlushed}`; WriteFailed or FlushFailed maps only to `DeliveryAmbiguous{UpstreamFailedAfterDeliveryStarted}` with `upstreamFailureSha256=nativeEvidenceSha256`; ConnectionLost maps only to `DeliveryAmbiguous{ClientLostAfterDeliveryStarted}` with exact client-loss evidence. Post-start revocation maps only to AuthorityRevoked with its receipt, sidecar crash only to CrashRecovered with old-writer evidence, and shutdown only to ServiceShutdown with shutdown evidence. No post-start failure returns OperationError, retry/redelivery, or another cause; missing required evidence keeps recovery unsealed. `PostStartCauseEvidence` is an `additionalProperties:false` union under the delivery-evidence schema: `ResponseComplete{tag,deliveryWriteResultSha256}`, `UpstreamWriteFailure{tag,deliveryWriteResultSha256}`, `ClientLoss{tag,clientDeathReceipt:StoreAppendReceipt}`, `AuthorityRevoked{tag,revocationReceipt:StoreAppendReceipt}`, or `ServiceShutdown{tag,shutdownEvidenceSha256:Sha256}`; `deliveryWriteResultSha256=H(C(DeliveryWriteResult))`; its arm must match the mapping above. Crash recovery does not use CompleteDelivery and derives only the recovery old-writer arm.

##### 5.5.3.10 Exact transport and operation family

Both sockets use the framing/cap rules in section 5.5.3. Every recognized Bun request begins, in order, with its exact schemaVersion, `operation` literal, `requestId:PositiveU64`, `authoritySessionId:Hex32`, `receiverEnrollmentDigest:Sha256`, `processActivationDigest:Sha256`, `freshnessHeadDigest:Sha256`, `admissionHeadDigest:Sha256`, `volumeEnrollmentHeadDigest:Sha256`, and then only the typed fields in this table. Request IDs begin at 1, increase by exactly one on the authenticated connection, are never replayed across a new session, and duplicate/out-of-order/gap/overflow closes the connection before operation parsing or side effects.

| Operation / request schema | Exact additional request fields | Exact cap and authority recheck |
| --- | --- | --- |
| `Inspect` / `chaos.aimock-inspect-request/v1` | none | 64 KiB; current lifecycle/readiness only; no mutation |
| `LookupDuplicate` / `chaos.aimock-lookup-duplicate/v1` | `nonce:Hex32`, `authenticatedRequestSha256:Sha256` | 128 KiB; current lifecycle plus exact replay index |
| `AcceptControlCommand` / `chaos.aimock-accept-control-command/v1` | `commandBundleBase64:CanonicalBase64`, `commandBundleSha256:Sha256` | 16 MiB; full action/control/witness/freshness/private-context verification and P0-T3 |
| `ProviderIngress` / `chaos.aimock-provider-ingress/v1` | `method:ProviderMethod`, `rawTarget:string` (1-8192 bytes), `normalizedHeaders:ProviderHeader[]`, `bodyBytesBase64:CanonicalBase64`, `bodyByteLength:U64`, `bodySha256:Sha256` | 6 MiB frame/4 MiB body; +1 closes/rejects with zero file/Store bytes; current lifecycle and ingress ordering |
| `BeginDelivery` / `chaos.aimock-begin-delivery/v1` | `actionId:Id`, `episode:PositiveInteger`, `attempt:Attempt`, `handlerId:Id`, `clientBindingId:Id`, `providerRequestIdentitySha256:Sha256`, `authorizedPriorReceipt:StoreAppendReceipt`, `replacementEligibilityReceipt:StoreAppendReceipt or null` | 6 MiB; replacement receipt non-null only attempt 2; exact Arm safe reopen before watermark |
| `CompleteDelivery` / `chaos.aimock-complete-delivery/v1` | `actionId:Id`, `episode:PositiveInteger`, `attempt:Attempt`, `deliveryStartedReceipt:StoreAppendReceipt`, `watermarkId:Hex32`, `deliveryWriteResult:DeliveryWriteResult`, `postStartCauseEvidence:PostStartCauseEvidence`, `observerEvidenceProducer:"BrocaDeliveryObserver"`, `observerEvidenceType:"chaos.aimock-broca-delivery-observation/v1"`, `observerEvidenceBytesBase64:CanonicalBase64`, `observerEvidenceSha256:Sha256` | 256 KiB request, each observer evidence ≤64 KiB decoded; current lifecycle plus response/observer joins; observation alone non-authoritative |
| `CloseClient` / `chaos.aimock-close-client/v1` | `closeReason:CloseReason` from enum `ClientRequested` or `ProtocolShutdown` | 64 KiB; authenticated session only; no state mutation/abort |

The exact response schema literals in operation order are `chaos.aimock-inspect-response/v1`, `chaos.aimock-lookup-duplicate-response/v1`, `chaos.aimock-accept-control-command-response/v1`, `chaos.aimock-provider-ingress-response/v1`, `chaos.aimock-begin-delivery-response/v1`, `chaos.aimock-complete-delivery-response/v1`, and `chaos.aimock-close-client-response/v1`. Every response has exactly `schemaVersion:SchemaId`, `operation:Operation` equal to request, `requestId:PositiveU64`, `authoritySessionId:Hex32`, and `result:OperationResult` as exactly one success arm in the table or the `OperationError` arm defined immediately after it; every outer/arm has `additionalProperties:false`.

| Result tag | Exact additional fields and null/cap rule |
| --- | --- |
| `InspectSuccess` | `state:EpisodeState` from exact `PriorEpisodeCut.episodeState` enum, `episode:PositiveInteger or null`, `attemptCount:U64`, `authorityReadinessReceipt:StoreAppendReceipt`, `latestEpisodeReceipt:StoreAppendReceipt or null`; episode/receipt null iff NoEpisode |
| `DuplicateFound` | `resultDiscriminator:ResultDiscriminator` from enum `Accepted`, `Rejected`, or `PreparationAbandoned`, `resultBytesBase64:CanonicalBase64`, `resultByteLength:U64`, `resultSha256:Sha256`, `resultStatus:ResultStatus` matching discriminator, `receiverAttestationBase64:CanonicalBase64 or null`, `receiverAttestationSha256:Sha256 or null`, `resultReceipt:StoreAppendReceipt`; result ≤1 MiB, attestation ≤1 MiB and non-null only Accepted; receipt is exact T3 for Accepted, matching audit receipt otherwise |
| `DuplicateNotFound` | `nonce:Hex32`; no receipt/result bytes |
| `AcceptCommandResult` | `resultDiscriminator:ResultDiscriminator` from enum `Accepted`, `Rejected`, or `PreparationAbandoned`, `resultBytesBase64:CanonicalBase64`, `resultByteLength:U64`, `resultSha256:Sha256`, `resultStatus:ResultStatus` matching discriminator, `receiverAttestationBase64:CanonicalBase64 or null`, `receiverAttestationSha256:Sha256 or null`, `resultReceipt:StoreAppendReceipt`; ≤1 MiB each, attestation non-null only Accepted, T3 receipt iff Accepted and matching audit receipt otherwise |
| `ProviderIngressResult` | `ingressOrdinal:PositiveU64`, `providerRequestIdentitySha256:Sha256`, `matcherOutcome:MatcherOutcome`, `auditReceipt:StoreAppendReceipt`, `episodeReceipt:StoreAppendReceipt or null`; episode receipt non-null only Matched and equals Held/result episode receipt |
| `BeginDeliverySuccess` | `deliveryStartedReceipt:StoreAppendReceipt`, `watermarkId:Hex32`, `responseScriptBytesBase64:CanonicalBase64`, `responseScriptSha256:Sha256`, `responseScriptByteLength:U64`, `responseStatus:ResponseStatus`, `responseContentType:ResponseContentType`; script ≤4 MiB and receipt strictly prior |
| `CompleteDeliveryResult` | `terminalState:TerminalState` from enum `Delivered` or `DeliveryAmbiguous`, `terminalCause:TerminalCause`, exactly `ResponseFlushed` for Delivered or one of `UpstreamFailedAfterDeliveryStarted`, `ClientLostAfterDeliveryStarted`, `ServiceShutdownAfterDeliveryStarted`, `CrashRecoveredAfterDeliveryStarted`, `AuthorityRevokedAfterDeliveryStarted` exactly for DeliveryAmbiguous, `resultReceipt:StoreAppendReceipt`; state/cause exactly match `postStartCauseEvidence`, and receipt identifies that terminal payload |
| `CloseClientAcknowledged` | `closed:true`; no receipt or state mutation |

Recognized-request failure is exactly `OperationError` with `tag:"OperationError"`, `code:OperationErrorCode` from the six-code enum below, `message:string` equal to that code's fixed ASCII literal (≤32 bytes), `conflictSha256:Sha256 or null`, and `retryable:false`, with all fields present and `additionalProperties:false`. The fixed `(code,message)` pairs are `AuthorityUnavailable/"authority unavailable"`, `FreshnessExpired/"freshness expired"`, `AdmissionMismatch/"admission mismatch"`, `PriorStateConflict/"prior state conflict"`, `NonceConflict/"nonce conflict"`, or `Corruption/"corruption detected"`; conflict digest is non-null only for NonceConflict/Corruption. The allowed error-code matrix is closed: Inspect=`AuthorityUnavailable|FreshnessExpired|AdmissionMismatch|Corruption`; LookupDuplicate=`AuthorityUnavailable|FreshnessExpired|AdmissionMismatch|Corruption`; AcceptControlCommand=all six; ProviderIngress=`AuthorityUnavailable|FreshnessExpired|AdmissionMismatch|PriorStateConflict|Corruption`; BeginDelivery=same five; CompleteDelivery permits those five only before a DeliveryStarted receipt exists and permits no OperationError afterward; CloseClient=`AuthorityUnavailable|Corruption`. Any code outside the operation's set closes the connection as corruption. There is no caller message, stack, path, generic code, or data object. Unknown operation/schema before a recognized parser, malformed length/canonical JSON, duplicate key, zero/gapped/replayed request ID, ancillary data, aggregate-buffer overflow, timeout, or truncated EOF emits no authority response and closes the connection. Per-connection aggregate buffered payload remains 16 MiB plus one 8-byte prefix.

Runner events on the established runner channel use `chaos.aimock-runner-event/v1`, an `additionalProperties:false` closed union with exactly `schemaVersion:"chaos.aimock-runner-event/v1"`, `eventKind:RunnerEventKind` from the nine-literal enum below, `sequence:PositiveU64`, `payloadEncoding:PayloadEncoding` from enum `CanonicalPayload`, `SingleSignerEnvelope`, or `DualSignerEnvelope`, `payloadSchemaVersion:SchemaId`, `payloadTag:Id` equal to the mapped literal, `payloadBytesBase64:CanonicalBase64`, `payloadByteLength:U64`, and `payloadSha256:Sha256`; no field is nullable, sequence begins at 1 with no gaps, each payload is at most 1 MiB, decoded length/digest agree, and bytes are exactly the selected encoding whose inner schema/tag verifies. The exhaustive `(eventKind,encoding,innerSchema,innerTag)` mapping is FreshnessHead/SingleSignerEnvelope/`chaos.aimock-freshness-head/v1`/FreshnessHead; Revocation/DualSignerEnvelope/`chaos.aimock-revocation/v1`/Revocation; VolumeEnrollmentHead/SingleSignerEnvelope/`chaos.aimock-volume-enrollment-head/v1`/VolumeEnrollmentHead; ReceiverSupersession/DualSignerEnvelope/`chaos.aimock-receiver-supersession/v1`/ReceiverSupersession; ClientDeathAttested/CanonicalPayload/`chaos.aimock-client-death-attested/v1`/ClientDeathAttested; ClientReplacementEligibility/SingleSignerEnvelope/`chaos.aimock-client-replacement-eligibility/v1`/ClientReplacementEligibility; GenesisNoPriorEnrollment/DualSignerEnvelope/`chaos.aimock-no-prior-enrollment/v1`/NoPriorEnrollment; ReceiverEnrollment/SingleSignerEnvelope/`chaos.aimock-receiver-enrollment/v1`/ReceiverEnrollment; or ProcessActivation/SingleSignerEnvelope/`chaos.aimock-process-activation/v1`/ProcessActivation. ClientDeathAttested remains CanonicalPayload only because its exact tagged outer payload embeds and verifies `ClientDeathEnvelopeSigned`; replacement carries no embedded signer and therefore must be the mapped standard SingleSignerEnvelope. Each target schema is the exact table in this design; unknown/unsigned/wrong-encoding/mismatch closes the runner session and public admission before Store effect. Membership in this union is a predicate, not a count: a record belongs if it is consumed by the sidecar’s lifecycle machinery, signed by a non-sidecar authority, and delivered over the runner channel. It excludes `StoreReplayHeadReceipt` and `StoreReplayHeadAttestation`, which the sidecar signs with its own receiver key and therefore cannot be delivered to it, and the bootstrap and readiness records, which ride the bootstrap exchange or follow the recovery seal. Section 5.5.3.7 is normative for the lifecycle family’s ENCODING; this union is membership by DELIVERY, and the two sets differ for those reasons alone. Consumption by the lifecycle machinery does not imply driving a phase transition: seven members appear in the lifecycle transition arms, while `ClientDeathAttested` and `ClientReplacementEligibility` are consumed by the episode and command machinery for C12 replacement. The member count is not a count of phase-driving records. Stating the predicate is what turns the next missing member from a walk-blocking discovery into a check: members found by absence are found three times, members found by construction once. The union is bounded by the CHANNEL, not by readiness: it opens once the sidecar owns `receiver.lock` and the runner session is established, and its members are consumed across the whole phase walk rather than after it — `ReceiverSupersession` and `GenesisNoPriorEnrollment` at `Empty`, `VolumeEnrollmentHead` at `ReplayAttested`, `FreshnessHead` at `Activated`/`Fresh`, `ReceiverEnrollment` at `GenesisProof`/`Superseded`, and `ProcessActivation` at `VolumeAcknowledged`. A separate pre-readiness exchange for the genesis arm was considered and refused: genesis and supersession are the two arms of one mutually exclusive decision (section 5.5.5), and splitting one decision across two channels would mint two emission paths for a single fact. The lifecycle stream is open-ended by construction: it has no terminal state, its sequence begins at 1 with no stated end, freshness heads recur for the campaign’s life, and section 5.5.3 bounds it by connection liveness rather than by count. Its bounds are therefore per-event and liveness-scoped; an aggregate frame-count bound would impose termination on an open stream and would be wrong in kind. There is no generic runner event or payload; parser/source admission is blocked by `SUBCONSCIOUS-aimock-runner-transport` until every mapping/order/cap mutation passes.

All action, transaction, episode/provider, lifecycle/recovery, bootstrap/record/event, operation request/response, success/error, and offline-only supplied-key types are mandatory corpus entries. Shipped production encoders emit every production journal/wire type; supplied-key results and normalized projections are explicitly test/offline-only and have compile-time no-conversion boundaries. The corpus mutates every field, cap exact/+1, duplicate key, missing/extra key, wrong tag/schema/kind/operation/payloadEncoding, signer/preimage, request order, receipt/head/dependency/recipe, vector/cardinality, null arm, cause/state pair, digest/bytes, repeated authority/volume/provider identity, empty-head cut, and every crash/order cut. A generated schema-noun sweep visits every field ending `Receipt`, `Preview`, `Bytes`, `Evidence`, or `Vector`, requires an exact type and temporal producer, decodes every declared encoded inner value recursively, and rejects own-current/future append shapes at any depth. A separate exact-field-declaration sweep parses every normative ordered-field table/list and rejects any bare comma/semicolon/slash-group identifier without `fieldName:ExactType`, except the declared in-place component expansions `LifecycleScope`, `LifecycleReceiverIdentity`, `LifecycleVolumeIdentity`, `LifecycleValidity`, `LifecycleHeadVector`, `ActionAuthorityJoin`, `PriorEpisodeCut`, `ResponseScriptIdentity`, `EpisodeFactPrefix`, `CommandArmResponse`, `FourAuthorityDigests`, `AuthenticatedArtifactDigests`, `PreparedCommandArtifacts`, `AuthenticatedControlBytes`, and `CommandCoreV3`; suffixes such as `Sha256`, `Base64`, or `Receipt` never infer a type.

The advisory source candidate `a052d6d09a7dd861f37f67267fa4572004efdd7d` remains unintegrated. Its generated schemas/encoders are evidence only: any guessed open reason string, generic action identity, partial abort handler arm, missing volume join, synthetic receipt, incomplete operation/provider/episode/lifecycle family, or parser behavior beyond these final tables must be deleted or corrected before the source gate. The named gates are `SUBCONSCIOUS-aimock-lifecycle-family`, `SUBCONSCIOUS-aimock-action-transaction-wire`, `SUBCONSCIOUS-aimock-client-replacement-wire`, `SUBCONSCIOUS-aimock-episode-wire`, `SUBCONSCIOUS-aimock-ingress-wire`, `SUBCONSCIOUS-aimock-operation-wire`, `SUBCONSCIOUS-aimock-runner-transport`, `SUBCONSCIOUS-recovery-nested-schema`, and `SUBCONSCIOUS-aimock-corpus-normalization`. No source cutover or listener admission occurs until all pass their exact tables in one shipped corpus. This correction is not gate-final until manual traces separately confirm HandlerEntered causality, T1→recipe-T2→recipe-T3 materialization, lifecycle wrapper decoding, empty-journal seal, and recursive encoded self/future-reference rejection.

#### 5.5.4 Structural local and production separation

The C03 bare-process spike uses a separate loopback-only entry point, API type, binary, record format, path layout, and configuration schema, permanently tagged `local-posix-c03-only`. The planned names are `LocalPosixC03Control`, `chaos-aimock-c03-local`, and `chaos-aimock-c03-local.config/v1`. Local C03 shares only a pure authority-neutral reducer and an unconditional fsync primitive. It has no production command bundles, campaign keys, receiver attestations, native authority sidecar, or receipt-promotion path. The shipped TypeScript `DurableJournal` is not the native Store frame authority unless it is replaced with this exact deterministic v3 encoder and all authority-boundary constraints; its current format injects append-time `at` and returns physical receipts only after fsync, so neither its frames nor caller-fabricated positions are production evidence.

The production API types do not union with, deserialize, convert from, or expose the local direct type. The production binary does not link the local server implementation, and its configuration schema cannot reference or instantiate it. Conversely, the local binary cannot load production campaign keys or emit a production receiver attestation. Build-symbol, binary-surface, schema-negative, configuration mutation, and receipt-type tests enforce the boundary. A scope tag is evidence of the boundary, not the boundary itself, and no local run is promotable to k3s evidence. The production sidecar and the local C03 binary therefore remain distinct trust and mutation surfaces while preserving every existing approved trust root.

#### 5.5.5 Recovery, replacement, and corruption handling

The runner owns the monotonic volume-enrollment ledger at the fixed host-campaign-root path outside every PVC. Its only wire payload/envelope, fields, head vector, signature domain, sequence/prior-digest rules, and nullability are the exact `VolumeEnrollmentHead` table in section 5.5.3.7. The runner fsyncs exact envelope and parent directory before sending it; generation and heads never regress against prior ledger, replay receipt, or host-witness attestation. The runner never opens Store; neither sidecar nor Bun can write this host ledger.

A bare local `NoPriorEnrollment` claim is never genesis authority. The sole proof is the exact dual-signed `NoPriorEnrollment` payload/envelope and nested `StoreMountIdentity`, `HeldReceiverLockProof`, and `EmptyStoreInventoryProof` tables in section 5.5.3.7. It is valid only after the new sidecar owns `receiver.lock`, verifies current `everEnrolled:false`, both signatures, EAD/marker/PVC/generation/provisioning joins, and a complete empty replay through its own FDs. It is mutually exclusive with supersession.

Once enrollment is fsynced, readiness cannot rely on `everEnrolled:false`. Under `receiver.lock`, the sidecar, host witness, runner, and sidecar acknowledgment execute only the exact `StoreReplayHeadReceipt`, `StoreReplayHeadAttestation`, `VolumeEnrollmentHead`, nested head-vector/lock/mount tables, signer preimages, and inseparable order in section 5.5.3.7. The runner receives/verifies bytes only and never accesses Store. Crash replacement first completes supersession, lock acquisition, and full old replay; `ProcessActivation` remains forbidden until replay receipt, attestation, runner `everEnrolled:true` ledger fsync, and authority acknowledgment are all durable.

For replacement, the runner and host witness produce only the exact dual-signed `ReceiverSupersession` payload/envelope and nested old-Bun death, old-sidecar death, and lock-release component tables in section 5.5.3.7. External revocation/death/release precedes the new pre-lock handshake; the fresh challenge is bound, but no Store write is authorized until the new sidecar acquires the lock and verifies full replay. Only that new sidecar may append the supersession record.

A non-genesis startup has exactly this writer and ordering discipline:

1. Externally prove old activation/freshness revocation, old Bun and sidecar death, final old authority/admission heads, and kernel lock release; ambiguity quarantines.
2. The new sidecar passes the inherited-FD gate and performs its fixed pre-lock runner handshake, receiving the new challenge, public bytes, current volume head, and exact signed supersession bytes without writing Store.
3. The new sidecar acquires `receiver.lock`, opens only fixed sidecar-owned FDs, and fully replays old authority and Store.
4. Under that lock, the new sidecar verifies the signed supersession against replay, the external death/revocation/lock-release proofs, current campaign/head/volume generation, and its own challenge, then alone appends and fsyncs `ReceiverSuperseded` in `aimock-authority.v1.jsonl`.
5. Only after that receipt may the same new sidecar append its signed `ReceiverEnrollment`; while holding `receiver.lock` it then produces the signed Store replay/head receipt, obtains the independent host-witness head attestation, lets the runner verify those bytes without Store access and fsync `everEnrolled:true`, persists that volume-head acknowledgment, and only then appends `ProcessActivation`.
6. It completes every recovery action and appends/fsyncs the recovery seal below without reporting readiness. It then appends/fsyncs `chaos.aimock-authority-readiness/v1` referencing the seal's complete observed post-fsync receipt; only after the readiness receipt may it report `AuthorityReady`, bind `authority.sock`, authenticate Bun, and admit the listener.

Genesis follows the same pre-lock handshake, lock, signed no-prior proof, enrollment, sidecar replay receipt plus host-witness attestation, runner volume-head acknowledgment, activation, recovery seal, and readiness order but skips supersession entirely. The dead old writer never writes `ReceiverSuperseded`; the runner and host-witness supply signed bytes and external proof but never write Store; Bun never writes any journal.

Every durable recovery artifact is sidecar-owned and is appended and fsynced through the native deterministic encoder in `aimock-audit.v3.jsonl` under `receiver.lock` before the recovery seal. Each closed durable artifact consists of an `additionalProperties:false` payload that contains no current-frame base/position/digest fields, followed only after fsync by the external Store-observed `StoreAppendReceipt`. Each artifact identity is its complete externally returned `StoreAppendReceipt`; no `observedRecordReceipt` or component of that current receipt is serialized inside the payload whose frame it identifies. Within one recovery attempt after its declared `preRecoveryAuditHead`, recovery permits no unplanned audit interleaving: one current plan is followed by each ordered intent/effect/completion, then exactly four inventories, and only then the authority seal. A crash preserves that audit prefix; a replacement first follows supersession/lock/full replay and its new plan must explicitly reconcile every incomplete historical recovery artifact before any new seal.

`chaos.aimock-recovery-plan/v1` has this complete payload:

```text
schemaVersion: literal "chaos.aimock-recovery-plan/v1"
planId: Hex32
campaignId: Id; pvcUid: Id; volumeHandle: OpaqueId; volumeGeneration: PositiveU64; volumeEnrollmentHeadDigest: Sha256
newReceiverEnrollmentDigest: Sha256; newProcessActivationDigest: Sha256
preRecoveryAuthorityHead: JournalHeadBinding; preRecoveryEpisodesHead: JournalHeadBinding; preRecoveryCommandsHead: JournalHeadBinding; preRecoveryAuditHead: JournalHeadBinding
preRecoveryImmutableBundleInventoryRoot: Sha256; preRecoveryImmutableBundlesInventory: PreRecoveryImmutableBundlesInventoryRootPreimage
preRecoveryIngressBodyInventoryRoot: Sha256; preRecoveryIngressBodiesInventory: PreRecoveryIngressBodiesInventoryRootPreimage
preRecoveryHandlerClosureInventoryRoot: Sha256; preRecoveryHandlerClosuresInventory: PreRecoveryHandlerClosuresInventoryRootPreimage
preRecoveryEpisodeBoundaryInventoryRoot: Sha256; preRecoveryEpisodeBoundariesInventory: PreRecoveryEpisodeBoundariesInventoryRootPreimage
orderedIntents: RecoveryPlanElement[] with minItems:1
```

The plan fields are exactly typed: `planId:Hex32`, `campaignId:Id`, `pvcUid:Id`, `volumeHandle:OpaqueId`, `volumeGeneration:PositiveU64`, `volumeEnrollmentHeadDigest:Sha256`, `newReceiverEnrollmentDigest:Sha256`, `newProcessActivationDigest:Sha256`, each `preRecovery*Head:JournalHeadBinding` with its fixed journal ID and genesis allowed only for a replay-proved empty journal, all four required embedded pre-recovery inventory preimages and their paired `Sha256` roots, and nonempty `orderedIntents:RecoveryPlanElement[]` with `minItems:1`. `planId` is sidecar-generated as exactly 32 random bytes before append. `orderedIntents` is the canonical full repair list and always includes at least one `ReconcileAuthorityPrerequisite` row binding the current enrollment, activation, freshness, admission, and volume authority, even when no operational repair is needed; a zero-row plan is invalid. Every `RecoveryPlanElement` has exactly `schemaVersion:"chaos.aimock-recovery-nested/v1"`, `tag:"RecoveryPlanElement"`, `repairId:Hex32`, `kind` from the closed enum, `targetIdentity` from that kind's target union, `expectedPriorReceipt:StoreAppendReceipt or null`, `plannedDependency:PlannedRepairDependency or null`, `expectedHead:JournalHeadBinding or null`, `observedTargetBytesSha256:Sha256 or null`, and `intendedLegalDisposition` from that kind's disposition union. For an ordinary journal repair's receipt-bearing precondition, exactly one of `expectedPriorReceipt:StoreAppendReceipt` or `plannedDependency:PlannedRepairDependency` is non-null: the former is complete and already observed before the plan, while the latter names one earlier producer repair in the same plan. They are never both non-null or both null. A same-audit-journal effect is the sole journal exception: both are null, `expectedHead` is null, and its exact kind-specific target/operation contains `EffectAuditAppendRecipe`, because the effect's predecessor is the current intent receipt that cannot exist in the plan. Filesystem and external verify-only rows consume no journal receipt and require both fields null. `expectedHead` is the exact already-observed pre-effect journal head, or null for a dependent append until intent resolution; `observedTargetBytesSha256` hashes only already-observed target bytes and is null for every planned append; inapplicable expected fields remain present as JSON `null`. `repairId` is unique within the plan and the array order is execution order. The closed `kind` enum is `ReconcileOrphanTemporary`, `RetainUnreferencedT0`, `CompletePreparedT1`, `AbandonPreparedCommand`, `RepairCommandCommittedT2`, `RepairAttestationStoredT3`, `TerminalizePreDeliveryEpisode`, `TerminalizeAuthorizedAbortCrash`, `TerminalizeDeliveryAmbiguous`, `CloseHandlerAttempt`, `AppendEpisodeBoundary`, `ReconcileIngressBody`, `ReconcileIngressAuditReference`, `ReconcileRejectedNonceBurn`, `ReconcileAbandonedNonceReservation`, `ReconcileIncompleteRecoveryArtifact`, or `ReconcileAuthorityPrerequisite`. `targetIdentity` and `intendedLegalDisposition` use the kind-specific closed unions and bind every path-free journal/content identity needed to make one legal decision. The plan contains no `planDigest`, own receipt, completion, or effect field. Its external Store-observed `recoveryPlanReceipt` is the sole plan identity used by later artifacts and the seal.

The two pre-recovery inventory rows are part of the complete generated semantic domain registry above. Code obtains both domain and framing by registry identifier; no validator or builder carries an independent domain string.

| Registry identifier | Exact domain and framing |
| --- | --- |
| `preRecoveryInventoryVector` | `cortexkit-chaos-aimock-pre-recovery-inventory-vector/v1` followed by `0x00`, `U64BE(len(C(sorted item vector)))`, and `C(sorted item vector)` |
| `preRecoveryInventoryRoot` | `cortexkit-chaos-aimock-pre-recovery-inventory-root/v1` followed by `0x00`, `U64BE(len(C(preimage)))`, and `C(preimage)` |

`PreRecoveryInventoryRootPreimage` is the closed union of `PreRecoveryImmutableBundlesInventoryRootPreimage`, `PreRecoveryIngressBodiesInventoryRootPreimage`, `PreRecoveryHandlerClosuresInventoryRootPreimage`, and `PreRecoveryEpisodeBoundariesInventoryRootPreimage`. Every arm has `schemaVersion:"chaos.aimock-recovery-nested/v1"`, its exact arm tag, `category` fixed respectively to `ImmutableBundles`, `IngressBodies`, `HandlerClosures`, or `EpisodeBoundaries`, `newReceiverEnrollmentDigest:Sha256`, `newProcessActivationDigest:Sha256`, `volumeGeneration:PositiveU64`, `volumeEnrollmentHeadDigest:Sha256`, `preRecoveryHeads`, its category-specific `items`, `itemCount:U64`, and `vectorDigest:Sha256`. `preRecoveryHeads` is an array of exactly four `JournalHeadBinding` values in authority, episodes, commands, audit order. Every value byte-equals the corresponding plan head, and every scope field byte-equals the plan field. A wrong role, wrong order, substituted category, or cross-category arm rejects before root acceptance.

The `ImmutableBundles` and `IngressBodies` arms additionally require `directoryIdentity:ObservedDirectoryIdentity` from the applicable fixed preopened dirfd and `items:PreRecoveryPhysicalInventoryItem[]`. `PreRecoveryPhysicalInventoryItem` has exactly `schemaVersion`, `tag:"PreRecoveryPhysicalInventoryItem"`, `relPath:CanonicalBytes`, `directoryEntryIdentity:DirectoryEntryIdentity`, and `contentIdentity:ContentIdentity`. Decoded `relPath` bytes must byte-equal, without normalization or re-encoding, the UTF-8 bytes of `directoryEntryIdentity.entryName`. The name remains one relative component under the existing command-bundle or ingress-body grammar: no absolute path, slash, backslash, NUL, control byte, `.`, `..`, or normalization alias. The nested directory identity equals the category identity; `fileIdentity` is non-null with the fixed category role; and both content identities equal the same-descriptor current file identity. Builders sort by decoded `relPath` bytes and reject a duplicate rather than deduplicating.

The `HandlerClosures` and `EpisodeBoundaries` arms require `items:PreRecoveryJournalInventoryItem[]`. `PreRecoveryJournalInventoryItem` has exactly `schemaVersion`, `tag:"PreRecoveryJournalInventoryItem"`, `position:PositiveU64`, `receiptDigest:Sha256`, and `payloadDigest:Sha256`. Its builder accepts retained descriptor replay plus selected positions, reads the complete receipt at each sequence, verifies the exact framed and payload bytes against `frameDigest` and `payloadSha256`, then copies only sequence/frame/payload digests. It accepts no caller-supplied item and nests no full Store position or receipt. Handler-closure positions select the retained audit replay; episode-boundary positions select the retained episodes replay. Items sort by `U64BE(position)` and duplicate positions reject.

Every stored vector is already in its exact identity order; an unsorted hand-built preimage rejects even if its digest is recomputed. `itemCount` equals vector length. Empty vectors are legal and embedded; category and exact arm tag keep every empty root distinct from every other category and from an absent field. `vectorDigest` recomputes through `preRecoveryInventoryVector`; each top-level root recomputes through `preRecoveryInventoryRoot` over the complete embedded preimage. The four plan pairs are fixed by prefix. The standalone parity root-preimage validator independently enforces each arm's exact field set and semantic joins, including direct extra-field rejection. The production RecoveryPlan parser remains authoritative and first rejects inserted receipt/future fields through the closed schema before applying the same semantic checks. A stale item count, vector digest, root, scope/head field, swapped pair, inserted current/future receipt field, or changed preimage rejects.

`MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES` is the one generated cap and is exactly `262144` bytes (256 KiB). It applies to the sum of the four `C(preimage)` byte lengths, never to one category and never as a truncation budget. The strict parser computes and reports all four category lengths and their total in the typed over-cap error before a plan can be appended. Exact boundary accepts and boundary plus one rejects. The independent `chaos.aimock-recovery-plan/v1` lifecycle frame maximum remains 1 MiB. The reviewed serializer-backed corpus measured 15,549 bytes for 8 immutable-bundle items (maximum item 1,664), 15,546 for 8 ingress-body items (maximum 1,664), 4,103 for 8 handler-closure items (maximum 272), and 3,834 for 7 episode-boundary items (maximum 272), totaling 39,032 bytes. The selected cap provides 223,112 bytes of headroom (6.72 times the measured total), accommodates roughly 130 observed-size physical items or 500 observed-size journal items, and reserves at least 786,432 bytes of the existing lifecycle limit for repair rows and plan structure.

`MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES` is the second generated inventory bound and is exactly `134217728` bytes (128 MiB). It limits the checked sum of raw immutable-command-bundle and ingress-body content examined while building both physical preimages; it is independent of the 256 KiB canonical-metadata cap. The existing 10 MiB command-bundle and 4 MiB ingress-body per-file caps remain mandatory. Before reading each file, the builder obtains the stable same-descriptor size and checks `bytesScanned + fileSize` without overflow; a sum above the aggregate cap refuses without reading that file. Exact aggregate boundary accepts and boundary plus one refuses. Hashing uses a fixed streaming buffer and never allocates the aggregate, accumulates file bytes, truncates, or substitutes a per-category cap. The typed aggregate error reports bytes already scanned, the offending file size, and both per-category scanned totals. The reviewed corpus's physical content table is command bundles: 8 files, 920 total bytes, 115 maximum; ingress bodies: 8 files, 888 total bytes, 111 maximum; combined: 16 files and 1,808 bytes. The tiny fixture is not the sole sizing basis: 128 MiB also accommodates sixteen reviewed 6 MiB response-bearing bundles plus ingress/headroom while finite startup I/O remains bounded. There is no normative scan deadline. Blocked synchronous storage I/O is owned by the host watchdog/quarantine path; an optional monotonic between-files diagnostic is non-authoritative and can neither accept nor refuse recovery.

The normalized corpus stores these preimages only after replacing production identities and heads with `chaos.test-only.*` normalized arms, so normalized preimages cannot enter the production parser. The corpus also retains a serializer-observed historical plan locator and exact historical plan bytes; a separate hypothetical current physical-state mutation does not change the historical embedded bytes or roots. This is schema/corpus durability evidence only and claims no recovery effect execution.

`chaos.aimock-repair-intent/v1` has exactly `schemaVersion:"chaos.aimock-repair-intent/v1"`, `planId:Hex32`, `recoveryPlanReceipt:StoreAppendReceipt`, `repairId:Hex32`, closed `kind`, kind-specific `targetIdentity`, `expectedPriorReceipt:StoreAppendReceipt or null`, `plannedDependency:PlannedRepairDependency or null`, `resolvedDependency:ResolvedRepairDependency or null`, `expectedHead:JournalHeadBinding or null`, `observedTargetBytesSha256:Sha256 or null`, kind-specific `intendedLegalDisposition`, and kind-specific closed `operationParameters`; it contains no receipt for its own append. Every planned identity, precondition, dependency, and disposition field equals the indexed plan element. `resolvedDependency` is null when `plannedDependency` is null; otherwise it is the unique `ResolvedRepairDependency` derived only after the producer completion is durable and its actual receipt equals the producer completion's externally observed effect receipt. That resolved object is the sole legal intent-time expansion beyond canonical plan values. `operationParameters` may copy it but grants no new target, disposition, name, bytes, or authority. The private executor appends and fsyncs this audit frame from compiler-owned bytes before the filesystem or journal effect; a second intent for the same `(planId,repairId)` is corruption rather than a retry. Before row 1 the live audit head equals the current recovery-plan receipt; before row N>1 it equals the prior row's completion receipt. These intent-frame predecessors are compiler-internal sequencing facts, not plan-carried recipes.

`chaos.aimock-repair-completion/v1` has exactly `schemaVersion:"chaos.aimock-repair-completion/v1"`, `planId:Hex32`, `recoveryPlanReceipt:StoreAppendReceipt`, `repairId:Hex32`, `repairIntentReceipt:StoreAppendReceipt`, and `result` from the exact `Applied or NoOp` union; it contains no receipt for its own append. `result` is a closed union. `Applied` requires the exact complete prior effect `resultingReceipt`, `resultingDisposition`, and canonical required-fsync receipt vector; a same-audit journal effect's resulting receipt additionally carries the full materialized `JournalAppendExpectation`, which must reconstruct byte-identically from the plan recipe plus `repairIntentReceipt`; `NoOp` requires the exact observed prior target receipt/digest/head, intended disposition, and a closed proof reason `AlreadyAtExactDisposition` or `ContentAddressedTargetAlreadyDurable`. The sidecar appends and fsyncs completion only after every journal/file/directory fsync required by the intent has succeeded. A completion without its exact intent, before an effect fsync, with a mismatched disposition, or with an unplanned repair ID is corruption.

##### 5.5.5.0 Private replay-to-recovery compiler

A replacement sidecar never resumes a prior receiver-bound recovery plan. After `receiver.lock` acquisition, exact four-journal replay, supersession and new enrollment, Store/volume acknowledgement, process activation, and current freshness, `AuthorityLifecycleAdapter` invokes a private no-argument compiler. No runner, Bun, transport, listener, or caller supplies plan bytes, rows, labels, target bytes, dispositions, dependencies, operations, or intent bytes. The former caller-shaped `begin_recovery(plan)` and any old-plan replay/resume helper are forbidden.

The compiler holds the live lock and fixed preopened descriptors. It captures the exact four journal heads, the two fixed-directory snapshots, the two retained journal-item vectors, and all four embedded inventory preimages and roots once after the new lifecycle/freshness cut and before any recovery mutation. Classification is read-only. Every descriptor identity/metadata tuple is rechecked immediately before plan append; mutation, path reopening, symlink, missing/unreadable data, or metadata drift rejects. The recovery-plan append is the first recovery mutation after capture.

The compiler produces private non-Clone `CompiledRecoveryPlan` containing canonical bytes, the strict parsed plan, ordered classifications, and deterministic intent/effect derivation state. `RecoveryExecution::append_plan` consumes it and returns `AppendedCompiledRecoveryPlan`, which adds only the exact fsynced current plan receipt. Production intent generation is internal. It may inject only an actual durable planned producer receipt, the exact current plan receipt for `ReconcileIncompleteRecoveryArtifactOperation`, or an effect expectation materialized after the exact current intent fsync. None appears in the plan or planned reconciliation payload.

Every retained unsealed historical plan is nonempty and is loaded from its complete historical plan `StoreAppendReceipt` locator; its four embedded pre-recovery inventory preimages are immutable historical evidence and are never replaced by or reconstructed from a current directory snapshot. It is classified by exact physical audit/store frontier into `PlanOnly`, `IntentWithoutEffect`, `EffectWithoutCompletion`, `CompletionWithoutInventories`, or `InventoriesWithoutSeal`. Valid prior reconciliation effects mark their older target reconciled and are never duplicated; if their own plan is incomplete, that newer repair frontier is classified instead. Recursive historical locators strictly decrease. Unknown, truncated, duplicate, contradictory, ambiguous, or unenumerated records reject before new plan append.

Historical node identity is `(historicalPlanReceipt.fileIdentity, historicalPlanReceipt.sequence, historicalPlanReceipt.startOffset, historicalPlanReceipt.frameDigest, repairIndex)`. Build a DAG from historical repair order/dependencies, nested-locator edges, producer/consumer edges, and exact same-plan causal predecessors. Kahn selection chooses the minimum eligible node by `(locator.sequence numeric, locator.startOffset numeric, locator.frameDigest bytes, historicalPlanReceipt.sequence numeric, repairIndex numeric, recovery-kind generated-registry ordinal, targetCanonicalSha256 bytes)`. The kind ordinal is the index in the normative closed 17-kind list and generated registry; executable parity makes it identical across conforming builds/versions. Duplicate comparator identity or cycle is corruption. Random plan/repair IDs are generated only after this semantic order is fixed and never participate in selection.

All historical reconciliation rows precede ordinary current-state repairs. The current-state planner then incorporates durable effects without repeating them and rebuilds dependencies only inside the new plan. Old `PlanOnly`/proven `IntentWithoutEffect` repairs are freshly planned only if still needed; old durable effects/completions are incorporated; old inventories cannot satisfy new-plan inventories. Historical T1/T2 receipts may support historical-mode downstream rows, but no planned dependency references an old plan.

Intent-frame and effect-frame audit appends have separate causal rules. Before row 1 intent, the live audit head equals the current plan receipt; before row N>1 intent, it equals the prior row completion receipt. These are private executor sequencing facts. A same-audit effect uses only `EffectAuditAppendRecipe`; after its own current intent fsync, the executor validates the single-arm current-row identity and materializes the full expectation from that actual intent receipt. Bridge vectors prove each private intent expectation and each effect materialization byte-equal to its post-hoc full expectation. A plan carrying a full same-audit effect expectation, a recipe carrying any receipt/head/preview, or any non-current-row predecessor rejects.

A crash before plan append leaves no recovery mutation and requires no compiler checkpoint. A crash afterward makes that nonempty plan historical evidence for the next new receiver; no successor resumes it. Conformance is A→B→C: for every generated kind and each A durable cut, B compiles a new reconciliation/current-state plan; for every durable cut of B's reconciliation row and every ordinary current-state repair row, C replays and compiles again. C must not duplicate A/B effects, must reject same/later nested locators, and must reach readiness after executing only C's plan. The matrix includes a crash between B intent fsync and effect materialization, proving `IntentWithoutEffect` with the exact closed absence arm.

##### 5.5.5.1 Exact recovery nested wire schemas

This subsection is normative and closes every nested recovery shape. It supersedes the vague nested unions and does not adopt the inspection-only TypeScript recovery types: path strings, `Record<string, unknown>`, `RenameOrQuarantine`, recursive or arbitrary `NestedRepairTarget`, generic evidence objects, generic file roles, default union arms, and recovery-time signing are forbidden. Every object defined here has `additionalProperties:false`; every field is required and no field may be omitted. JSON `null` is legal only where a table explicitly includes it. Every newly defined nested object has `schemaVersion:"chaos.aimock-recovery-nested/v1"` and the exact `tag` literal shown below. Each repair target, disposition, and operation object also has `kind` equal to its plan-element kind. An unknown version/tag/kind, extra key, duplicate key, noncanonical encoding, failed cross-join, or unenumerated state is corruption: perform no effect, append no completion or seal, retain the evidence, keep readiness and both listeners closed, and quarantine only through an enumerated disposition.

The plan's receipt/dependency/head/bytes preconditions are exact projections, not generic options. `expectedPriorReceipt`/`plannedDependency` select the actual stage prerequisite consumed by the repair payload; for ordinary journal repairs that is also the append predecessor, while `CompletePreparedT1` deliberately uses the observed cross-journal P0 receipt. A consumer row instead uses one `plannedDependency` and a null expected receipt. Its `expectedHead` equals the append expectation's exact prior head, whether derived from an observed receipt or the exact genesis head; a dependent append leaves its prior head and observed-target digest null until intent resolution. A verify-only existing journal artifact uses its complete observed receipt, exact head projection, and payload digest. A filesystem row has null receipt/dependency/head and uses the present source file's complete observed content digest; an absent or unreadable source cannot be planned as a permissive repair. An external signed prerequisite has null receipt/head and uses `artifactSha256`. A same-audit effect has null generic receipt/dependency/head fields and a non-null `EffectAuditAppendRecipe`; its target still binds every historical/source receipt, head, and payload digest required by that kind. Any other null combination or disagreement is corruption.

The scalar vocabulary is exact:

| Name | JSON type and canonical validation | Null rule |
| --- | --- | --- |
| `Sha256` | string matching `^[0-9a-f]{64}$`; SHA-256 of the bytes named by the field | never |
| `Hex32` | string matching `^[0-9a-f]{64}$`; exactly 32 bytes, used for nonce/plan/repair/preparation/native-operation IDs | never |
| `U64` / `PositiveU64` | string equal to `"0"` or matching `^[1-9][0-9]*$`, numeric value at most `2^64-1`; `PositiveU64` additionally excludes `"0"` | never |
| `PositiveInteger` | JSON integer from 1 through `9007199254740991` | never |
| `Attempt` | JSON integer enum `1` or `2` | never |
| `Id` | NFC JSON string, 1-256 UTF-8 bytes, matching `^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$` | never |
| `SchemaId` | JSON string equal to the schema literal required by its enclosing table row | never |
| `CanonicalBase64` | RFC 4648 standard-alphabet padded base64, no whitespace; decoding then encoding is byte-identical | never |
| `Operation` | JSON string enum `ArmLatch`, `ReleaseLatch`, or `AbortLatch` | never |
| `JournalId` | JSON string enum `aimock-authority.v1.jsonl`, `aimock-episodes.v3.jsonl`, `aimock-commands.v3.jsonl`, or `aimock-audit.v3.jsonl` | never |
| `EpisodeState` | JSON string enum `Armed`, `Held`, `ReleaseAuthorized`, `AbortAuthorized`, or `DeliveryStarted` where a nonterminal recovery cut is required | never |
| `TerminalState` | JSON string enum `Delivered`, `Aborted`, `Abandoned`, or `DeliveryAmbiguous` | never |
| `TerminalCause` | JSON string from the exact state/cause matrix in section 5.5.1, including `CrashRecoveredBeforeAbortTerminal` only with `Abandoned` | never |
| `ResponseStatus` | JSON integer from 100 through 599 | never |
| `ResponseContentType` | lowercase ASCII MIME type without parameters, 1-127 bytes, matching `^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$` | never |

`DirectoryRole` is the JSON string enum `CommandBundleDirectory`, `IngressBodyDirectory`, or `QuarantineDirectory`. `FileRole` is the JSON string enum `CommandBundleTemporary`, `ImmutableCommandBundleT0`, `ImmutableIngressBody`, or `QuarantineArtifact`; no opaque role string is legal. An `EntryName` is one UTF-8 directory-entry component: 1-255 bytes, NFC, and containing no slash, backslash, NUL, control byte, or platform separator; `.` and `..` are rejected. Its role fixes its complete grammar: command bundles are `<Sha256>.json`, ingress bodies are `<PositiveU64>-<Sha256>.bin`, quarantine artifacts are `<Sha256-sourceIdentity>-<Hex32-repairId>-<Sha256-content>.quarantine`, with source identity defined in section 5.5.3.6, and temporary names are exactly `.cortexkit-tmp-<Hex32>`. The sidecar derives each content destination from the canonical digest (and the authenticated ingress ordinal for ingress); the caller supplies no directory role or entry name.

The reusable closed objects are:

| Tag / type | Exact fields and JSON types | Validation and null rules |
| --- | --- | --- |
| `CanonicalBytes` | `schemaVersion`, `tag:"CanonicalBytes"`, `bytesBase64:CanonicalBase64`, `byteLength:U64`, `sha256:Sha256` | decoded length and digest must equal both fields; null forbidden; the enclosing schema supplies the byte cap and whether canonical JSON is required |
| `StoreFileIdentity` | `device:U64`, `inode:U64` | existing untagged native Store identity with `additionalProperties:false`; exact `fstat(2)` tuple; null forbidden |
| `FileMetadata` | `schemaVersion`, `tag:"FileMetadata"`, `device:U64`, `inode:U64`, `size:U64`, `mtimeNs:U64`, `ctimeNs:U64`, `nlink:U64`, `blocks:U64`, `mode:U64`, `allocationUnit:U64` | exact native `fstatat(2)` values plus positive descriptor-filesystem allocation unit from `fstatvfs`; `mode&S_IFMT` must be `S_IFREG`, permission bits exactly `0640`, and setuid/setgid/sticky/unknown special bits zero; published content/journal `nlink=1`, temporary `nlink=1` except the proved no-replace link cut permits exactly 2 before source unlink; no symlink/device/socket/FIFO; with its positive `allocationUnit=A` (a multiple of 512), empty files require zero blocks and nonempty nonsparse files require `size <= blocks*512 < size+A` |
| `ObservedDirectoryIdentity` | `schemaVersion`, `tag:"ObservedDirectoryIdentity"`, `directoryRole:DirectoryRole`, `device:U64`, `inode:U64`, `size:U64`, `mtimeNs:U64`, `ctimeNs:U64`, `nlink:U64`, `blocks:U64`, `mode:U64`, `allocationUnit:U64` | obtained from `fstat`/`fstatvfs` on the enrolled preopened dirfd; `mode&S_IFMT=S_IFDIR`, permission bits exactly `0750`, setuid/setgid/sticky/unknown special bits zero; actual size/nlink/blocks are verified pre/post but are not portable; no path or null |
| `ContentIdentity` | `schemaVersion`, `tag:"ContentIdentity"`, `contentSha256:Sha256`, `byteLength:U64` | digest and length of exact bytes; no null |
| `ObservedFileIdentity` | `schemaVersion`, `tag:"ObservedFileIdentity"`, `fileRole:FileRole`, `metadata:FileMetadata`, `contentIdentity:ContentIdentity` | same-descriptor complete-file reread must prove content and metadata; no null |
| `DirectoryEntryIdentity` | `schemaVersion`, `tag:"DirectoryEntryIdentity"`, `directoryIdentity:ObservedDirectoryIdentity`, `entryName:EntryName`, `fileIdentity:ObservedFileIdentity or null` | `fileIdentity:null` means absence proved by `fstatat(...,AT_SYMLINK_NOFOLLOW)` under that exact dirfd; otherwise its role/name/content grammar and observed `device/inode` must match |
| `ContentDestinationIdentity` | `schemaVersion`, `tag:"ContentDestinationIdentity"`, `directoryRole:DirectoryRole`, `entry:DirectoryEntryIdentity`, `intendedFileRole:FileRole`, `contentIdentity:ContentIdentity` | `entry.directoryIdentity.directoryRole` and role-derived name must match; `entry.fileIdentity` is the exact current destination or null |
| `ResponseScriptIdentity` | `schemaVersion`, `tag:"ResponseScriptIdentity"`, `responseScriptSha256:Sha256`, `responseScriptByteLength:U64`, `responseContentType:ResponseContentType`, `responseStatus:ResponseStatus` | all four fields are recomputed from the accepted Arm T0 bytes; no null |
| `StoreAppendPreview` | `schemaVersion`, `tag:"StoreAppendPreview"`, `journalId:JournalId`, `fileIdentity:StoreFileIdentity`, `sequence:PositiveU64`, `startOffset:U64`, `endOffset:U64`, `framedLength:U64`, `previousHeadDigest:Sha256`, `payloadSha256:Sha256`, `frameDigest:Sha256`, `headDigest:Sha256` | runtime-ephemeral deterministic preview only; `end-start=framedLength`; cannot satisfy a receipt slot and is never serialized into a production/recovery journal payload or pre-append plan |
| `JournalHeadBinding` | `schemaVersion`, `tag:"JournalHeadBinding"`, `journalId:JournalId`, `fileIdentity:StoreFileIdentity`, `sequence:U64`, `endOffset:U64`, `headDigest:Sha256` | non-genesis equals the exact projection of the accompanying prior receipt; genesis is only sequence/end `"0"` and zero digest on a proved empty journal |
| `JournalAppendExpectation` | `schemaVersion`, `tag:"JournalAppendExpectation"`, `journalId:JournalId`, `payloadSchemaVersion:SchemaId`, `payloadBytes:CanonicalBytes`, `priorReceipt:StoreAppendReceipt or null`, `genesisJournal:boolean`, `priorHead:JournalHeadBinding` | observed mode requires non-null receipt and genesis false; genesis mode requires null receipt and the proved sequence/offset-zero/all-zero-digest head; a dependent append uses `DependentJournalAppendExpectation`, never a preview here; append receipt/framing is computed only after intent/effect and remains external |
| `CurrentRepairIntentPredecessor` | `schemaVersion`, `tag:"CurrentRepairIntent"`, `planId:Hex32`, `repairId:Hex32`, `kind:RecoveryKind` | deliberately single-arm and byte-equal to the containing plan/row; no other predecessor tag is legal |
| `EffectAuditAppendRecipe` | `schemaVersion`, `tag:"EffectAuditAppendRecipe"`, `journalId:"aimock-audit.v3.jsonl"`, `payloadSchemaVersion:SchemaId`, `payloadBytes:CanonicalBytes`, `predecessorSource:CurrentRepairIntentPredecessor` | fixed same-audit effect bytes/schema only; contains no receipt, head, preview, position, frame/head digest, or materialized expectation. After current intent fsync, the private executor injects that exact receipt/head and proves the resulting full expectation; any other predecessor identity rejects |
| `PlannedRepairDependency` | `schemaVersion`, `tag:"PlannedRepairDependency"`, `producerRepairId:Hex32`, `producerKind` (closed 17-kind enum), `producerDispositionTag` (one exact disposition tag from the 17-row table), `consumerJournalId:JournalId` | nested only in its consumer plan row; producer is earlier in the same plan and its disposition matches that producer target; no preview/digest/head/position/actual receipt |
| `ResolvedRepairDependency` | all `PlannedRepairDependency` fields with `tag:"ResolvedRepairDependency"`, plus `actualProducerReceipt:StoreAppendReceipt` | all common fields canonical-equal the planned dependency; actual receipt is complete, strictly prior to the consumer intent, and equals the producer's externally observed Applied-effect receipt |
| `DependentPayloadRecipe` | `schemaVersion`, `tag:"DependentPayloadRecipe"`, `wrapperKind` enum `CommandCommittedT2` or `AttestationStoredT3`, `payloadSchemaVersion:SchemaId`, `preparedIdentitySha256:Sha256`, `preparationReceipt:StoreAppendReceipt`, `commandRecordBytes:CanonicalBytes`, `receiverAttestationBytes:CanonicalBytes`, `resultBytes:CanonicalBytes`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `responseScriptIdentity:ResponseScriptIdentity`, `authorityCut:AuthorityCutIdentity`, `receiptSlot:PlannedRepairDependency`, `transitiveProjection` enum `None` or `CommittedT1ReceiptFromProducerPayload` | contains no wrapper/payload bytes and no receipt/preview-shaped value for the receipt slot; T2 uses `None` and T1 dependency, T3 uses validation-only transitive projection and T2 dependency; `transitiveProjection` never contributes an additional T3 field; all fixed bytes/identities are canonical-equal to `PreparedCommandRecoveryIdentity` |
| `DependentJournalAppendExpectation` | `schemaVersion`, `tag:"DependentJournalAppendExpectation"`, `journalId:JournalId`, `payloadSchemaVersion:SchemaId`, `recipe:DependentPayloadRecipe`, `appendPriorReceipt:StoreAppendReceipt or null`, `appendPriorDependency:PlannedRepairDependency or null`, `priorHead:JournalHeadBinding or null` | no payload bytes, future digest, preview, head, position, or receipt-shaped slot; observed prior requires non-null head, dependency requires null head; exactly one append-prior source; T2 uses observed P0 append prior, T3 uses its T2 dependency |
| `ResolvedJournalAppendExpectation` | `schemaVersion`, `tag:"ResolvedJournalAppendExpectation"`, `journalId:JournalId`, `payloadSchemaVersion:SchemaId`, `payloadBytes:CanonicalBytes`, `resolvedDependency:ResolvedRepairDependency`, `priorReceipt:StoreAppendReceipt`, `priorHead:JournalHeadBinding` | intent-only after producer Applied completion; T2 intent inserts only the actual T1 receipt into CommandCommitted; T3 intent inserts only the actual T2 receipt into AttestationStored. For T3, `transitiveProjection` parses the verified T2 payload only to validate its nested actual T1 receipt against the resolved chain and never adds a separate T1 field. The materialized wrapper then appends from the observed prior head |

The P0-only cross-journal trace uses both identities without conflation: the T2 plan element has `plannedDependency=T1`, `expectedPriorReceipt:null`, and `receiptSlot=T1` for the payload’s actual committed-T1 field, while its `DependentJournalAppendExpectation.appendPriorReceipt=P0` and `priorHead` is the commands-journal projection of that P0 receipt. Resolution inserts the actual episodes-journal T1 receipt into T2 but appends T2 after P0 on the commands journal. T3 has `plannedDependency=T2`; its actual commands-journal T2 receipt is both the payload receipt slot and the same-journal append predecessor. A cross-journal producer receipt can never substitute for the destination journal’s append predecessor.
| `BoundSignedArtifact` | `schemaVersion`, `tag:"BoundSignedArtifact"`, `artifactKind` (enum `ReceiverEnrollment`, `ProcessActivation`, `FreshnessHead`, or `ActivationRevocation`), `artifactSchemaVersion:SchemaId`, `exactBytes:CanonicalBytes`, `artifactSha256:Sha256`, `storeReceipt:StoreAppendReceipt` | schema is respectively the already-defined enrollment, activation, freshness-head, or revocation schema; digest equals exact bytes and complete strictly-prior receipt carries them |
| `VerifiedEadAdmissionBinding` | `schemaVersion`, `tag:"VerifiedEadAdmissionBinding"`, `campaignId:Id`, `eadDecision:OpaqueNativeEvidence` fixed to ExecutorAdmissionVerifier/EadDecision, `eadDecisionSha256:Sha256`, `admissionHeadSha256:Sha256`, `durableHeadSha256:Sha256`, `executorEpochAdmissionSha256:Sha256`, `verifiedNativeEvidence:OpaqueNativeEvidence` fixed to ExecutorAdmissionVerifier/EadNativeEvidence, `verifiedNativeEvidenceSha256:Sha256` | both repeated digests equal opaque evidence digests and all heads equal the verified native decision; no invented wire schema or generic position object |
| `BoundReceiverSupersessionComponent` | `schemaVersion`, `tag:"BoundReceiverSupersessionComponent"`, `supersessionBytes:CanonicalBytes`, `supersessionSha256:Sha256`, `supersessionReceipt:StoreAppendReceipt`, `componentSelector` enum `OldSidecarDeath`, `OldBunDeath`, or `ReceiverLockRelease`, `componentSha256:Sha256` | bytes are exact `chaos.aimock-receiver-supersession/v1`; receipt is complete/strictly prior; component digest is `H(C(exact selected nested component))`; selector is closed |
| `AuthorityCutIdentity` | `schemaVersion`, `tag:"AuthorityCutIdentity"`, `receiverEnrollment:BoundSignedArtifact`, `processActivation:BoundSignedArtifact`, `freshnessHead:BoundSignedArtifact`, `admission:VerifiedEadAdmissionBinding` | artifact kinds/schema versions match fields and all values join one receiver incarnation/activation and current unexpired cut |
| `OldWriterEvidence` | `schemaVersion`, `tag:"OldWriterEvidence"`, `processActivation:BoundSignedArtifact`, `activationRevocation:BoundSignedArtifact`, `oldSidecarDeath:BoundReceiverSupersessionComponent`, `oldBunDeath:BoundReceiverSupersessionComponent`, `receiverLockRelease:BoundReceiverSupersessionComponent` | all fields join the old activation; all three components use one byte-identical supersession object/receipt and their distinct exact selectors |
| `AbortHandlerPlanIdentity` | exact `NoHandlerArmedPlan` or `ExactHandlerAttemptPlan` from section 5.5.2 | pre-append only; no AbortAuthorized preview/receipt; materializes only after actual fsynced receipt |
| `AbortHandlerIdentity` | exact `NoHandlerArmed` or `ExactHandlerAttempt` object from section 5.5.2 | no generic/partial arm; complete AbortAuthorized receipt and all Arm/authority/handler nullability joins required |
| `HandlerAttemptPlanIdentity` | exact closed plan identity from section 5.5.3.9 | provider digest and Matched receipt/digest are non-null; no HandlerEntered receipt/preview/digest |
| `HandlerAttemptIdentity` | `schemaVersion`, `tag:"HandlerAttemptIdentity"`, `planIdentity:HandlerAttemptPlanIdentity`, `handlerEnteredReceipt:StoreAppendReceipt`, `handlerEnteredPayloadSha256:Sha256` | materialized only after HandlerEntered fsync; receipt is complete/strictly prior and its payload digest equals the field; vectors sort by plan attempt and contain no duplicate attempt/identity |
| `ReferenceReceiptVector` | `schemaVersion`, `tag:"ReferenceReceiptVector"`, `items:StoreAppendReceipt[]` | complete prior receipts sorted by `(journalId UTF-8, sequence numeric, frameDigest bytes)`, no duplicate receipt; empty is legal only when the target explicitly represents the missing direction |

Planned dependencies are one-to-one with resolved dependencies. `orderedIntents` is a stable topological order: each producer index is lower than its sole consumer dependency, producer repair IDs are unique, and forward references, self-dependencies, cycles, duplicate dependency edges, or a producer kind/disposition mismatch is corruption. A dependency's `consumerJournalId` equals the consumer dependent append expectation; the recipe stores fixed historical inputs only and materializes payload bytes after resolution. Resolution occurs only after the producer's Applied completion and Store append receipt are both durable; a NoOp producer cannot satisfy an append dependency. No future receipt, preview, digest, head, position, receipt shape, or dependent wrapper bytes occur in a plan, target, or producer payload.

A `StoreAppendReceipt` remains the shipped native type from section 5.5.3.1, not a replacement recovery type. Its exact closed fields are `journalId:JournalId`, `fileIdentity:StoreFileIdentity`, `sequence:PositiveU64`, `startOffset:U64`, `endOffset:U64`, `framedLength:U64`, `previousHeadDigest:Sha256`, `payloadSha256:Sha256`, `frameDigest:Sha256`, and `headDigest:Sha256`; `end-start=framedLength`. It has no `schemaVersion` or `tag`, cannot be null unless a containing table says so, and every receipt serialized in any payload is complete, Store-observed, and strictly prior to that payload. A payload never contains its own receipt or any component copied from that current receipt.

`ArmT0PublicationReceipt` is a new closed object with exactly `schemaVersion`, `tag:"ArmT0PublicationReceipt"`, `publicationSchemaVersion:"chaos.aimock-arm-t0-publication-receipt/v1"`, `directoryIdentity:ObservedDirectoryIdentity` with role `CommandBundleDirectory`, `entryName:EntryName` equal to `<commandBundleSha256>.json`, `bundleBytes:CanonicalBytes`, `commandBundleSha256:Sha256`, `publishedFileIdentity:ObservedFileIdentity` with role `ImmutableCommandBundleT0`, `sameDescriptorRereadSha256:Sha256`, `reopenedFileIdentity:ObservedFileIdentity`, `publicationClass:"NoReplaceContentAddressed"`, `fileFsyncReceipt:FileFsyncReceipt`, and `directoryFsyncReceipt:DirectoryFsyncReceipt`. The three content digests and lengths, both file identities, and the reopen metadata must be equal. Both fsync receipts must precede publication-receipt use, have `success:true`, and cover this file and directory entry.

`NativeFsyncEvidence` has exactly `schemaVersion`, `tag:"NativeFsyncEvidence"`, `producer:"AuthoritySidecarNative"`, `evidenceType:OpaqueEvidenceType` from enum `FileFsyncSyscall` or `DirectoryFsyncSyscall`, `nativeOperationId:Hex32`, `syscallReturn:0`, `errno:0`, `bytesBase64:CanonicalBase64`, `byteLength:U64`, and `sha256:Sha256`; decoded cap is 64 KiB and bytes are an opaque native syscall record with no JSON authority parser.

Filesystem durability uses two closed union arms:

| Tag | Exact fields and JSON types | Canonical validation |
| --- | --- | --- |
| `FileFsyncReceipt` | `schemaVersion`, `tag:"FileFsyncReceipt"`, `nativeOperationId:Hex32`, `operationSequence:PositiveU64`, `processActivationDigest:Sha256`, `directoryRole:DirectoryRole`, `entryName:EntryName`, `fileRole:FileRole`, `preMetadata:FileMetadata`, `postMetadata:FileMetadata`, `contentIdentity:ContentIdentity`, `sameDescriptorRereadSha256:Sha256`, `nativeEvidence:NativeFsyncEvidence`, `syscall:"fsync"`, `success:true` | one open descriptor is used for write-all, fsync, exact reread, and both `fstat`s; device/inode, size, mode, nlink, digest, and length must match the named target; native evidence type/operation ID equals FileFsyncSyscall/current operation |
| `DirectoryFsyncReceipt` | `schemaVersion`, `tag:"DirectoryFsyncReceipt"`, `nativeOperationId:Hex32`, `operationSequence:PositiveU64`, `processActivationDigest:Sha256`, `directoryRole:DirectoryRole`, `preDirectoryIdentity:ObservedDirectoryIdentity`, `postDirectoryIdentity:ObservedDirectoryIdentity`, `mutation` (enum `PublishNoReplace`, `RemoveTemporaryAfterDestinationProof`, or `QuarantineNoReplace`), `entryName:EntryName`, `preEntry:DirectoryEntryIdentity`, `postEntry:DirectoryEntryIdentity`, `preEntryVectorDigest:Sha256`, `postEntryVectorDigest:Sha256`, `nativeEvidence:NativeFsyncEvidence`, `syscall:"fsync"`, `success:true` | same enrolled dirfd before/after; entry vectors hash `C` of all no-follow entries sorted by entry-name UTF-8 bytes; the before/after entry and mutation describe the exact namespace cut; evidence type/operation ID equals DirectoryFsyncSyscall/current operation |
| `FsyncRequirement` | `schemaVersion`, `tag:"FsyncRequirement"`, `operationSequence:PositiveU64`, `receiptTag` (enum `FileFsyncReceipt` or `DirectoryFsyncReceipt`), `directoryRole:DirectoryRole`, `fileRole:FileRole or null`, `entryName:EntryName` | `fileRole` is non-null exactly for file fsync; the values must already occur in `targetIdentity` and may not introduce an entry, directory, or content identity |

`FsyncReceipt` is exactly the `FileFsyncReceipt or DirectoryFsyncReceipt` union. `RequiredFsyncReceiptVector` has exactly `schemaVersion`, `tag:"RequiredFsyncReceiptVector"`, `items:FsyncReceipt[]`, `itemCount:U64`, and `vectorSha256:Sha256`, with `additionalProperties:false`. Let `R=C(items)`; count equals length and `vectorSha256=H(UTF8("cortexkit-chaos-aimock-required-fsync-receipts/v1") || 0x00 || U32BE(len(R)) || R)`. A required-fsync plan and the resulting vector's items start at operation sequence `"1"`, increase by one with no gaps/duplicates, and match one-for-one by tag/role/name. Every receipt item in one vector has the same `nativeOperationId` and `processActivationDigest`, binding one sidecar-native effect. For one filesystem effect, the data-file fsync precedes the source parent-directory fsync, which precedes a distinct destination parent-directory fsync; same-directory mutation has one directory receipt. Every touched file and directory is covered. A native Store append's `StoreAppendReceipt` already proves write-all, file fsync, same-descriptor reread, and stable metadata; journal appends therefore require an empty filesystem fsync plan and a `RequiredFsyncReceiptVector` with empty items and never fabricate a `FileFsyncReceipt` or `DirectoryFsyncReceipt` for that append.

`PreparedCommandRecoveryIdentity` has exactly `schemaVersion`, `tag:"PreparedCommandRecoveryIdentity"`, `actionId:Id`, `episode:PositiveInteger`, `operation:Operation`, `nonce:Hex32`, `prospectiveAcceptedOrdinal:PositiveInteger`, `preparationId:Hex32`, `authenticatedRequestBytes:CanonicalBytes`, `commandBundleSha256:Sha256`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `responseScriptIdentity:ResponseScriptIdentity`, `commandRecordBytes:CanonicalBytes`, `receiverAttestationBytes:CanonicalBytes`, `resultBytes:CanonicalBytes`, `resultStatus:"Accepted"`, `p0PayloadBytes:CanonicalBytes`, `p0Receipt:StoreAppendReceipt`, `plannedT1PayloadBytes:CanonicalBytes`, `signingAuthorityCut:AuthorityCutIdentity`, and `currentAuthorityCut:AuthorityCutIdentity`. It contains no T2/T3 payload bytes, preview field, or actual T1/T2/T3 receipt. Every historical P0 command/attestation/result byte and every Arm/authority join recomputes. Complete-T1 requires signing/current authority equality; abandonment requires a changed current cut that makes T1 illegal.

`AppliedT1RecoveryIdentity` has exactly `schemaVersion`, `tag:"AppliedT1RecoveryIdentity"`, `preparedIdentity:PreparedCommandRecoveryIdentity`, and `actualT1Receipt:StoreAppendReceipt`; the actual receipt is strictly prior, its payload digest equals `H(preparedIdentity.plannedT1PayloadBytes)`, and its prior head/journal equal the CompletePreparedT1 append expectation. `CommittedT2RecoveryIdentity` has exactly `schemaVersion`, `tag:"CommittedT2RecoveryIdentity"`, `appliedT1Identity:AppliedT1RecoveryIdentity`, `materializedT2PayloadBytes:CanonicalBytes`, `t2Recipe:DependentPayloadRecipe`, and `actualT2Receipt:StoreAppendReceipt`; actual T2 is external after fsync, its payload digest equals the materialized bytes, and its prior cut equals the resolved append expectation. These identities exist only after historical replay or intent-time dependency resolution and never occur in a plan with a future receipt.

`AcceptedAbortIdentity` has exactly `schemaVersion`, `tag:"AcceptedAbortIdentity"`, `actionId:Id`, `episode:PositiveInteger`, `operation:"AbortLatch"`, `nonce:Hex32`, `acceptedOrdinal:PositiveInteger`, `actionIdentityBytes:CanonicalBytes`, `actionIdentitySha256:Sha256`, `actionEnvelopeBytes:CanonicalBytes`, `actionEnvelopeSha256:Sha256`, `controlRequestBytes:CanonicalBytes`, `controlRequestSha256:Sha256`, `witnessEnvelopeBytes:CanonicalBytes`, `witnessEnvelopeSha256:Sha256`, `freshnessLeaseEnvelopeBytes:CanonicalBytes`, `freshnessLeaseEnvelopeSha256:Sha256`, `authorityCut:AuthorityCutIdentity`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `responseScriptIdentity:ResponseScriptIdentity`, `abortHandlerIdentity:AbortHandlerIdentity`, `abortAuthorizedReceipt:StoreAppendReceipt`, `commandCommittedT2Receipt:StoreAppendReceipt`, `attestationStoredT3Receipt:StoreAppendReceipt`, `resultBytes:CanonicalBytes`, `resultSha256:Sha256`, and `resultStatus:"Accepted"`. All bytes/digests and handler plan/materialization cross-join; T1/T2/T3 receipts are complete/strictly prior and prove one fully committed accepted abort. It contains no planned transaction fields.

For a P0-only prefix, the plan carries T1 canonical bytes plus two recipes and no future preview, never T2/T3 wrapper bytes. After real T1 fsync and Applied completion, the T2 intent inserts only that complete actual T1 receipt, materializes canonical T2 bytes once, appends, and validates the resulting external receipt. After T2 fsync/completion, the T3 intent validates that the T2 payload's nested T1 receipt equals the resolved chain, inserts only the actual T2 receipt, materializes canonical T3 bytes once, and appends; validation-only `transitiveProjection` never creates a separate T1 field in T3. No plan/target/base64 field contains a future receipt shape. Historical T1/T2 prefixes may instead carry normal `JournalAppendExpectation.payloadBytes` because every embedded receipt is already observed/strictly prior. Any mismatch preserves the producer prefix and blocks consumer, completion, and seal; no repair signs, executes, changes result bytes, or copies planned future-wrapper bytes.

`TemporaryValidation` is a closed union. `ValidCanonicalCommandBundleTemporary` has exactly `schemaVersion:"chaos.aimock-recovery-nested/v1"`, `tag:"ValidCanonicalCommandBundleTemporary"`, `tempNonce:Hex32`, `temporaryEntry:DirectoryEntryIdentity`, `bundleBytes:CanonicalBytes`, `contentIdentity:ContentIdentity`, `commandBundleSha256:Sha256`, and `responseScriptIdentity:ResponseScriptIdentity`; bounded same-descriptor reread, stable metadata, canonical JSON/schema, role/name nonce, bundle digest, and all Arm response fields must verify. `BoundedInvalidTemporary` has exactly `schemaVersion:"chaos.aimock-recovery-nested/v1"`, `tag:"BoundedInvalidTemporary"`, `tempNonce:Hex32`, `temporaryEntry:DirectoryEntryIdentity`, `observedBytes:CanonicalBytes`, `observedContentIdentity:ContentIdentity`, and `errorCode:TemporaryValidationError` from enum `NonCanonicalJson`, `WrongSchemaVersion`, `CanonicalSchemaViolation`, `DigestNameMismatch`, `ResponseIdentityMismatch`, or `ContradictoryDestinationIdentity`; it is legal only after one complete bounded stable reread, and the error must reproduce deterministically. An over-cap file, short read relative to stable `fstat` size, unreadable descriptor, changing metadata, unstable reread, or any unbounded byte source cannot be hashed or planned and is corruption requiring host quarantine outside this recovery repair union, with no repair completion or seal.

The 17 plan/intent unions are exactly these rows. “Target fields” follow `schemaVersion:"chaos.aimock-recovery-nested/v1"`, `tag:RecoveryTargetTag`, and `kind:RecoveryKind`; disposition objects contain only the same literal schema version, `tag:RecoveryDispositionTag`, and `kind:RecoveryKind`; operation fields follow the same literal schema version, `tag:RecoveryOperationTag`, and `kind:RecoveryKind`. Every operation object includes `targetIdentity:KindSpecificRecoveryTarget` and `intendedLegalDisposition:KindSpecificRecoveryDisposition` as byte-for-byte canonical copies of the indexed plan values. It may additionally copy the intent's exact `resolvedDependency` and materialize only the stage identity and `ResolvedJournalAppendExpectation` uniquely implied by that receipt; `ReconcileIncompleteRecoveryArtifactOperation` additionally receives only the exact fsynced current plan receipt from the private `AppendedCompiledRecoveryPlan`; a same-audit effect materializes only its `EffectAuditAppendRecipe` from the exact current intent receipt after that intent fsync. These are the sole exceptions to plan equality. A `requiredFsyncPlan:FsyncRequirement[]` is empty for journal/verify effects and exact for filesystem effects. No operation field may otherwise introduce or alter a target, disposition, directory, name, bytes, digest, receipt, head, authority artifact, or content identity.

| Kind | Target tag and exact additional fields | Sole legal disposition tag(s) | Operation tag and exact additional fields |
| --- | --- | --- | --- |
| `ReconcileOrphanTemporary` | `OrphanTemporaryTarget`; `sourceDirectory:ObservedDirectoryIdentity`, `validation:TemporaryValidation`, `publicationDestination:ContentDestinationIdentity or null` (`CommandBundleDirectory`/`ImmutableCommandBundleT0`), `quarantineDestination:ContentDestinationIdentity or null` (`QuarantineDirectory`/`QuarantineArtifact`) | `PublishExactTemporaryContent`; `RemoveTemporaryAfterExactDestinationProof`; `QuarantineBoundedInvalidTemporary` | `ReconcileOrphanTemporaryOperation`; `targetIdentity`, `intendedLegalDisposition`, `effectClass:"FilesystemMutation"`, `requiredFsyncPlan` |
| `RetainUnreferencedT0` | `UnreferencedT0Target`; `bundleEntry:DirectoryEntryIdentity`, `bundleBytes:CanonicalBytes`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `responseScriptIdentity:ResponseScriptIdentity`, `sourceReferenceStatus:"Unreferenced"` | only `UnreferencedT0Retained` | `RetainUnreferencedT0Operation`; `targetIdentity`, `intendedLegalDisposition`, `effectClass:"VerifyOnly"`, `requiredFsyncPlan:[]` |
| `CompletePreparedT1` | `CompletePreparedT1Target`; `preparedIdentity:PreparedCommandRecoveryIdentity`, `appendExpectation:JournalAppendExpectation` fixed to `aimock-episodes.v3.jsonl` / `chaos.aimock-command-applied/v3` | only `ExactPreparedT1Completed` | `CompletePreparedT1Operation`; copies target/disposition, `resolvedDependency:null`, `effectClass:"JournalAppend"`, `appendExpectation` exact copy, `requiredFsyncPlan:[]` |
| `AbandonPreparedCommand` | `AbandonPreparedCommandTarget`; `preparedIdentity:PreparedCommandRecoveryIdentity`, `acceptControlCommandRequestBytes:CanonicalBytes`, `abandonmentResultBytes:CanonicalBytes`, `abandonmentReason` (enum `ReceiverIncarnationChanged`, `ProcessActivationChanged`, `FreshnessExpired`, `AdmissionHeadChanged`, `PriorEpisodeChanged`, or `ArmBundleChanged`), `effectAuditAppendRecipe:EffectAuditAppendRecipe` fixed to `aimock-audit.v3.jsonl` / `chaos.aimock-command-preparation-abandoned/v1` | only `ExactPreparationAbandonedAndConflictReserved` | `AbandonPreparedCommandOperation`; `targetIdentity`, `intendedLegalDisposition`, `effectClass:"JournalAppend"`, `effectAuditAppendRecipe` exact copy, `requiredFsyncPlan:[]` |
| `RepairCommandCommittedT2` | `RepairCommandCommittedT2Target`; `preparedIdentity:PreparedCommandRecoveryIdentity`, `historicalAppliedT1:AppliedT1RecoveryIdentity or null`, `t1Dependency:PlannedRepairDependency or null`, `historicalAppendExpectation:JournalAppendExpectation or null`, `dependentAppendExpectation:DependentJournalAppendExpectation or null` fixed to commands / `chaos.aimock-command-committed/v3` | only `ExactHistoricalT2Copied` | `RepairCommandCommittedT2Operation`; copies target/disposition, `resolvedDependency:ResolvedRepairDependency or null`, `appliedT1Identity:AppliedT1RecoveryIdentity`, `appendExpectation:JournalAppendExpectation or null`, `resolvedAppendExpectation:ResolvedJournalAppendExpectation or null`, `effectClass:"JournalAppendCopyOnly"`, `requiredFsyncPlan:[]` |
| `RepairAttestationStoredT3` | `RepairAttestationStoredT3Target`; `preparedIdentity:PreparedCommandRecoveryIdentity`, `historicalCommittedT2:CommittedT2RecoveryIdentity or null`, `t2Dependency:PlannedRepairDependency or null`, `historicalAppendExpectation:JournalAppendExpectation or null`, `dependentAppendExpectation:DependentJournalAppendExpectation or null` fixed to commands / `chaos.aimock-attestation-stored/v3` | only `ExactHistoricalT3Copied` | `RepairAttestationStoredT3Operation`; copies target/disposition, `resolvedDependency:ResolvedRepairDependency or null`, `committedT2Identity:CommittedT2RecoveryIdentity`, `appendExpectation:JournalAppendExpectation or null`, `resolvedAppendExpectation:ResolvedJournalAppendExpectation or null`, `effectClass:"JournalAppendCopyOnly"`, `requiredFsyncPlan:[]` |
| `TerminalizePreDeliveryEpisode` | `PreDeliveryEpisodeTarget`; `actionId:Id`, `episode:PositiveInteger`, `currentState` enum `Armed`, `Held`, or `ReleaseAuthorized`, `currentStateReceipt:StoreAppendReceipt`, `handlerAttempts:HandlerAttemptIdentity[]`, `providerRequestIdentitySha256:Sha256 or null`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `oldWriterEvidence:OldWriterEvidence`, `appendExpectation:JournalAppendExpectation` fixed to the episode journal / `chaos.aimock-abandoned/v3` | only `AbandonedCrashRecoveredBeforeDelivery` | `TerminalizePreDeliveryEpisodeOperation`; copies target/disposition, `resultingState:"Abandoned"`, `terminalCause:"CrashRecoveredBeforeDelivery"`, `effectClass:"JournalAppend"`, `appendExpectation`, `requiredFsyncPlan:[]` |
| `TerminalizeAuthorizedAbortCrash` | `AuthorizedAbortCrashTarget`; `actionId:Id`, `episode:PositiveInteger`, `currentState:"AbortAuthorized"`, `currentStateReceipt:StoreAppendReceipt`, `acceptedAbortIdentity:AcceptedAbortIdentity`, `abortHandlerIdentity:AbortHandlerIdentity`, `oldWriterEvidence:OldWriterEvidence`, `appendExpectation:JournalAppendExpectation` fixed to the episode journal / `chaos.aimock-abandoned/v3` | only `AbandonedCrashRecoveredBeforeAbortTerminal` | `TerminalizeAuthorizedAbortCrashOperation`; copies target/disposition, `resultingState:"Abandoned"`, `terminalCause:"CrashRecoveredBeforeAbortTerminal"`, `forbidAborted:true`, `forbidCompleteAuthorizedAbortFact:true`, `effectClass:"JournalAppend"`, `appendExpectation`, `requiredFsyncPlan:[]` |
| `TerminalizeDeliveryAmbiguous` | `DeliveryStartedRecoveryTarget`; `actionId:Id`, `episode:PositiveInteger`, `currentState:"DeliveryStarted"`, `currentStateReceipt:StoreAppendReceipt`, `deliveryAttempt:Attempt`, `deliveryWatermarkReceipt:StoreAppendReceipt`, `handlerAttempts:HandlerAttemptIdentity[]`, `providerRequestIdentitySha256:Sha256`, `armCommandBundleSha256:Sha256`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `oldWriterEvidence:OldWriterEvidence`, `appendExpectation:JournalAppendExpectation` fixed to the episode journal / `chaos.aimock-delivery-ambiguous/v3` | only `DeliveryAmbiguousCrashRecoveredAfterDeliveryStarted` | `TerminalizeDeliveryAmbiguousOperation`; copies target/disposition, `resultingState:"DeliveryAmbiguous"`, `terminalCause:"CrashRecoveredAfterDeliveryStarted"`, `forbidRedelivery:true`, `effectClass:"JournalAppend"`, `appendExpectation`, `requiredFsyncPlan:[]` |
| `CloseHandlerAttempt` | `CloseHandlerAttemptTarget`; `actionId:Id`, `episode:PositiveInteger`, `terminalReceipt:StoreAppendReceipt`, `attemptIdentity:HandlerAttemptIdentity`, `closureSource` (`LiveHandlerClosedEvidence` or `EnrolledClientDeathEvidence` below), `effectAuditAppendRecipe:EffectAuditAppendRecipe` fixed to `aimock-audit.v3.jsonl` and, by `closureSource`, exactly `chaos.aimock-handler-closed/v3` or `chaos.aimock-client-death-attested/v1` | `ExactHandlerClosedEvidenceRecorded` only with live evidence; `ExactClientDeathAttestedEvidenceRecorded` only with death evidence | `CloseHandlerAttemptOperation`; copies target/disposition, `closureChannel:"Audit"`, `effectClass:"JournalAppend"`, `effectAuditAppendRecipe`, `requiredFsyncPlan:[]` |
| `AppendEpisodeBoundary` | `AppendEpisodeBoundaryTarget`; `actionId:Id`, `episode:PositiveInteger`, `terminalState:TerminalState`, `terminalCause:TerminalCause`, `terminalReceipt:StoreAppendReceipt`, `closureReceiptVector:StoreAppendReceipt[]`, `closureReceiptVectorDigest:Sha256`, `closureReceiptCount:U64`, `retainedSummarySha256:Sha256`, `appendExpectation:JournalAppendExpectation` fixed to episode journal / `chaos.aimock-episode-boundary/v3` | only `EpisodeBoundaryAppendedAfterAllClosures` | `AppendEpisodeBoundaryOperation`; copies target/disposition, `effectClass:"JournalAppend"`, `appendExpectation`, `requiredFsyncPlan:[]` |
| `ReconcileIngressBody` | `IngressBodyTarget`; `contentDestination:ContentDestinationIdentity` (`IngressBodyDirectory`/`ImmutableIngressBody`), `expectedBodyIdentity:ContentIdentity`, `auditReferenceReceipts:ReferenceReceiptVector`, `episodeReferenceReceipts:ReferenceReceiptVector`, `quarantineDestination:ContentDestinationIdentity` | `ExactIngressBodyRetained`; `ContradictoryIngressBodyQuarantined` | `ReconcileIngressBodyOperation`; copies target/disposition, `effectClass` enum `VerifyOnly` or `FilesystemMutation`, `requiredFsyncPlan` |
| `ReconcileIngressAuditReference` | `IngressAuditReferenceTarget`; `bodyEntry:DirectoryEntryIdentity`, `bodyIdentity:ContentIdentity`, `auditReferenceReceipts:ReferenceReceiptVector`, `episodeReferenceReceipts:ReferenceReceiptVector`, `missingDirection` enum `None`, `BodyToAudit`, or `AuditToEpisode`, `reconstructedReferenceRecipe:EffectAuditAppendRecipe or null` fixed when non-null to `aimock-audit.v3.jsonl` / `chaos.aimock-ingress-audit-reference/v1`, `quarantineDestination:ContentDestinationIdentity` | `ExactIngressReferencesVerified`; `ExactAuthenticatedIngressReferenceAppended`; `ContradictoryIngressReferenceQuarantined` | `ReconcileIngressAuditReferenceOperation`; copies target/disposition, `effectClass` enum `VerifyOnly`, `JournalAppend`, or `FilesystemMutation`, `reconstructedReferenceRecipe` exact copy or null, `requiredFsyncPlan` |
| `ReconcileRejectedNonceBurn` | `RejectedNonceBurnTarget`; `nonce:Hex32`, `authenticatedRequestBytes:CanonicalBytes`, `rejectionResultBytes:CanonicalBytes`, `rejectionResultStatus:"Rejected"`, `auditReceipt:StoreAppendReceipt or null`, `effectAuditAppendRecipe:EffectAuditAppendRecipe or null` fixed when non-null to `aimock-audit.v3.jsonl` / `chaos.aimock-command-rejected/v3`, `conflictSemantics:"SameBytesExactResultDifferentBytesConflict"` | `ExactRejectedNonceBurnVerified`; `ExactRejectedNonceBurnAppended` | `ReconcileRejectedNonceBurnOperation`; copies target/disposition, `effectClass` enum `VerifyOnly` or `JournalAppend`, `effectAuditAppendRecipe` exact copy or null, `requiredFsyncPlan:[]` |
| `ReconcileAbandonedNonceReservation` | `AbandonedNonceReservationTarget`; `nonce:Hex32`, `preparationId:Hex32`, `authenticatedRequestBytes:CanonicalBytes`, `abandonmentResultBytes:CanonicalBytes`, `abandonmentResultStatus:"PreparationAbandoned"`, `auditReceipt:StoreAppendReceipt or null`, `effectAuditAppendRecipe:EffectAuditAppendRecipe or null` fixed when non-null to `aimock-audit.v3.jsonl` / `chaos.aimock-command-preparation-abandoned/v1`, `conflictSemantics:"SameBytesExactResultDifferentBytesConflictFreshNonceRetry"` | `ExactAbandonedNonceReservationVerified`; `ExactAbandonedNonceReservationAppended` | `ReconcileAbandonedNonceReservationOperation`; copies target/disposition, `effectClass` enum `VerifyOnly` or `JournalAppend`, `effectAuditAppendRecipe` exact copy or null, `requiredFsyncPlan:[]` |
| `ReconcileIncompleteRecoveryArtifact` | `IncompleteRecoveryArtifactTarget`; `historicalPlanId:Hex32`, `historicalRecoveryPlanReceipt:StoreAppendReceipt`, `historicalRepairId:Hex32`, `historicalKind` (the closed 17-kind enum), `historicalPhase` enum `PlanOnly`, `IntentWithoutEffect`, `EffectWithoutCompletion`, `CompletionWithoutInventories`, or `InventoriesWithoutSeal`, `historicalIntentReceipt:StoreAppendReceipt or null`, `historicalEffect:HistoricalEffectReceipt or null`, `historicalCompletionReceipt:StoreAppendReceipt or null`, `historicalCompletionResultTag` enum `Applied`, `NoOp`, or null, `historicalInventoryReceipts:StoreAppendReceipt[]`, `historicalAuditHead:JournalHeadBinding`, `proofReason` enum `AlreadyAtExactDisposition`, `ContentAddressedTargetAlreadyDurable`, or null, `reconciliationAppendRecipe:EffectAuditAppendRecipe` fixed to `aimock-audit.v3.jsonl` / `chaos.aimock-historical-recovery-reconciled/v1` | `HistoricalNoOpProven`; `HistoricalEffectReconciled` | `ReconcileIncompleteRecoveryArtifactOperation`; copies target/disposition, injects `newRecoveryPlanReceipt:StoreAppendReceipt` only from private `AppendedCompiledRecoveryPlan`, copies `proofReason` and `reconciliationAppendRecipe`, `effectClass:"JournalAppend"`, `requiredFsyncPlan:[]` |
| `ReconcileAuthorityPrerequisite` | `AuthorityPrerequisiteTarget`; `prerequisite:AuthorityPrerequisiteEvidence`, `authorityPriorReceipt:StoreAppendReceipt`, `authorityPriorHead:JournalHeadBinding`, `appendExpectation:null` | only `AuthorityPrerequisiteVerifiedExistingExact` | `ReconcileAuthorityPrerequisiteOperation`; copies target/disposition, `effectClass:"VerifyOnly"`, `appendExpectation:null`, `forbidSigning:true`, `forbidKeyCreation:true`, `forbidTokenCreation:true`, `requiredFsyncPlan:[]`; completion must be NoOp |

For `RepairCommandCommittedT2`, exactly one of historical Applied-T1 or T1 dependency is non-null. Historical mode requires only `historicalAppendExpectation`; dependent mode requires only `dependentAppendExpectation`, whose receipt slot equals the outer dependency. The operation uses the historical expectation unchanged or materializes only `ResolvedJournalAppendExpectation` after dependency resolution. T3 applies the identical xor to historical Committed-T2 versus T2 dependency; its validation-only `transitiveProjection` verifies the nested actual T1 receipt already present in the real T2 payload and never adds a T1 field to T3. `CompletePreparedT1.appendExpectation.payloadBytes` is canonical-equal to `preparedIdentity.plannedT1PayloadBytes`, `expectedPriorReceipt` is observed commands P0, and its episodes append prior is separately observed or exact genesis. A P0-only plan topologically orders T1, T2 recipe depending on T1, then T3 recipe depending on T2; no consumer wrapper bytes exist until its intent after producer completion. Historical prefixes use already-observed receipts/bytes. A second intentionally incomplete plan, future receipt shape, or pre-intent dependent wrapper serialization is illegal.

For all three terminalization targets, `currentStateReceipt` is the exact latest episode receipt and the append payload copies that action/episode and immediately prior receipt. Pre-delivery and delivery targets use `handlerAttempts` in numeric order; it is empty only for `Armed`, and provider identity is null exactly with that empty vector. Delivery ambiguity requires a non-empty vector and `deliveryAttempt` equal to its live attempt. Authorized-abort recovery requires `AcceptedAbortIdentity.abortAuthorizedReceipt` equal `currentStateReceipt` and its exact `AbortHandlerIdentity`: `NoHandlerArmed` only when replay proves zero match/entry attempts, otherwise `ExactHandlerAttempt`. These cardinality/null rules, old-writer evidence joins, and the one listed state/cause are mandatory; ambiguity blocks terminalization and the seal.

For orphan temporaries, publish/remove require `validation:ValidCanonicalCommandBundleTemporary`, a non-null publication destination, and null quarantine destination. Publish requires destination current file null and its content equal the validated content; remove requires its non-null complete current file identity to equal the validated temporary content. `QuarantineBoundedInvalidTemporary` requires `validation:BoundedInvalidTemporary`, null publication destination, and a non-null empty quarantine destination whose content/name derive from the exact bounded observed bytes and deterministic `(repairId,tempNonce,errorCode)` source/effect identity. Quarantine uses no-replace publication under the enrolled quarantine dir, preserves proof, and fsyncs the file plus every changed parent directory. The only effects are therefore publish exact validated content, remove the exact validated temp after proving the exact existing destination, or quarantine bounded invalid/contradictory bytes. Arbitrary rename, arbitrary delete, caller-selected destination/name, and `RenameOrQuarantine` do not exist. A valid unreferenced T0 has only the verify-only `UnreferencedT0Retained` disposition and completes only as `NoOp{ContentAddressedTargetAlreadyDurable}`; it is never deleted, republished, accepted, or silently adopted.

`LiveHandlerClosedEvidence` has exactly `schemaVersion:"chaos.aimock-recovery-nested/v1"`, `tag:"LiveHandlerClosedEvidence"`, `handlerClosedSchemaVersion:"chaos.aimock-handler-closed/v3"`, `handlerClosedBytes:CanonicalBytes`, `handlerClosedProofSha256:Sha256`, `terminalReceipt:StoreAppendReceipt`, and `existingAuditReceipt:StoreAppendReceipt or null`; the digest must bind the exact handler attempt and terminal. `EnrolledClientDeathEvidence` has exactly `schemaVersion:"chaos.aimock-recovery-nested/v1"`, `tag:"EnrolledClientDeathEvidence"`, `clientDeathSchemaVersion:"chaos.aimock-client-death-attested/v1"`, `clientDeathAttestedBytes:CanonicalBytes`, `clientDeathProofId:Id`, `clientDeathProofSha256:Sha256`, `hostWitnessEnvelopeBytes:CanonicalBytes`, `freshnessEnvelopeBytes:CanonicalBytes`, `terminalReceipt:StoreAppendReceipt`, and `existingAuditReceipt:StoreAppendReceipt or null`; every repeated client/handler/process/incarnation/provider/activation/admission field must join the attempt identity. Exactly one arm is present, and its `existingAuditReceipt` is null only when the plan appends that exact already-proven evidence. Each attempt closes once, after its terminal and before its boundary; an ambiguous source, duplicate, post-boundary close, or opaque `closureKind` is corruption.

Ingress reconciliation is bidirectional. `ExactIngressBodyRetained` requires a present body file whose bytes, digest, length, deterministic name, and every audit/episode reference agree. `ExactAuthenticatedIngressReferenceAppended` is legal only when the immutable exact body exists and the missing reference payload bytes and authentication are deterministically reconstructible from complete prior body/audit/episode receipts; the target's non-null append expectation fixes those exact bytes before intent. Contradictory body/reference bytes use the deterministic quarantine target whose content identity and name equal the exact observed contradictory bytes, plus complete file/directory fsync proof, but any still-missing body or non-reconstructible authenticated reference remains corruption and blocks that repair's completion and the seal. No operation rewrites contradictory bytes or invents authentication.

Nonce reconciliation stores no acceptance, state, effect, episode, operation, ordinal, or successful result field. The authenticated request digest and result digest are the `sha256` values inside their exact `CanonicalBytes`; same nonce plus identical request bytes returns the persisted exact result bytes, while same nonce plus any different byte conflicts. An abandoned nonce additionally requires a fresh signed nonce for retry. A null audit receipt requires the exact precomputed effect audit append recipe; a non-null audit receipt requires null recipe and exact replay verification.

`HistoricalEffectReceipt` is a closed union. `HistoricalJournalEffectReceipt` has exactly `schemaVersion`, `tag:"HistoricalJournalEffectReceipt"`, `resultingReceipt:StoreAppendReceipt`, and `resultingDispositionSha256:Sha256`. `HistoricalFilesystemEffectReceipt` has exactly `schemaVersion`, `tag:"HistoricalFilesystemEffectReceipt"`, `resultingEntries:DirectoryEntryIdentity[]` sorted by `(directoryRole,entryName)` with no duplicates, `requiredFsyncReceiptVector:RequiredFsyncReceiptVector`, and `resultingDispositionSha256:Sha256`. For either arm, let `D` be the exact canonical intended-disposition object from the indexed historical recovery-plan element. `resultingDispositionSha256` equals `H(UTF8("cortexkit-chaos-historical-intended-disposition/v1") || 0x00 || U64BE(len(C(D))) || C(D))`. It never embeds a repair target or another historical effect. The historical plan and repair ID/kind are always explicit. `PlanOnly` requires null intent/effect/completion/result tag and an empty inventory vector; `IntentWithoutEffect` requires only intent; `EffectWithoutCompletion` requires intent/effect and null completion/result tag. `CompletionWithoutInventories` and `InventoriesWithoutSeal` require intent, completion, and a non-null result tag: `Applied` requires a non-null effect, while `NoOp` requires a null effect and the historical completion's exact approved proof. `CompletionWithoutInventories` has an empty inventory vector; `InventoriesWithoutSeal` has the exact one-to-four prior inventory receipts in append order. All non-null historical receipts are complete and strictly prior. Only `HistoricalNoOpProven` or `HistoricalEffectReconciled` under the new plan is legal; a missing phase-required intent/effect/completion proof, recursive target, contradictory history, or unreconcilable partial artifact is corruption with no completion or seal.

`chaos.aimock-historical-recovery-reconciled/v1` is the exact audit payload appended by `ReconcileIncompleteRecoveryArtifact`. Its required fields, in schema order, are `schemaVersion:"chaos.aimock-historical-recovery-reconciled/v1"`, `tag:"HistoricalRecoveryReconciled"`, `planId:Hex32`, `campaignId:Id`, `pvcUid:Id`, `volumeHandle:OpaqueId`, `volumeGeneration:PositiveU64`, `volumeEnrollmentHeadDigest:Sha256`, `newReceiverEnrollmentDigest:Sha256`, `newProcessActivationDigest:Sha256`, `currentAuthorityHeadDigest:Sha256`, `repairId:Hex32`, `kind:"ReconcileIncompleteRecoveryArtifact"`, `historicalArtifactReceipt:StoreAppendReceipt`, `historicalPlanId:Hex32`, `historicalRecoveryPlanReceipt:StoreAppendReceipt`, `historicalRepairId:Hex32`, `historicalKind` from the closed 17-kind enum, `historicalPhase` from the five-value enum above, `historicalIntentReceipt:StoreAppendReceipt or null`, `historicalEffect:HistoricalEffectReceipt or null`, `historicalCompletionReceipt:StoreAppendReceipt or null`, `historicalCompletionResultTag` equal to `Applied`, `NoOp`, or null, `historicalInventoryReceipts:StoreAppendReceipt[]`, `historicalAuditHead:JournalHeadBinding`, `historicalIntendedDisposition:RecoveryDisposition`, `historicalIntendedDispositionSha256:Sha256`, `reconciliationDisposition:RecoveryDisposition` restricted to the exact three-field `HistoricalNoOpProven` or `HistoricalEffectReconciled` object for kind `ReconcileIncompleteRecoveryArtifact`, `proofReason` equal to `AlreadyAtExactDisposition`, `ContentAddressedTargetAlreadyDurable`, or null, and `replayEvidence:HistoricalRecoveryReplayEvidence or null`; `additionalProperties:false`. Every historical field is byte-equal to the planned `IncompleteRecoveryArtifactTarget`; every scope field equals the current recovery plan; `currentAuthorityHeadDigest` equals that plan's `preRecoveryAuthorityHead.headDigest`; `historicalIntendedDisposition` is byte-equal to the exact intended-disposition object in the historical plan element selected by `(historicalRecoveryPlanReceipt,historicalRepairId)`; and `historicalIntendedDispositionSha256` uses the domain/preimage above. Every non-null `HistoricalEffectReceipt.resultingDispositionSha256` equals `historicalIntendedDispositionSha256`. `reconciliationDisposition` is byte-equal to the current plan element's full intended-disposition object. The ambiguous bare disposition literal and a digest of the reconciliation meta-disposition do not exist.

`HistoricalRecoveryReplayEvidence` is a closed union. `HistoricalPreRecoveryHeadVector` has exactly `schemaVersion:"chaos.aimock-recovery-nested/v1"`, `tag:"HistoricalPreRecoveryHeadVector"`, and `authorityHead`, `episodesHead`, `commandsHead`, and `auditHead`, each a `JournalHeadBinding` equal to the corresponding current recovery-plan `preRecovery*Head`. `PlanOnlyReplayAbsenceEvidence` has exactly `schemaVersion`, `tag:"PlanOnlyReplayAbsenceEvidence"`, `historicalPlanId:Hex32`, `historicalRepairId:Hex32`, `historicalArtifactReceipt:StoreAppendReceipt`, `preRecoveryHeads:HistoricalPreRecoveryHeadVector`, `auditSuffixReceipts:StoreAppendReceipt[]`, and `matchingIntentReceipt:null`. The suffix vector is the exact contiguous audit receipt sequence strictly after the locator through `preRecoveryHeads.auditHead`, and replay of every corresponding payload proves no intent for the historical `(planId,repairId)`.

`IntentWithoutEffectReplayAbsenceEvidence` has exactly `schemaVersion`, `tag:"IntentWithoutEffectReplayAbsenceEvidence"`, `historicalPlanId:Hex32`, `historicalRepairId:Hex32`, `historicalArtifactReceipt:StoreAppendReceipt`, `historicalIntentReceipt:StoreAppendReceipt`, `preRecoveryHeads:HistoricalPreRecoveryHeadVector`, `auditSuffixReceipts:StoreAppendReceipt[]`, and `effectAbsence:HistoricalEffectAbsenceEvidence`. The locator equals the intent receipt; the audit suffix is contiguous through the current pre-recovery audit head and proves no completion or later reconciliation for that historical repair. `HistoricalEffectAbsenceEvidence` is the closed union: `VerifyOnlyEffectAbsenceEvidence` has exactly `schemaVersion`, its tag, `effectClass:"VerifyOnly"`, and `operationParametersSha256:Sha256` over the exact canonical historical intent operation parameters; `JournalAppendEffectAbsenceEvidence` has exactly `schemaVersion`, its tag, `effectClass:"JournalAppend"`, `appendExpectation` equal to the exact `JournalAppendExpectation` or `ResolvedJournalAppendExpectation` in the historical intent, `destinationHead:JournalHeadBinding` equal to the corresponding current pre-recovery journal head, `destinationSuffixReceipts:StoreAppendReceipt[]` equal to the contiguous receipts strictly after the expectation's prior head through `destinationHead`, and `matchingEffectReceipt:null`; replay proves that no suffix frame equals the expected payload/preview at the expected coordinate, while an occupied conflicting coordinate is corruption rather than absence. `JournalAppendCopyOnlyEffectAbsenceEvidence` has exactly `schemaVersion`, its tag, `effectClass:"JournalAppendCopyOnly"`, `historicalIntentReceipt:StoreAppendReceipt`, `source` from the exact xor `ObservedCopyOnlyAbsenceSource or DependentCopyOnlyAbsenceSource`, `materializedPayloadBytes:CanonicalBytes`, `materializedPayloadSha256:Sha256`, `destinationHead:JournalHeadBinding`, and `matchingEffectReceipt:null`. `ObservedCopyOnlyAbsenceSource` has exactly `schemaVersion`, its tag, and `historicalAppendExpectation:JournalAppendExpectation`; `DependentCopyOnlyAbsenceSource` has exactly `schemaVersion`, its tag, `resolvedDependency:ResolvedRepairDependency`, and `resolvedAppendExpectation:ResolvedJournalAppendExpectation`. Copied bytes and explicit digest recompute; `destinationHead` is byte-equal to the selected expectation's prior head. Copy-only absence has no preview/suffix shortcut: any head advance, coordinate conflict, producer mismatch, source-arm mismatch, or ambiguity is corruption. `SameAuditJournalAppendEffectAbsenceEvidence` has exactly `schemaVersion`, its tag, `effectClass:"JournalAppend"`, `historicalIntentReceipt:StoreAppendReceipt`, `effectAuditAppendRecipe:EffectAuditAppendRecipe`, `materializedAppendExpectation:JournalAppendExpectation`, `preRecoveryAuditHead:JournalHeadBinding`, `auditSuffixReceipts:StoreAppendReceipt[]`, and `matchingEffectReceipt:null`. The expectation is reconstructed byte-identically from the already-planned recipe plus the durable historical intent receipt; the suffix is exact and contiguous strictly after that intent through the pre-recovery head. An exact immediate successor effect makes the phase `EffectWithoutCompletion`; a same-plan/repair effect with mismatched bytes/coordinates or an exact effect later than the immediate coordinate is corruption. Otherwise unrelated later audit frames are legal successor history and prove absence even when the audit head advanced. `FilesystemMutationEffectAbsenceEvidence` has exactly `schemaVersion`, its tag, `effectClass:"FilesystemMutation"`, `plannedTargetIdentityBytes:CanonicalBytes` containing the exact historical intent target under its declared target schema, `observedTargetIdentityBytes:CanonicalBytes` containing a fresh descriptor-based observation encoded under that same schema, and `observedTargetIdentitySha256:Sha256`; the two decoded canonical byte strings must be equal and the digest equals `H(decoded observedTargetIdentityBytes)`. A missing, ambiguous, path-reopened, or metadata-drifting observation rejects.

`FilesystemMutationEffectAbsenceEvidence` is legal only after a fresh bounded same-descriptor observation through fixed preopened dirfds while `receiver.lock` is held. Missing or unreadable entries, path reopening, symlinks, wrong type/owner/mode/nlink, over-cap input, short read, metadata drift, directory drift, or ambiguity is not absence and rejects before plan append. Planned and observed target identity bytes are byte-equal. An absent source can never become a permissive current repair.

`historicalAuditHead` equals the current recovery plan's `preRecoveryAuditHead`; it is the terminal replay prefix against which the reconciliation decision is made. `historicalArtifactReceipt` is the unique positional locator selected by phase: the historical recovery-plan receipt for `PlanOnly`; the historical intent receipt for `IntentWithoutEffect`; for `EffectWithoutCompletion`, the `HistoricalJournalEffectReceipt.resultingReceipt` exactly when that receipt belongs to `aimock-audit.v3.jsonl`, otherwise the historical intent receipt; the historical completion receipt for `CompletionWithoutInventories`; and the last historical inventory receipt for `InventoriesWithoutSeal`. The locator is at or before `historicalAuditHead`, never required to equal it, and all selected/non-null receipts are strictly prior. Both directions of the conditional effect locator and locator-after-head are contrastive rejects. This full physical position prevents two byte-identical historical repairs from sharing one reconciliation.

The `HistoricalRecoveryReconciled` payload contains neither the current `recoveryPlanReceipt` nor the current `repairIntentReceipt`: its bytes are fixed inside the plan before those receipts exist. At intent generation the private `AppendedCompiledRecoveryPlan` injects its exact current plan receipt only into `ReconcileIncompleteRecoveryArtifactOperation`. After that intent fsync, the executor materializes `reconciliationAppendRecipe` from the exact current intent receipt; the later repair completion binds the resulting effect receipt and full materialized expectation. `HistoricalNoOpProven` requires `historicalEffect:null` and exactly one of `proofReason` or `replayEvidence` non-null. A null proof therefore requires complete replay evidence; a non-null approved proof requires null replay evidence and must independently prove the historical intended disposition. `PlanOnly` permits only the replay arm. `IntentWithoutEffect` permits replay-proven effect absence or a matching approved proof; without either, no reconciliation payload is writable and the artifact remains incomplete. A prior `NoOp` completion uses its exact approved non-null proof. `HistoricalEffectReconciled` requires `historicalEffect` non-null, `proofReason:null`, `replayEvidence:null`, and exact historical-effect/disposition equality; it never downgrades to no-op when effect evidence is missing. `EffectWithoutCompletion`, or an `Applied` completion without later required artifacts, uses this arm.

`historicalKind:"ReconcileIncompleteRecoveryArtifact"` remains legal. Replay indexes that historical plan element's nested `IncompleteRecoveryArtifactTarget` and requires its own phase-selected locator to be strictly earlier by physical journal position than the current `historicalArtifactReceipt`. Each recursive step therefore decreases position and terminates naturally; a same-or-later nested locator rejects. The replay-evidence objects copy already bounded plan elements, targets, append expectations, and receipt vectors and inherit their existing per-object, per-vector, payload, and journal caps; this additive schema introduces no larger cap. Conformance includes the two conditional locator directions, locator-after-head, null proof without replay, effect reconciliation without effect, intent-only default no-op, every effect-absence arm including destination-head-unchanged copy-only evidence, recursive same/later locator, digest-domain/preimage, nested effect-digest equality, all missing/extra/type/null mutations, generated-registry registration, and transitive no-own/future-receipt inspection. It also rejects a same-audit plan carrying a full expectation, any effect recipe carrying receipt/head/preview data, and any non-current-row predecessor; proves effect-recipe plus actual current intent and private intent sequencing each equal the corresponding post-hoc full expectation; and executes the A→B→C crash arm at all five cuts of both B reconciliation and ordinary current-state repair rows.

This additive schema joins the existing recovery family without changing any existing schema version. `AuthorityPrerequisiteEvidence` is the closed union below. Every arm has exactly `schemaVersion:"chaos.aimock-recovery-nested/v1"`, the shown `tag`, `prerequisiteKind:AuthorityPrerequisiteKind` equal to that tag, `volumeGeneration:PositiveU64`, `volumeEnrollmentHeadDigest:Sha256`, and only the additional fields listed. Existing schema literals are reused; no standalone death, lock-release, or campaign-admission wire schema is invented.

| Prerequisite tag / kind | Exact additional fields | Receipt/null rule and sole legal action |
| --- | --- | --- |
| `SignedVolumeHeadAcknowledgement` | `signedVolumeHeadBytes:CanonicalBytes`, `signedVolumeHeadSha256:Sha256`, `authorityReceipt:StoreAppendReceipt` | exact runner-signed `chaos.aimock-volume-enrollment-head/v1` bytes/digest and prior authority acknowledgment receipt; verify only |
| `NoPriorEnrollmentProof` | `exactProofBytes:CanonicalBytes`, `proofSha256:Sha256`, `authorityReceipt:StoreAppendReceipt` | exact dual-signed `chaos.aimock-no-prior-enrollment/v1`; complete prior receipt required; verify only |
| `ReceiverSuperseded` | `supersessionBytes:CanonicalBytes`, `supersessionSha256:Sha256`, `authorityReceipt:StoreAppendReceipt` | exact `chaos.aimock-receiver-supersession/v1`; complete prior receipt required; verify only |
| `OldActivationRevocation` | `revocation:BoundSignedArtifact` with kind `ActivationRevocation` | non-null prior `chaos.aimock-revocation/v1` receipt; verify only |
| `OldSidecarDeath` | `component:BoundReceiverSupersessionComponent` with selector `OldSidecarDeath` | exact nested component of prior `ReceiverSuperseded`; verify only |
| `OldBunDeath` | `component:BoundReceiverSupersessionComponent` with selector `OldBunDeath` | exact nested component of the same prior `ReceiverSuperseded`; verify only |
| `ReceiverLockRelease` | `component:BoundReceiverSupersessionComponent` with selector `ReceiverLockRelease` | exact nested component of the same prior `ReceiverSuperseded`; verify only |
| `NewReceiverEnrollment` | `enrollment:BoundSignedArtifact` with kind `ReceiverEnrollment` | non-null prior `chaos.aimock-receiver-enrollment/v1` receipt; verify only |
| `NewProcessActivation` | `activation:BoundSignedArtifact` with kind `ProcessActivation` | non-null prior `chaos.aimock-process-activation/v1` receipt; verify only |
| `CurrentFreshnessHead` | `freshness:BoundSignedArtifact` with kind `FreshnessHead` | non-null prior `chaos.aimock-freshness-head/v1` receipt; verify only |
| `CurrentAdmissionHead` | `admission:VerifiedEadAdmissionBinding`, `acknowledgementRecordKind:AuthorityAcknowledgementKind` from enum `ProcessActivation` or `FreshnessHead`, `authorityAcknowledgementReceipt:StoreAppendReceipt` | receipt is exactly the current valid FreshnessHead authority record when one exists, otherwise the initial-cut ProcessActivation record; decoding that record's signed inner payload yields a byte-identical `VerifiedEadAdmissionBinding`; no other authority receipt is legal; verify only |
| `CurrentVolumeEnrollment` | `signedVolumeHeadBytes:CanonicalBytes`, `signedVolumeHeadSha256:Sha256`, `authorityAcknowledgementReceipt:StoreAppendReceipt` | exact current runner-signed `chaos.aimock-volume-enrollment-head/v1` plus prior Store acknowledgment; verify only |

Every prerequisite row is verify-only with a complete prior authority/evidence receipt and null append expectation. No-prior/supersession crash prefixes are completed by lifecycle replay before enrollment/activation; an activated recovery plan may never append them late. Recovery cannot create, append, rotate, or sign any authority, key, token, enrollment, activation, freshness/admission decision, death/lock proof, no-prior fact, or supersession. The list is exhaustive; there is no generic repaired or additional prerequisite arm.

The repair-completion `result` union is exact:

| Tag | Exact fields and types | Rules |
| --- | --- | --- |
| `Applied` | `schemaVersion`, `tag:"Applied"`, `resultingReceipt:AppliedEffectReceipt`, `resultingDisposition` (the complete intended disposition object), `requiredFsyncReceiptVector:RequiredFsyncReceiptVector` | disposition is canonical-equal to the plan/intent; receipt identifies only the prior effect; vector is exact and complete, and is empty only for a native journal append |
| `NoOp` | `schemaVersion`, `tag:"NoOp"`, `priorTargetReceipt:StoreAppendReceipt or null`, `priorTargetDigest:Sha256 or null`, `priorTargetHead:JournalHeadBinding or null`, `intendedDisposition` (the complete intended disposition object), `proofReason` enum `AlreadyAtExactDisposition` or `ContentAddressedTargetAlreadyDurable` | each receipt/digest/head value, including null, must be canonical-equal to the indexed plan's corresponding expected slot; proves exact prior state only and claims no filesystem mutation, append, fsync, or resulting effect receipt |

Result selection is fixed by actual effect class. Every operation with `effectClass:"VerifyOnly"`—including unreferenced-T0 retention, exact ingress/body/reference verification, existing rejected/abandoned nonce verification, and existing authority-prerequisite verification—must complete as `NoOp` and cannot carry an effect/fsync claim. `Applied` is legal only after a real `JournalAppend`, `JournalAppendCopyOnly`, or `FilesystemMutation` effect and its resulting receipt; a planned effect that replay finds already exact uses `NoOp{AlreadyAtExactDisposition}`. Disposition/result mismatches are corruption.

`AppliedEffectReceipt` has exactly two arms. `JournalAppliedEffectReceipt` has `schemaVersion`, `tag:"JournalAppliedEffectReceipt"`, `appendExpectation` as exact `JournalAppendExpectation` or `ResolvedJournalAppendExpectation`, and `storeAppendReceipt:StoreAppendReceipt`; actual receipt's journal/prior head/payload digest must equal the materialized expectation and exact appended bytes and must precede completion. `FilesystemAppliedEffectReceipt` has `schemaVersion`, `tag:"FilesystemAppliedEffectReceipt"`, `preEntries:DirectoryEntryIdentity[]`, `postEntries:DirectoryEntryIdentity[]`, `quarantineProof:QuarantineProof or null`, `requiredFsyncReceiptVectorSha256:Sha256`, and `effectSha256:Sha256`; both vectors have identical canonical `(directoryRole, entryName UTF-8)` key order and cover every changed source/destination entry. `requiredFsyncReceiptVectorSha256` must equal the sibling completion vector's `vectorSha256`. Let `E=C({schemaVersion:"chaos.aimock-recovery-nested/v1",tag:"FilesystemAppliedEffectReceipt",preEntries,postEntries,quarantineProof,requiredFsyncReceiptVectorSha256})`; `effectSha256=H(UTF8("cortexkit-chaos-aimock-filesystem-effect/v1") || 0x00 || U32BE(len(E)) || E)`, using the completion's exact `RequiredFsyncReceiptVector`, and `quarantineProof` is non-null only for quarantine. `QuarantineProof` has exactly `schemaVersion`, `tag:"QuarantineProof"`, `sourceEntry:DirectoryEntryIdentity`, `quarantineEntry:DirectoryEntryIdentity`, `contentIdentity:ContentIdentity`, and `fsyncOperationSequences:PositiveU64[]`; sequences are the exact ordered file/source-directory/destination-directory subset of the completion's one required-fsync vector, never independently duplicated receipts, and prove a present no-replace destination plus complete namespace cuts. A failed or missing required fsync cannot be represented by `Applied` or repaired with `NoOp`.

The recovery inventory uses one exact item type per category. Every item has `schemaVersion`, the shown `tag`, and no other common implicit fields:

| Category / item tag | Exact fields and JSON types | Legal disposition and canonical identity key |
| --- | --- | --- |
| `ImmutableBundles` / `ImmutableBundleInventoryItem` | `schemaVersion`, `tag`, `bundleContentIdentity:ContentIdentity`, `bundleFileIdentity:ObservedFileIdentity`, `armT0PublicationReceipt:ArmT0PublicationReceipt`, `responseScriptIdentity:ResponseScriptIdentity`, `sourceT0Receipt:StoreAppendReceipt or null`, `referenceStatus` enum `ReferencedByAcceptedArm` or `Unreferenced`, `legalDisposition` enum `ReferencedT0Retained` or `UnreferencedT0Retained` | null receipt iff unreferenced; sort key `C({tag,contentSha256:bundleContentIdentity.contentSha256})`; duplicates by digest or device/inode are forbidden |
| `IngressBodies` / `IngressBodyInventoryItem` | `schemaVersion`, `tag`, `bodyContentIdentity:ContentIdentity`, `bodyFileIdentity:ObservedFileIdentity`, `auditReferenceReceipts:ReferenceReceiptVector`, `episodeReferenceReceipts:ReferenceReceiptVector`, `legalDisposition` enum `ReferencedIngressBodyRetained`, `UnreferencedIngressBodyRetained`, or `ContradictoryIngressBodyQuarantined` | sort key `C({tag,contentSha256:bodyContentIdentity.contentSha256})`; a quarantined item includes no unresolved live reference in a sealable inventory |
| `HandlerClosures` / `HandlerClosureInventoryItem` | `schemaVersion`, `tag`, `actionId:Id`, `episode:PositiveInteger`, `attempt:Attempt`, `handlerId:Id`, `handlerIncarnationId:Id`, `sourceKind` enum `HandlerClosed` or `ClientDeathAttested`, `proofSha256:Sha256`, `payloadByteLength:U64`, `payloadSha256:Sha256`, `auditReceipt:StoreAppendReceipt`, `terminalReceipt:StoreAppendReceipt`, `legalDisposition` enum `ClosedByExactHandlerClosed` or `ClosedByExactClientDeathAttested` | source/disposition must correspond and payload length/digest must equal `auditReceipt`; sort key `C({tag,actionId,episode,attempt})`; one item per attempt |
| `EpisodeBoundaries` / `EpisodeBoundaryInventoryItem` | `schemaVersion`, `tag`, `actionId:Id`, `episode:PositiveInteger`, `terminalReceipt:StoreAppendReceipt`, `closureReceiptVector:StoreAppendReceipt[]`, `closureReceiptVectorDigest:Sha256`, `closureReceiptCount:U64`, `payloadByteLength:U64`, `payloadSha256:Sha256`, `boundaryReceipt:StoreAppendReceipt`, `retainedSummarySha256:Sha256`, `legalDisposition:"BoundaryDurableAfterAllClosures"` | closure receipts sort by attempt represented by their verified payloads, and payload length/digest must equal `boundaryReceipt`; sort key `C({tag,actionId,episode})`; one item per episode |

`itemCount` and `totalByteLength` are `U64`; total bytes sum bundle/body content lengths or exact closure/boundary payload lengths, as appropriate. Items are sorted by the stated key's canonical UTF-8 bytes and have no duplicate key, content identity, receipt, or file tuple. The `sourceJournalPrefixHeads` object has exactly `schemaVersion`, `tag:"SourceJournalPrefixHeads"`, `authority:StoreAppendReceipt`, `episodes:StoreAppendReceipt or null`, `commands:StoreAppendReceipt or null`, and `audit:StoreAppendReceipt`. `authority` is non-null because enrollment/activation precede recovery; `audit` is non-null because the plan precedes every inventory. `episodes` or `commands` is null only for a documented, replay-proved empty-journal genesis. Every non-null value is the complete latest strictly-prior receipt used to derive the category; synthetic or head-only receipts are forbidden.

The seal's nested vectors are also closed. `AuthorityPrerequisiteVectorEntry` has exactly `schemaVersion`, `tag:"AuthorityPrerequisiteVectorEntry"`, `prerequisite:AuthorityPrerequisiteEvidence`, `authorityReceipt:StoreAppendReceipt or null`, `evidenceReceipt:StoreAppendReceipt or null`, and `disposition:"VerifiedExistingExact"`. Direct authority/acknowledgment variants require their exact authority receipt and null evidence receipt; the three supersession-component variants require null authority receipt and their common supersession receipt as evidence receipt. No append disposition exists; every entry references already durable lifecycle evidence. Entries occur in this exhaustive fixed order: signed volume-head acknowledgment; exactly one of no-prior or supersession; old activation revocation; old sidecar death; old Bun death; lock release; new enrollment; new activation; current freshness; current admission; current volume enrollment. Genesis omits supersession/old-evidence and includes no-prior; non-genesis omits no-prior. No duplicate or additional kind is legal.

| Seal vector | Exact entry fields and validation | Canonical sort/no-duplicate rule |
| --- | --- | --- |
| `terminalSummary` / `TerminalSummaryEntry` | `schemaVersion`, `tag:"TerminalSummaryEntry"`, `actionId:Id`, `episode:PositiveInteger`, `terminalState:TerminalState`, `terminalCause:TerminalCause`, `terminalReceipt:StoreAppendReceipt`, `attemptCount:U64` | sort by `(actionId UTF-8, episode numeric)`; one per episode; state/cause and attempt count verify from replay |
| `handlerSummary` / `HandlerSummaryEntry` | `schemaVersion`, `tag:"HandlerSummaryEntry"`, `actionId:Id`, `episode:PositiveInteger`, `attempt:Attempt`, `handlerId:Id`, `handlerIncarnationId:Id`, `sourceKind` enum `HandlerClosed` or `ClientDeathAttested`, `closureOrDeathReceipt:StoreAppendReceipt`, `proofSha256:Sha256`, `terminalReceipt:StoreAppendReceipt` | sort by `(actionId UTF-8, episode numeric, attempt numeric)`; exactly one closed entry for every attempt and no open status |
| `episodeBoundarySummary` / `EpisodeBoundarySummaryEntry` | `schemaVersion`, `tag:"EpisodeBoundarySummaryEntry"`, `actionId:Id`, `episode:PositiveInteger`, `terminalReceipt:StoreAppendReceipt`, `coveredClosureReceipts:StoreAppendReceipt[]`, `coveredClosureVectorDigest:Sha256`, `coveredClosureCount:U64`, `boundaryReceipt:StoreAppendReceipt`, `retainedSummarySha256:Sha256` | sort by `(actionId UTF-8, episode numeric)`; one per terminal episode; covered receipts equal the complete sorted handler summary subset |
| ordered completion vector / `OrderedRepairCompletionEntry` | `schemaVersion`, `tag:"OrderedRepairCompletionEntry"`, `repairId:Hex32`, `repairIntentReceipt:StoreAppendReceipt`, `repairCompletionReceipt:StoreAppendReceipt`, `resultingDisposition` (complete kind-specific disposition object) | exact plan order, not sorted; one entry per plan repair ID; all receipts are complete prior audit receipts and disposition equals completion result |

All vector digests hash `C(vector)` with their already specified domains. Counts are `U64` equal to vector length. Receipt/payload cross-joins, canonical sort keys, fixed order, and uniqueness are validated before the seal. Every nested journal payload, preview, receipt-bearing object, inventory item, prerequisite entry, summary entry, completion entry, and every union arm in this subsection is mandatory in the shipped production-encoder corpus and exhaustive nested extra/missing/wrong-tag/null/type/value/mutation corpus; an implementation that validates only the outer payload cannot pass the registered recovery-nested-schema gate.

`chaos.aimock-recovery-inventory/v1` has exactly `schemaVersion:"chaos.aimock-recovery-inventory/v1"`, `planId:Hex32`, `recoveryPlanReceipt:StoreAppendReceipt`, `category:InventoryCategory` from the four-literal enum, `items:InventoryItem[]` restricted to that category, `itemCount:U64`, `totalByteLength:U64`, `itemVectorDigest:Sha256`, and `sourceJournalPrefixHeads:SourceJournalPrefixHeads`; it contains no receipt for its own append. `category` is exactly `ImmutableBundles`, `IngressBodies`, `HandlerClosures`, or `EpisodeBoundaries`, with one record of each category. `items` is the complete canonical vector sorted by exact item-identity bytes; each closed item contains identity, byte length, content/frame digest, source receipt if applicable, and legal disposition. Duplicate identities or an item/count/length mismatch are corruption. `sourceJournalPrefixHeads` binds every authority/episodes/commands/audit prefix used to derive that category. An inventory payload summarizes only source prefixes and items that exist before its own append; it contains no receipt for its own append and no earlier inventory may include a later inventory. Its complete externally returned `observedRecordReceipt` is a mandatory seal input, never a payload self-field. `finalAuditReceipt` is observed only after all four inventory records are durable, so no inventory includes itself and the seal remains acyclic.

For each recovery payload, let `P = C(payload)` and use `H(UTF8(domain) || 0x00 || U32BE(len(P)) || P)`, where `domain` is respectively `cortexkit-chaos-aimock-recovery-plan/v1`, `cortexkit-chaos-aimock-repair-intent/v1`, `cortexkit-chaos-aimock-repair-completion/v1`, or `cortexkit-chaos-aimock-recovery-inventory/v1`; this payload digest is recomputed for evidence but is not a self-field. Journal `frameDigest` and head chaining remain exactly section 5.5.3.1. `itemVectorDigest = H(UTF8("cortexkit-chaos-aimock-recovery-inventory-items/v1") || 0x00 || U32BE(len(C(items))) || C(items))`. The seal's ordered completion vector consists, in plan order, of the exact `OrderedRepairCompletionEntry` objects in section 5.5.5.1; its digest is `H(UTF8("cortexkit-chaos-aimock-repair-completion-vector/v1") || 0x00 || U32BE(len(C(vector))) || C(vector))`.

`chaos.aimock-safe-prefix-recovery-completed/v1` is the sole recovery-completion seal. The new sidecar owns it and appends it to `aimock-authority.v1.jsonl` under `receiver.lock` only after the complete recovery audit sequence. Its closed required field set is:

```text
schemaVersion: literal "chaos.aimock-safe-prefix-recovery-completed/v1"
tag: literal "SafePrefixRecoveryCompleted"
campaignId: Id; pvcUid: Id; volumeHandle: OpaqueId
volumeGeneration: PositiveU64; volumeEnrollmentHeadDigest: Sha256
oldReceiverEnrollmentDigest: Sha256 or null; oldProcessActivationDigest: Sha256 or null (both null only at genesis)
newReceiverEnrollmentDigest: Sha256; newProcessActivationDigest: Sha256
priorAuthorityReceipt: StoreAppendReceipt
finalEpisodesHead: JournalHeadBinding; finalCommandsHead: JournalHeadBinding; finalAuditReceipt: StoreAppendReceipt
recoveryPlanReceipt: StoreAppendReceipt
orderedRepairCompletionVectorDigest: Sha256; orderedRepairCompletionCount: U64
immutableBundlesInventoryReceipt: StoreAppendReceipt
ingressBodiesInventoryReceipt: StoreAppendReceipt
handlerClosuresInventoryReceipt: StoreAppendReceipt
episodeBoundariesInventoryReceipt: StoreAppendReceipt
authorityPrerequisiteVector: AuthorityPrerequisiteVectorEntry[]
terminalSummary: TerminalSummaryEntry[]; handlerSummary: HandlerSummaryEntry[]; episodeBoundarySummary: EpisodeBoundarySummaryEntry[]
pendingRepairCount: literal "0" U64; noPendingRepairs: literal true
```

`priorAuthorityReceipt` is the complete prior authority `StoreAppendReceipt` immediately before the seal's own append. `finalEpisodesHead:JournalHeadBinding` and `finalCommandsHead:JournalHeadBinding` require their fixed journal IDs and may be canonical zero genesis only after replay proves the journal empty; otherwise each equals the projection of the latest complete prior receipt. `finalAuditReceipt:StoreAppendReceipt` is non-null and identifies the audit frame after every plan, intent, completion, and inventory record. No synthetic episodes/commands receipt exists. `recoveryPlanReceipt` must completely identify the one plan frame. The ordered completion count must equal the plan intent count and its digest must recompute from every exact intent/completion receipt in plan order. Each complete inventory receipt must identify the sole matching category record and its source-prefix/item-vector digest must verify. `authorityPrerequisiteVector` contains exactly the fixed-order `AuthorityPrerequisiteVectorEntry` arms and receipt/null rules in section 5.5.5.1 for the applicable signed volume-head acknowledgment, no-prior proof or `ReceiverSuperseded`, old revocation/death/lock-release evidence, new enrollment, activation, current freshness/admission/volume enrollment, and every applicable verified prerequisite. The three summaries contain exactly their tagged section 5.5.5.1 entries for every episode terminal/cause, every handler attempt and closure/death proof, and every `EpisodeBoundary`. The seal contains no field for its own receipt or resulting authority head; only a subsequent lifecycle-readiness frame may reference the Store-observed seal receipt.

The subsequent `chaos.aimock-authority-readiness/v1` uses only the exact ordered payload/envelope table and artifact-specific atomicity in section 5.5.3.7. Its immediate `priorAuthorityReceipt` and `recoverySealReceipt` are the same complete observed seal receipt; every current lifecycle/head/EAD/volume join verifies under `receiver.lock`. It has no own append receipt/head, and only the external post-fsync readiness receipt permits `authority.sock` bind; mismatch or expiry leaves both listeners closed.

Before constructing the plan, recovery derives the complete canonical intent list from replayed bytes. It then executes exactly the plan/intent/effect/completion/inventory order above and recomputes all final vectors before the seal. The exhaustive work is:

- Reconcile every orphan temporary name by validating its bytes and intended content-addressed destination, atomically retaining or quarantining it, and fsyncing the file and parent directory. Every unreferenced immutable T0 bundle is retained byte-for-byte with an exact `UnreferencedT0Retained` disposition; recovery never deletes or silently adopts it.
- Classify every T0/P0/P0-abandoned/T1/T2/T3 prefix. P0 may complete the exact T1 only under the same live incarnation/activation/freshness and exact prior cut; otherwise recovery writes the nonce-reserving exact-request `CommandPreparationAbandoned`. A durable abandonment remains unaccepted and is replayed with same-bytes return/different-bytes conflict. T1 repairs exact T2/T3, T2 repairs exact T3, and T3 is copied unchanged; recovery never parses/reserializes historical command-record, attestation, result, Arm, or authority bytes and never signs. A dependent consumer intent materializes its new T2 or T3 wrapper exactly once from those copied exact historical bytes plus the actual prior receipt under the closed recipe; a second materialization, changed historical byte, changed effect, or invented acceptance is corruption.
- Reopen every prior Armed T0 through the preopened safe directory descriptor, require exact `ArmT0PublicationReceipt` identity/metadata equality, and recompute `armCommandBundleSha256` plus all four response identity fields. Terminalize every recovered `Armed`, `Held`, or `ReleaseAuthorized` episode as `Abandoned{CrashRecoveredBeforeDelivery}`. Terminalize `AbortAuthorized` without its proof-bearing `Aborted` frame as `Abandoned{CrashRecoveredBeforeAbortTerminal}` backed by old-sidecar death and exact closure proof. Terminalize `DeliveryStarted` without terminal as `DeliveryAmbiguous{CrashRecoveredAfterDeliveryStarted}`. Never redeliver or claim abort success.
- Give every live or dead handler attempt one exact closure or enrolled death proof. Only after all attempts for a terminal episode are closed may recovery append its one `EpisodeBoundary`; duplicate, premature, missing, or post-boundary closure is corruption.
- Reconcile every ingress body with its immutable path/digest/length and every ingress/audit/episode reference in both directions. Reconcile every authenticated `CommandRejected` nonce burn and every abandonment conflict reservation; malformed unauthenticated input reserves nothing.
- Verify the full authority chain, runner volume ledger, current admission/freshness, revocation, supersession, old/new enrollment and activation, all command/episode/audit chains, every historical recovery plan/intent/completion/inventory payload plus its externally reconstructed receipt prefix, and every evidence join. No partial repair is readiness: any failed intent, pending repair, unresolved handler, unmatched inventory item, head regression, or vector mismatch omits the seal and keeps both listeners closed.

| Crash window or durable prefix | Required recovery disposition before the seal |
| --- | --- |
| orphan temp or T0 publication | Reconcile and fsync names/directories; retain each valid unreferenced immutable T0 with exact disposition; never accept it. |
| pre-P0 | Apply no reducer/effect and reserve no nonce/ordinal/state; retain authenticated input evidence only. |
| P0 without T1 | Complete exact T1 only under the same live authority cut; otherwise append/fsync exact-request `CommandPreparationAbandoned`, conflict-reserving its nonce without acceptance. |
| P0-abandoned | Same nonce/same exact bytes returns the persisted abandonment result bytes without reconstruction; same nonce/different bytes conflicts; retry requires a newly signed fresh nonce. |
| `CommandRejected` audit nonce burn durable, or rejection incomplete | Preserve and reconcile the exact authenticated request bytes, nonce, rejection result bytes, and external audit receipt under planned intents; the rejection payload never contains its own receipt. Same nonce/same bytes returns the exact rejection, same nonce/different bytes conflicts, and no accepted ordinal/state/effect is created. |
| `CommandPreparationAbandoned` conflict reservation durable, or its recovery intent/completion incomplete | Preserve the exact authenticated nonce, request bytes/digest, abandonment result bytes/digest, and external audit receipt; reconcile the exact audit intent/completion under the current plan, and never accept a payload-carried current receipt. Same nonce/same bytes returns the exact persisted abandonment, different bytes conflict, and retry requires a newly signed fresh nonce; no accepted ordinal/state/effect is created. |
| T1 without T2 | Verify P0 and the actual physical T1 receipt, then copy exact historical bytes/joins into T2 and T3 without new signing or effect. |
| T2 without T3 | Verify exact P0/T1/T2 and copy exact prepared result/attestation into T3. |
| T3 before acknowledgement | Return exact stored result and attestation only on a legal retry; do not execute, parse, append, or sign again. |
| `Armed`, `Held`, or `ReleaseAuthorized` without terminal | Append `Abandoned{CrashRecoveredBeforeDelivery}`, close/prove every attempt, then append `EpisodeBoundary`. |
| `AbortAuthorized` without proof-bearing terminal | Append `Abandoned{CrashRecoveredBeforeAbortTerminal}` with old-sidecar death proof and exact handler identity, complete each handler closure proof, then append `EpisodeBoundary`; never append `Aborted`. |
| `DeliveryStarted` without terminal | Append `DeliveryAmbiguous{CrashRecoveredAfterDeliveryStarted}`, close/prove every attempt, then `EpisodeBoundary`; never redeliver. |
| terminal before all handler closures | Preserve the terminal, complete exact closure/death proofs, then append one `EpisodeBoundary`. |
| ingress body durable without matching audit/episode reference, or audit reference without the exact body | Reconcile both directions under planned intents; retain exact valid bytes at their immutable identity or quarantine contradictory bytes with exact disposition. No recovery seal is legal until body/path/length/digest and every audit/episode reference match exactly. |
| handler closures durable without `EpisodeBoundary`, or boundary premature/duplicate | Append exactly one boundary only after every handler closure/death proof is durable. A premature, duplicate, or post-boundary closure is corruption, and the recovery seal remains blocked. |
| recovery plan or intent before effect | A replacement replays the exact prefix, creates a new plan that names the incomplete artifact, and either proves exact no-op or executes one legal disposition after a fresh intent; it never fabricates completion under the dead activation. |
| effect fsynced without repair completion | Reconcile the observed result against the old intent in the new plan, append a completion for the new reconciliation intent only after all proof fsyncs, and preserve the incomplete historical pair. |
| some completions or inventories durable without seal | Verify every receipt and final source prefix, explicitly reconcile the incomplete prior recovery attempt in the new plan, write all four current inventories, and seal only the new complete attempt. |
| all repairs complete before recovery seal | Recompute every final receipt/inventory/summary, append and fsync one recovery seal, and let only later readiness reference its observed receipt. |
| recovery seal durable without readiness receipt, or readiness attempted without the exact observed seal receipt | Do not rewrite or duplicate the seal. A later readiness frame may reference only that exact complete observed seal `StoreAppendReceipt`; missing, mismatched, or premature readiness is rejected and both listeners remain closed. |

Recovery and public evidence retain the signed volume-head envelopes, sidecar Store replay/head receipt, independent host-witness head attestation, supersession envelope, authority and Store heads before and after recovery, exact recovery-plan audit receipt, every intent/completion audit receipt and required-fsync proof, all four inventory payloads and observed audit receipts, canonical completion vector, final audit receipt, seal bytes plus subsequent observed receipt, rejected and abandoned nonce indexes, every handler closure/death proof, every terminal and boundary, P0/T1/T2/T3 post-fsync receipts, exact inner/attestation/result bytes, all authority digests, and response/received-byte evidence. `SET` consumes the terminal/handler/boundary summaries and rejects false abort success; `BYT` recomputes every arm pointer and inventory digest; `FEN` requires non-regressing volume generation/head and the exact supersession/recovery ordering.

Adversarial conformance deploys the exact rendered two-container topology on real x86_64 and aarch64 Linux kernels. It asserts `shareProcessNamespace:false`, separate PID namespaces, exact sidecar `65532:65532` and Bun `65531:65531`, `supplementalGroups: []`, `supplementalGroupsPolicy: Strict`, `enableServiceLinks:false`, exact node name/UID/architecture binding, all three fixed per-container Localhost seccomp basenames with architecture-specific staged-byte and runtime-loaded digest equality, and `capabilities.drop:[ALL]`. For `authority-run-init`, it additionally proves an empty reviewed image-config `Env`, absence of both manifest `env` and `envFrom`, `argc == 1`, and that varied unavoidable OCI runtime-environment bytes are cleared without any environment read and yield identical behavior. It proves the init's pre-mutation `no_new_privs` plus TSYNC second filter before its compiled CHOWN-only mutation. From Bun it attempts `/proc/<sidecar-host-pid>/root`, every visible `/proc/<pid>/fd/*`, maps and memory reads, `signal`/`kill`, `ptrace`, and `process_vm_readv`/`process_vm_writev`; it also mutates requested UID and supplemental-group settings and proves rendered/admitted manifests reject the drift. Every direct sidecar attempt fails. A same-UID dumpable positive-control process deliberately launched in Bun's namespace must succeed under the separately permissive conformance seccomp profile, proving the kernel path is live; that profile is never admitted in production.

The independent signed negative corpus includes all existing enrollment, activation, marker, campaign, host-witness, boot, Pod/container, executable, challenge, admission-head, and freshness mutations plus these mandatory corruption cases:

| Mutation or illegal order | Required result |
| --- | --- |
| volume ledger signature, prior digest, sequence, generation, `everEnrolled`, PVC identity, provisioning/marker/admission join, regressed authority/Store head, Store replay receipt/head attestation mismatch, or any runner Store open/read/replay/repair/write attempt | quarantine before enrollment, activation, recovery seal, readiness, or listener bind |
| wiped PVC, pre-enrollment restore, or older snapshot under a current `everEnrolled:true` or higher-generation/head ledger | never issue no-prior proof or re-genesis; quarantine |
| supersession old enrollment/activation/revocation/head, Bun/sidecar death, lock-release proof, new challenge, campaign, or volume generation | reject before `ReceiverSuperseded` or new enrollment |
| `ReceiverSuperseded` before new-sidecar lock acquisition/full replay, or written by old sidecar/runner | reject; zero new Store bytes from the unauthorized writer |
| recovery plan pre-head/root, plan order/ID/kind/target/precondition/disposition, forbidden `planDigest`, or observed plan receipt | reject the plan or seal; no unplanned effect and no readiness |
| repair intent plan/repair/precondition/operation join, effect before durable intent, completion before required fsync, wrong Applied/NoOp proof, duplicate repair, or intent/completion receipt | preserve the exact prefix, omit the seal, and keep both listeners closed |
| recovery inventory category/order/item/count/bytes/vector digest/source-prefix head, own/later-record inclusion, missing/duplicate category, or observed audit receipt | reject inventory/seal as corrupt or self-referential; no readiness |
| recovery seal prior authority receipt, genesis-capable final episodes/commands head bindings plus non-null final audit receipt, plan identity, ordered completion vector digest/count, inventory receipt, prerequisite, terminal/handler/boundary summary, or pending-repair flag | refuse readiness and both listeners |
| recovery seal carrying its own receipt or any component of that receipt, final audit receipt before all recovery audit records, readiness omitting the observed seal receipt, or a seal before a repair/closure/boundary/fsync completes | reject as cyclic, premature, or incomplete |
| mutated/missing Armed bundle, symlink, caller-supplied arm pointer, or response identity drift at Arm/Release/Abort/provider/delivery/replay/evidence/C12/duplicate | corruption; no transition, return, or readiness |
| `Aborted` without the complete embedded proof, with a wrong `AbortAuthorized` prior receipt/handler, or preceded by a separate abort-completion frame | reject the terminal and refuse readiness |
| abandoned preparation same nonce/different bytes, same bytes with rebuilt abandonment, or retry using the abandoned nonce | conflict or exact stored abandonment only; no accepted ordinal/state/effect |
| missing/duplicate/premature `EpisodeBoundary`, unresolved handler, orphan temp, ingress/audit mismatch, missing rejection burn, or partial repair | omit recovery seal and keep admission closed |

For every negative, the harness proves the exact allowed prefix, zero unauthorized authority/Store/audit bytes, no `AuthorityReady`, no `authority.sock` or public listener, and retained corruption evidence. It also covers both stream sockets, framing/ancillary-data cases, hostile peers, runner loss, every crash row above, restart revocation/quiescence, exact result bytes, and arbitrary Bun network writes that remain non-authoritative without sidecar receipt/script/terminal joins.

## 6. Container image and binary provenance

The authenticated external campaign runner is the intended provenance and admission trust root. The in-cluster controller cannot choose or attest the image, manifests, paths, probes, source/build claims, or campaign admission. The design adds no Sigstore or OIDC dependency and claims no independent attestation of the runner: runner admission signatures delegate its decision to RBAC-less receivers. Ordered supporting trust is reviewed policy/recipe and protected workflow; authenticated GitHub API run/artifact identity and exact-archive digest; release builder until immutable OCI digest emission; the authenticated runner and runner-owned host state; registry content addressing; authenticated SSH/local root host control and containerd socket; enrolled host-witness; and runner-provisioned executor key and campaign CA. Campaign YAML, local manifests, mutable refs, Pod status, image-local attestations, agents, and controller are untrusted provenance inputs.

The runtime image contains only measured artifacts, runtime libraries, pinned model assets, the chaos harness, `/opt/cortexkit/source-lock.json`, and `/opt/cortexkit/artifacts.json`. It does not contain source checkouts or any claim about its own final digest. Build credentials use exact-checkout credentials or BuildKit secrets and never enter an image layer. Until CRI conformance proves OCI index and platform resolution, release and admission permit only one `linux/amd64` manifest, never a multi-platform index.

### 6.0 Probe authority, and where probes execute

Producing `artifacts.json` requires executing probe binaries, so the authority to run them is stated here as a **predicate over checkable properties, never as the name of a workflow**. Probe authority requires all three: **deliberate gated invocation** (an operator act, not a push side effect), **immutable source access** bound to the reviewed commit, and **execution on a protected Linux runner matching the deploy class**. The `chaos-foundation` privileged job satisfies all three today, and that is a current observation rather than a definition: **if any property ever leaves that job, the authority leaves with it**, and a different surface holding all three qualifies without amendment. A second workflow whose only distinction is its name adds no property and therefore adds no authority.

Invoking authority is not the measurement environment, and conflating them silently corrupts the artifact. `artifacts.json` records probe results that are **baked into the image**, so each measured result is a claim about the binaries *as the image carries them*. A probe executed on the bare runner measures host-linked binaries: identical bytes, different runtime surface — different libc, different paths, different resolution — so its result describes an environment the artifact never ships in. **Probes therefore execute inside the image build itself**, either in a build stage or against a container instantiated from the staged image, while the privileged job remains the invoking authority that admits the build. This fixes the build order: the manifest compiler is authored first because it defines the staging layout probes run against, and the build recipe implements that layout second. A recipe written first can only guess a layout the compiler has not yet fixed, and the contradiction surfaces only once both exist.

#### 6.0.1 Probe minter seam

The build recipe invokes the probe minter and the manifest compiler consumes its output, so the seam between them is fixed here rather than discovered by whichever is written second. **The minter runs inside the image build** with the staged tree as its working root and writes exactly one file, `sandbox-probe-results.json`, recording for each binary artifact its reviewed `id`, the staged bytes' SHA-256, the exact argv `["--version"]`, and the captured output. **The manifest compiler CLI consumes that file as its fourth argument**, `bun scripts/compile-chaos-manifest.ts <runtime-image-policy.yaml> <source-lock.json> <artifact-measurements.yaml> <sandbox-probe-results.json> <artifacts.json>`, and the file is an untrusted input: the library re-derives each staged digest and admits a probe result only when its recorded digest matches the bytes the compiler itself measured, which is what turns a plain JSON record into a `VerifiedSandboxProbeResult`. Nothing outside that verification may mint one, and the recipe never writes `artifacts.json` directly.

Until the minter exists, no caller can construct a probe token, so `compileArtifactManifest` refuses every binary artifact and **its success path for binaries is unreachable from any test** — today every test supplies an empty map and asserts the refusal. That is a coverage property, not merely a missing feature: a suite whose cases all share one expected outcome cannot distinguish a correct implementation from a constant function returning that outcome. The minter is therefore what makes the compiler's main path falsifiable, and the first artifact it must produce is a passing case that fails when the compiler's digest join is broken.

#### 6.0.2 Sidecar probe contract

The chart execs `chaos-aimock-authority readiness` every two seconds and `chaos-aimock-authority liveness`
every five, and the design had said nothing about either, which is what licensed the chart to invent two
subcommands the binary does not implement. As shipped, `main` ignores argv entirely and runs the sidecar,
so **a readiness probe would start a second sidecar every two seconds**, each contending for the receiver
lock. The contract is therefore fixed here rather than inferred from the yaml.

**Both probes are clients of the authority socket and touch the Store on no path.** This is not a
preference for the cheaper implementation: a probe against a process holding an exclusive fcntl+flock pair
is where a plausible implementation does damage, because closing any descriptor for that inode drops every
fcntl lock the process holds on it, so a probe that merely opened the lock file would **drop the live
sidecar's lock while reporting healthy**. Connecting to the socket the sidecar already serves concurrently
is the only probe shape whose safety does not depend on its author remembering that rule — it is
side-effect-free by construction rather than by care. Re-deriving readiness by reading the authority head
from disk is rejected for the same class of reason: it needs no new protocol but would report ready for a
sidecar that had died holding a fresh head.

**The readiness reply is served from the sidecar's live in-memory lifecycle state and is never re-derived
from Store bytes on the reply path.** When the serving loop answers from state it already holds, the
verdict and its freshness are the same fact; any re-read reintroduces the gap between what was true when
the bytes were written and what is true when the answer is given.

**Liveness and readiness fail independently, and the distinction is the point.** A socket that answers
`not ready` is ALIVE — liveness green, readiness red — because an unready-but-alive sidecar that is killed
and restarted never becomes ready. Liveness is red only when the socket refuses connection or times out.
Both arms are chart-level obligations, not implementation details: a deliberately-unready sidecar must show
readiness red with liveness green, and a killed sidecar must show both red.

**The endpoint is a dedicated probe socket, `/run/cortexkit/chaos-aimock/authority-probe.sock`, and not
either existing socket.** Overloading the Bun authority socket was rejected because it serves one
authenticated peer at a known uid: adding a second uid's traffic every two seconds turns the
peer-credential check from a security property into an obstacle that someone eventually weakens "for the
probe", which is how a narrow surface widens. Adding a status verb to the authority protocol was rejected
from the other side — a formally gated wire contract growing a verb for kubelet's convenience prices probe
plumbing into every future gate review.

The probe socket is **served by the same process from the same in-memory lifecycle state**: it is a second
window onto one state, never a second state. Its protocol is **request-less** — the probe connects, the
sidecar writes one line (the readiness verdict and the lifecycle phase name) and closes. **Connection is
the question**, so there is no message vocabulary to version and nothing a malformed client can inject,
and the liveness arm falls out for free: connect-refused or timeout is dead, anything served is alive. It
inherits the ruled socket topology, `65532:65531` mode `0660`, with the probe already running inside that
ownership per the chart's `runAsUser`. It is **not an authority client anywhere** — no lease, no lock, no
journal touch — held to the same zero-callers-into-Store discipline as the probe paths themselves. Its
distinct name exists so the stale-node sweep can cover it; whatever performs that sweep must match
`authority-probe.sock` explicitly if its matcher is name-anchored rather than directory-wide, since a
surviving probe socket from a dead sidecar would answer as ALIVE.

**Argv is a closed vocabulary: exactly `readiness` and `liveness`, with anything else refusing loudly to
stderr and exiting 64.** The defect this replaces generalises beyond the two subcommands — an entrypoint
that ignores argv converts every probe misconfiguration into a lock-contending process, so a typo in a
probe command must fail as a probe rather than silently succeed as a second sidecar.

#### 6.0.3 Bun listener component contract (draft for ruling)

The chart defines the `bun-listener` container and the design defines its interfaces, but nothing yet says
what the program does. This subsection specifies the component so it can be reviewed and then built. It is
a draft: parts of it cannot be settled until the design's own contradictions and gaps below are ruled on,
and it resolves none of them.

**How to read this subsection.** Every statement carries exactly one label:

- **[INHERITED Lnnn]** restates something the design or chart already says, with the line cited.
- **[NEW Dn]** is a decision this subsection proposes and that needs a ruling. The alternatives considered and
  the reason for the choice are given with it.
- **[OPEN On]** is blocked on a contradiction or gap in the design. Candidates are listed with their costs, and
  where there is a lean it is labelled as a lean. No side is chosen.

**Numbering.** The NEW decisions are numbered D1-D20 with gaps. D10, D12 and D13 were promoted to OPEN O7
(the 8080 wire contract), D11 to OPEN O11 (which malformed traffic leaves no audit fact), and D18 to OPEN O12
(shutdown coordination). Their earlier proposals survive as candidates inside those items. No decision is
missing: the remaining NEW decisions are D1-D9, D14-D17, D19 and D20.

Citation base: a bare `Lnnn` is a line of this file as it stands with this subsection in place. Chart lines
are cited as `charts/chaos-aimock/templates/chaos-aimock.yaml` Lnn, and compiler lines as
`src/chaos/network-compiler.ts` Lnnn.

##### 6.0.3.0 Open items needing a ruling

| ID | Question | Lines in conflict or silent | Blocked until ruled |
| --- | --- | --- | --- |
| O1 | How does Bun establish its authority session: how does it obtain and present the `ProcessActivation` bytes and challenge? | L119, L299 vs. L327, L373, L597, L880; L383 and L907 deliver activation to the sidecar over the runner channel, and no line gives Bun a route to it | lifecycle phase `Authenticating` (6.0.3.2); therefore every forwarded operation (6.0.3.6-6.0.3.7) and the `Serving` readiness state |
| O2 | Where does Bun's 7445 mTLS private key and certificate come from? | L3043, L3087, L3109 vs. L303, L299, `charts/chaos-aimock/templates/chaos-aimock.yaml` L48 and L166-170 | binding 7445 (6.0.3.5), NEW D17, 7445 control (6.0.3.7); therefore readiness |
| O3 | Which peers may connect to 7445: the controller only, or also the external runner? | L3109 vs. `src/chaos/network-compiler.ts` L154-155 | the client-identity rule of NEW D17 |
| O4 | How is the Broca client-side observer evidence that `CompleteDelivery` requires obtained? | L465, L476, L889 require it; no line defines a channel to Bun | sending `CompleteDelivery` (6.0.3.6 step 7), so no episode reaches `Delivered` through the listener |
| O5 | What is the 7445 wire protocol? | L3109 and L3186 describe only its role; no schema, framing or cap is defined for 7445 | 7445 framing (6.0.3.7); the operation set, NEW D15, does not depend on it |
| O6 | What bounds Bun's wait for `AuthorityReady`, and what happens to an activation signed for a Bun process kubelet then restarts? | `charts/chaos-aimock/templates/chaos-aimock.yaml` L158-165 (startup budget 30 x 2 s) vs. L731 and L681 (activation binds `bunProcess` host PID/start and container start) and L369; no line bounds the sidecar's time to `AuthorityReady` | a chart and lifecycle ruling; NEW D8's retry is bounded only through this ruling |
| O7 | What is the 8080 HTTP wire contract: HTTP version, connection reuse, read deadlines, exact response headers, and what bytes (if any) a caller gets when there is no approved delivery? | L3088 says only "`8080/TCP` HTTP"; L872 and L887 define the forwarded fields, not the HTTP surface; L289 and L476 constrain delivery bytes only | 6.0.3.6 connection handling and every reply to a provider caller; formerly D10, D12, D13 |
| O8 | Where does `authoritySessionId` come from? | L880 requires it on every request; no line defines who mints it or how Bun learns it; `InspectSuccess` (L896) does not carry it | every Bun request; ruled together with O1 |
| O9 | How does Bun obtain `replacementEligibilityReceipt` for attempt-2 `BeginDelivery`? | L888 requires it for attempt 2; it arrives on the runner channel (L386, L907); none of the seven responses (L892-903) exposes it | C12 attempt-2 delivery |
| O10 | Which receipt is `BeginDelivery`'s `authorizedPriorReceipt`, and from which response does Bun take it? | L888, L865 ("exact Held replacement or ReleaseAuthorized"), L271, L287, L896, L900 | 6.0.3.6 steps 5-6, therefore every delivery |
| O11 | Which malformed provider requests may Bun reject locally, leaving no audit fact? (formerly D11) | L285 ("Every provider ingress first durably spools its raw body and appends its audit fact") and L874 (audited `InvalidMethod`, `InvalidTarget`, `HeaderPolicyRejected`) vs. L887 (enum-typed `method`, bounded `rawTarget`); the only unaudited carve-out the design grants is over-4-MiB input (L874) | 6.0.3.6 local rejection, and what the audit stream (and so the checkers) can see |
| O12 | How does a SIGTERM drain end open handlers and cut writes, and in what order? (formerly D18) | L289 and L272-273 (terminal durable before the handler is closed) and L876 (`ServiceShutdown` needs `shutdownEvidenceSha256`, whose source is undefined) vs. `charts/chaos-aimock/templates/chaos-aimock.yaml` L99 (30 s grace) and L371 (the sidecar may close the Bun socket first) | the `Draining` phase (6.0.3.2) and exit code 0 vs. 69 on rollout |

**Settled during review: L383 is a runner-channel frame.** The row sits in the table headed "Runner-channel
frame" (L375). L373 says those frames "are not Bun operations", and L907 lists
`ProcessActivation/SingleSignerEnvelope` as a member of the runner-event union. Activation therefore reaches
the sidecar from the runner, before readiness, and never from Bun.

**O1: Bun session establishment.** The two sides, verbatim:

- L299: "Bun connects only after `AuthorityReady`, echoes the fresh challenge, and presents the exact
  host-witness-signed `ProcessActivation` bytes plus its digest." L119: "the sidecar accepts only a
  host-witness-signed `ProcessActivation` plus a fresh connection challenge".
- L373: "The Bun socket exposes seven Bun operations, all bounded, versioned, request-ID-bearing, canonical,
  and path/FD-free." L597: "exactly the seven request/response pairs in the operation table above, plus the
  separately listed runner-channel frames". L880: "Every recognized Bun request begins, in order, with its
  exact schemaVersion, `operation` literal, `requestId:PositiveU64`, `authoritySessionId:Hex32`,
  `receiverEnrollmentDigest:Sha256`, `processActivationDigest:Sha256`, `freshnessHeadDigest:Sha256`,
  `admissionHeadDigest:Sha256`, `volumeEnrollmentHeadDigest:Sha256`". L327: "After bind, an unrecognized type
  or a recognized type carrying any other schema is rejected by the same absence before operation-specific
  parsing or side effects."

None of the seven operations (L460-466, L884-890) is a handshake. Every request already presupposes a
session ID and current head digests (L880), so no operation can bootstrap them; `Inspect` cannot, because it
carries the same prefix. The activation binds Bun's own host PID/start (L731), which Bun cannot observe
from inside its PID namespace (L119), and it reaches the sidecar from the runner (see "Settled" above).
Candidates:

- (a) Add an eighth Bun operation for session setup. Cost: amends the closed seven-operation wire (L373,
  L597, L880, the L892 response list, the L905 error matrix, the L617 corpus wording) and the
  `SUBCONSCIOUS-aimock-operation-wire` gate (L911). L880's uniform prefix and L373's per-operation activation
  recheck cannot apply to the frame that creates the session, so it needs an exemption. It also runs against
  6.0.2's reasoning that a gated wire should not grow verbs (L1333-1335).
- (b) The sidecar pushes the activation bytes it received from the runner to Bun, and Bun echoes them.
  Objection: `SO_PEERCRED` PID "can be unmapped or zero and is never authority" (L299; L119), so the echo
  proves only that the peer can read the socket, and L299's "presents" becomes circular.
- (c) Drop Bun's presentation entirely. The sidecar binds the session to the activation it already verified
  (L383), with `SO_PEERCRED` UID/GID as the only connection-local check. Objection: L119 forbids treating a
  peer credential as identity, and nothing then ties this connection to the activated process.
- (d) A **non-operation, separately classified session-setup exchange** on the existing `authority.sock`,
  keeping seven application operations. Precedents: L373 already classifies runner-channel frames as "not
  Bun operations" that "do not increase the command operation count", and L301 already has a
  "Bootstrap/session/control-setup" frame class capped at 1 MiB. Costs common to both sub-variants: new
  schema constants in the L327 closed mapping and its startup self-check; a row in the L329-341 cap
  registry (absence is rejection, L343); a row in the family table ending at L597; one sentence at L373/L880
  saying the exchange precedes `requestId` 1. The reviewers split on how the activation bytes are handled,
  and both sub-variants are recorded without choosing:
  - (d1) The exact activation bytes reach Bun by **host-witness one-shot local delivery**, on the pattern
    L124 uses for in-pod components ("accept only one-shot local deliveries from the enrolled
    host-witness, bound to its current head and the exact receiver incarnation"). Bun then presents bytes,
    digest and challenge echo as L299 requires, and L119/L299 stay unedited. Objection: Bun has no hostPath,
    runner socket or writable mount (L119, L295; `charts/chaos-aimock/templates/chaos-aimock.yaml`
    L166-170), so this needs a new, ruled Bun-side ingress for host-witness, plus corpus and gate entries.
    The order of challenge issuance on the Bun connection relative to host-witness signing (L731 binds the
    challenge) must also be fixed.
  - (d2) Bun presents **only the activation digest plus the challenge echo**. The sidecar already holds the
    exact signed bytes from the runner channel (L383, L907), so presenting them again adds no authority.
    The exchange would be a server banner carrying `authoritySessionId` and the current head digests (see
    O8), then a client echo. Objection: it rewords L119 and L299 ("presents the exact ... bytes" becomes
    "presents the activation digest"), which changes the connection-binding contract. And because
    `SO_PEERCRED` PID is unmapped (L119), the digest-plus-echo binds the connection only as strongly as
    possession of the socket.

- (e) **Host-witness-attested ephemeral Bun key with proof of possession** (a reviewer's candidate). Bun
  generates a key pair in memory; host-witness, which observes Bun's host PID/start (L299), attests the
  public key inside or beside the activation; in the session-setup exchange Bun signs the sidecar's fresh
  per-connection challenge with that key. This makes a digest-only presentation sound, because the proof is
  something only the activated process holds, not something any socket user can echo. Cost: a key field in
  the activation schema (L731), a signature step in the exchange, and host-witness attestation work. It
  shares the Bun-to-signer path with O2 candidate (d).
- (f) Make the PID mappable (`shareProcessNamespace` plus an NSpid field in the activation). **Foreclosed**:
  the chart pins `shareProcessNamespace: false` (`charts/chaos-aimock/templates/chaos-aimock.yaml` L98,
  annotated at L46) and the design requires it (L295).

**The fork under (d1)/(d2)/(e).** The `SO_PEERCRED` objection does not discriminate between them: in every
variant the peer PID is unmapped or zero and never authority (L119). What differs is what the connection
proves. (d2) proves only that the peer can use the socket (UID/GID 65531 on the `0660` socket, L295) and
answers a fresh challenge. (d1) adds possession of a delivered bearer artifact, which binds the connection
to the activated process only if the delivery is exclusive to that process incarnation. It also has an
ordering defect: L731 signs `challengeBase64` into the activation before Bun connects, so the signed
challenge cannot be the fresh per-connection challenge L299 demands. (e) binds the connection to the
activated process by construction. So the ruling is: must the session come from the exact activated
process, or from any process allowed to use the socket?

Lean (not a decision): (d), a non-operation exchange. No lean between (d1), (d2) and (e); the reviewers
split.

**O2: 7445 credential source.** Verbatim: L3087 "| `chaos-aimock-control` | ClusterIP | exact
chaos-aimock Pod | `7445/TCP` mTLS | all |"; L3043 "The runner provisions campaign mTLS identities" and
"mTLS is transport authentication, not action authority". Against: L303 "Bun receives only that directory,
never the Store, marker, runner socket, campaign journals, or receiver lock";
`charts/chaos-aimock/templates/chaos-aimock.yaml` L166-170 gives Bun exactly one mount, `authority-run`,
`readOnly: true`; the same file's L48 annotates its contents `unix-socket-only`, and L90 sets
`automountServiceAccountToken: false`; L299 "Neither handshake carries a path, FD, keyring object, private
key, boolean verdict, or new root." No admissible channel remains for a TLS private key. Candidates:

- (a) A read-only Secret volume mounted only in Bun. Cost: a chart change and edits to L303, L295 and L111
  ("Bun has no ... mount"). It also puts a key on a mount, which the executor design deliberately avoids
  (L2055).
- (b) The runner sends the key to the sidecar, which forwards it to Bun over `authority.sock`. Cost:
  contradicts L299 (no private key in a handshake), needs a new frame (see O1's costs), and makes the sidecar
  carry a secret, against L293 ("not ... a generic signer").
- (c) A host-witness unseal gate like the executor's (L2055). Cost: a new, heavyweight mechanism for a
  non-authoritative bridge (L3062).
- (d) Bun generates its key pair in memory and gets its public key certified through a signed record (runner
  or host-witness), as activation is signed. Cost: needs a certification channel, which is the same missing
  Bun-to-signer byte path as O1.
- (e) Terminate 7445 in the Rust sidecar. Cost: runs against L293 ("not ... a full Rust HTTP listener"),
  moves a network port to a container that has none (`charts/chaos-aimock/templates/chaos-aimock.yaml`
  L171-220), and gives the sidecar network syscalls.

Lean (not a decision): (d). The private key never leaves Bun's memory. It should be ruled together with O1.

**O3: 7445 peer set.** L3109: "| all / all | chaos-aimock | ingress | exact controller Pod | `7445/TCP`
mTLS | bounded episode-control forwarding; runner authority/freshness uses only the fixed host `SOCK_STREAM`
socket |". L3101 gives only the controller the matching egress row. Against: `src/chaos/network-compiler.ts`
L155 adds `runner-aimock-control-7445` ingress from the `external-runner` host prefix, L154 adds the matching
runner egress, and L156 separately admits the controller (`controller-aimock-ingress-7445`). The compiler
therefore admits both peers where the design admits one. L2980 ("permits only the enrolled runner cgroup to declared control Services")
can be read either way. Candidates: (a) controller only, and the compiler rows are removed; (b) controller
and runner, and L3109 is amended. What it changes: the client identities NEW D17 accepts, and whether the
external runner scripts responses over 7445 directly or only through the controller. No lean: the network
graph is admission-bound (L3126), so this is a network-contract ruling.

**O4: observer evidence.** L465: "Listener reports exact response digest/status plus independent
received-byte evidence digest from the client-side Broca WAL/observer". L476: "The listener must also return
independent client-side received-byte evidence, such as a Broca WAL/observer digest". L889 makes
`observerEvidenceBytesBase64` a required `CompleteDelivery` field. Bun runs on the server side of the
provider connection, and no line gives it a path to Broca: none of the seven responses (L892-903) and none
of the nine runner events (L907) carries the evidence. Candidates:

- (a) The controller relays the observation to Bun over 7445. Cost: a message in the undefined 7445 protocol
  (O5), and NEW D15 would have to admit it.
- (b) Bun waits after writing the response and sends `CompleteDelivery` when the evidence arrives on 7445.
  This is (a) plus a hold state in the listener.
- (c) **Host-witness reads Broca's WAL directly and signs the observation**, delivered to the sidecar on the
  runner channel as a new event kind. The authority for host-witness reading a **running** container is L120
  (root host control, the containerd socket, and ownership of process/cgroup freeze cuts). L2053, which
  has host-witness open "the stopped rootfs" during provenance preflight, is only a precedent for stopped
  containers. `CompleteDelivery`'s observer fields move off the Bun request. Cost: a new L907 runner-event
  member and cap row, an L889 field change, a new source for the observer fields of `Delivered` (L867),
  and **required new work: a freeze-cut timing contract** naming the Broca WAL location and when the WAL is
  frozen, hashed and released relative to `DeliveryStarted` and the response flush, so the observation is
  a consistent cut. Signing product-data observations also widens host-witness's stated role. It keeps Bun
  evidence-free (L293).
- (d) The party that holds the observation submits it to the sidecar by some other ingress. Cost: amends
  L889 and adds a sidecar ingress.

No lean after review: (a)/(b) keep the product out of new host-witness work but depend on O5; (c) keeps Bun
out of the evidence path but widens the runner channel.

**O5: 7445 wire.** The design gives 7445 a role and nothing else: L3109 "bounded episode-control
forwarding"; L3186 "the Bun listener forwards bounded raw wire components"; L3043 "mTLS is transport
authentication, not action authority". Candidates:

- (a) The same 8-byte big-endian length prefix and canonical JSON framing as the Unix sockets (L301). Each
  frame carries a Bun-operation body without the session header; Bun adds the header (L880) and relays the
  response unchanged. Caps are inherited from the operation table (L460-462).
- (b) HTTP/2 with one endpoint per operation. Cost: a second framing with its own caps, and the full
  canonicalization discipline restated for it.
- (c) Raw pass-through of complete sidecar frames, with Bun rewriting only `requestId`. Cost: the controller
  would need the session header, which is O8's missing data.

Lean (not a decision): (a). It reuses one framing state machine and one cap registry.

**O6: startup budget.** `charts/chaos-aimock/templates/chaos-aimock.yaml` L158-165 gives Bun a startup
probe with `periodSeconds: 2` and `failureThreshold: 30`, so kubelet restarts Bun after about 60 s without
readiness. L731 binds the activation to `bunProcess:LifecycleProcessIdentity` (host PID/start, container
start; L681), L299 verifies those fields, and L369 says "Bun or sidecar session loss does not reconnect
in-process" and requires the revocation and supersession path with a new sidecar. **Consequence: any kubelet
restart of Bun (startup-probe expiry, or NEW D6's exit under the Deployment's restart policy) strands the
activation bound to the old `bunProcess` and makes the restart a pair-replacement event.** No line bounds how
long replay, attestation and runner acknowledgement take before `AuthorityReady` (L768, L772). Candidates:

- (a) **Remove the `bun-listener` startup probe** and rely on the readiness probe
  (`charts/chaos-aimock/templates/chaos-aimock.yaml` L150-157). A failing readiness probe only removes the
  Pod from Service endpoints and never restarts the container; only startup and liveness probes do. Cost: one
  chart edit. It does not change the consequence above for NEW D6's deliberate exit.
- (b) Bound the sidecar's time to `AuthorityReady` in the design and size the startup budget to it. Cost:
  that time depends on external freshness, replay and runner acknowledgement (L768), which the design does
  not bound.
- (c) Keep the budget and accept that a slow start becomes a pair replacement. Cost: a replacement livelock
  whenever authority takes longer than about 60 s.

Lean (not a decision): (a).

**O7: 8080 HTTP wire contract.** L3088 gives only "`8080/TCP` HTTP" and L3110 "deterministic provider
data only". L872 and L887 define the fields Bun forwards, not the HTTP surface callers see, and L289/L476
constrain only delivery bytes. Every wire contract in this design is gated (L911), so the following, earlier
drafted as NEW decisions, are open. Each is listed with the earlier proposal as a candidate, not a ruling:

- **HTTP version and connection reuse** (formerly D10). Candidate: HTTP/1.1 only, one request per connection,
  `Connection: close` on every response, because client-connection loss is what separates
  `ClientLostAfterDeliveryStarted` from other causes (L287, L876) and a reused connection makes one request's
  loss look like another's. Alternative: keep-alive, with loss attributed to the request in flight.
- **Delivery response headers** (formerly D13). Candidate: status from the script, then exactly
  `Content-Type`, `Content-Length` and `Connection: close`, because the script identity carries only status
  and content type (L468), so any other header would be unapproved bytes. Alternative: a reviewed fixed
  header set declared in the design.
- **Reply when there is no approved delivery** (formerly D12). Candidate: close the client connection with
  zero response bytes after any sidecar frame has been sent (`Unmatched`, `Rejected`, `OperationError`,
  `Aborted`, `Abandoned`, session loss), because L289 forbids delivery bytes before `DeliveryStarted` and
  L476 says unapproved bytes fail evidence admission. Alternative: a fixed bodiless status (for example
  `503`). L285 supports the alternative for unmatched ordinary requests: "any protocol error bytes are fixed
  receiver error output, not a response script and never enter delivery evidence", so such bytes need no
  special case in the byte-honesty checker (`BYT`, section 12.9). That carve-out does not obviously cover
  errors after a match. The reviewers did not settle this. Cost of the zero-byte candidate: provider clients
  see a connection failure, not an HTTP status.
- **Status bytes for locally rejected requests.** Which shapes are rejected is O11; the bytes written for
  them are part of this item. Candidate: bodiless `400`/`413`/`414`/`431`/`501` as in O11's table, then close.
- **Read deadlines.** No line bounds how long Bun waits for an HTTP request head or body. L301's 5 s deadline
  covers only the Unix-socket frames.
- **HTTP/1.0 and the reviewed comma-joinable header set.** L872 allows duplicate header names only for
  "reviewed comma-joinable headers", and the design does not enumerate that set.
- **Cases no candidate covers yet:** `HEAD` and no-body statuses, `Expect: 100-continue`, client pipelining,
  and headers the HTTP runtime adds on its own. L233 makes every response header a delivery side effect
  after the watermark, so runtime-added headers matter.

**O8: `authoritySessionId` provenance.** The name occurs exactly twice in this design: L880 puts
`authoritySessionId:Hex32` first after `requestId` in every Bun request, and L892 echoes it in every
response. No line says who mints it, when, or how Bun learns it, and `InspectSuccess` (L896) does not carry
it. If O5 (a) relays sidecar responses unchanged, the session ID also reaches the 7445 peer; the O5 ruling
must say whether that is acceptable. Candidates: (a) minted by the sidecar and returned in the
session-setup exchange of O1 (d); (b) derived by both sides from the activation and challenge; (c) minted by
host-witness inside the activation. It is ruled together with O1: every O1 candidate needs one of these.

**O9: attempt-2 `replacementEligibilityReceipt`.** The name occurs exactly once in this design, as a request
field. L888: "`replacementEligibilityReceipt:StoreAppendReceipt or
null` ... replacement receipt non-null only attempt 2". The eligibility record arrives on the runner
channel (L386 "C12 attempt 2 only. Under `receiver.lock`, verify the host-witness signature"; L907
`ClientReplacementEligibility/SingleSignerEnvelope`), and none of the seven responses (L892-903) returns its
receipt. Candidates: (a) extend `InspectSuccess` with the latest eligibility receipt; (b) have the sidecar
resolve it itself and drop the field from `BeginDelivery`; (c) deliver it to Bun with the attempt-2 client
connection. Each amends a closed table (L896 or L888).

**O10: `authorizedPriorReceipt` source.** L888 requires `authorizedPriorReceipt:StoreAppendReceipt`, and
L865 describes it as "exact Held replacement or ReleaseAuthorized". The reviewers read the design three
ways, recorded here without choosing:

- (a) It is the `ReleaseAuthorized` episode receipt for **both** attempts. L271 and L287 route the C12
  replacement through a fresh `ReleaseLatch` compare-and-set to `ReleaseAuthorized` before attempt 2, so
  L865's "Held replacement" wording is loose, not a second source. The only Bun-visible source is then
  `Inspect`'s `latestEpisodeReceipt` (L896) read after the relayed release succeeds.
- (b) The receipts Bun already sees are enough: `ProviderIngressResult.episodeReceipt` (the `Held` receipt,
  L900) and the `AcceptCommandResult` `resultReceipt` (L899).
- (c) Neither is automatically the required receipt. `Inspect`'s latest receipt qualifies only with exact
  state and episode checks and sidecar revalidation, and the `AcceptCommandResult` receipt is the T3
  attestation receipt (L899), not an episode receipt.
- (d) The `Held` receipt from `ProviderIngressResult` for attempt 1, and the `ReleaseAuthorized` receipt from
  `Inspect` for attempt 2 (a later review's refinement, which would clarify L865 to "Held (attempt 1) or
  ReleaseAuthorized (attempt 2)"). Against it: the transition table allows `DeliveryStarted` only from
  `ReleaseAuthorized` (L270-271), including for a live held handler, so attempt 1 also passes through
  `ReleaseAuthorized`.

6.0.3.6 step 5 is written so that it holds under any of the four.

**O11: local rejection policy (formerly D11).** Every ingress that reaches the sidecar is audited (L285), and
L874 reserves audited reasons including `InvalidMethod`, `InvalidTarget` and `HeaderPolicyRejected`. The one
unaudited transport rejection the design grants is over-4-MiB input (L874). Deciding which other malformed
traffic Bun drops before the sidecar decides what the audit stream, and so every checker, can see. The
reviewers split on whether that is a choice or a consequence: requests the L887 fields cannot represent
cannot produce a `providerRequestIdentity`, so they cannot be audited in any case. Candidates:

- (a) The fixed set below (the earlier D11, revised after review), enumerated in the design as an extension
  of L874's carve-out.
- (b) Widen L887 to raw method and target strings so that more shapes become auditable, shrinking the set.
- (c) Reject locally only the over-4-MiB cases the design already names (R8, R9) and treat every other
  shape as a design gap until L887 is widened.

  | # | Shape rejected locally under (a) | Ground | Candidate reply (bytes are OPEN O7) |
  | --- | --- | --- | --- |
  | R1 | request line or header section that does not parse as HTTP/1.x | no `method`/`rawTarget`/header values exist | `400`, close |
  | R2 | method token outside the seven-member `ProviderMethod` enum | L887 types `method` as that enum | `501`, close |
  | R3 | request target longer than 8192 bytes | L887 bounds `rawTarget` to 1-8192 bytes | `414`, close |
  | R4 | request target empty or not valid UTF-8 | a JSON string of 1+ bytes is required | `400`, close |
  | R5 | header name over 128 bytes or not an RFC token; value over 8 KiB; sorted vector over 64 KiB | L872 caps on `ProviderHeader` | `431`, close |
  | R6 | header value not valid UTF-8 | L872 requires UTF-8 values | `400`, close |
  | R7 | *(withdrawn)* a repeated header name | duplicates **are** representable as two `ProviderHeader` entries, so they are forwarded and the sidecar decides (`HeaderPolicyRejected`, L874) against L872's comma-joinable rule | forwarded, not rejected |
  | R8 | declared `Content-Length` over 4 MiB | L887/L874 body cap; refused before the body is read | `413`, close |
  | R9 | chunked body exceeding 4 MiB while streaming | L874; cut at 4 MiB + 1 | close, no bytes |
  | R10 | both `Content-Length` and `Transfer-Encoding`, repeated or invalid `Content-Length`, or a transfer coding other than `chunked` | **request-smuggling ambiguity** (RFC 9112 section 6.3): the length is often computable (for example from chunked framing), but a front end and Bun could disagree on where the body ends, so no single request identity can be trusted | `400`, close |
  | R-T | chunked body carrying trailer fields | `ProviderIngress` has no trailer field (L887), so the trailers cannot be represented; dropping them silently would forward a request other than the one sent | `400`, close |

  **L874 vs L887 under (a).** `InvalidTarget` stays reachable: a target in range that breaks L872's
  "origin-form, no control/NUL" rule is representable, is forwarded, and is audited. `InvalidMethod` is
  unreachable **for non-enum tokens**, because they cannot be encoded (R2). That does not show the sidecar
  never rejects an enum member on policy grounds, so `InvalidMethod` may still be reachable that way. If the
  design means non-enum methods to be audited, L887's `method` type must widen, which is candidate (b).

**O12: shutdown coordination (formerly D18).** The earlier proposal was: on SIGTERM stop accepting, let
in-flight writes finish within `terminationGracePeriodSeconds: 30`
(`charts/chaos-aimock/templates/chaos-aimock.yaml` L99), send `CloseClient{ProtocolShutdown}` (L466, L890:
never an abort), close held requests with zero bytes, and exit 0. Review found three holes:

- **Held handlers.** Closing a held client connection before its episode has a durable terminal runs
  against the rule that the terminal is durable before the handler closes (L272-273, L289). `CloseClient`
  mutates nothing and cannot create that terminal.
- **Writes cut at the deadline.** A write cut after `DeliveryStarted` can terminalize only as
  `DeliveryAmbiguous{ServiceShutdownAfterDeliveryStarted}` with `shutdownEvidenceSha256` (L227, L870, L876).
  L876 matches `flushOutcome` to cause, and no `flushOutcome` maps to `ServiceShutdown`. The design does not
  say what the shutdown evidence is or who produces it, so Bun has no legal `CompleteDelivery` for such a
  write. (This is not part of O4, which concerns Broca delivery evidence.)
- **Race with the sidecar.** Both containers receive SIGTERM. If the sidecar closes `authority.sock` first
  (L371), NEW D6 exits 69, not 0, and every rollout reads as a session loss.

Candidates: (a) Bun sends `CompleteDelivery` with a `ServiceShutdown` arm before exit, once the design
defines shutdown evidence; (b) Bun exits leaving post-start episodes to recovery, explicitly accepting
unsealed recovery (L876 "missing required evidence keeps recovery unsealed"); (c) an ordered shutdown in which
the sidecar terminalizes held and in-flight episodes before closing the Bun socket, and Bun treats a socket
close while `Draining` as clean (exit 0). No lean; the reviewers did not settle it.

##### 6.0.3.1 Role and trust boundary

- **[INHERITED L293]** Bun is "an untrusted bounded protocol client, provider-data listener, and delivery
  observer". The Rust sidecar owns the receiver key and Store. **[INHERITED L3062]** "Bun mTLS/provider
  listeners are bounded non-authoritative bridges; no Kubernetes authority". **[INHERITED L3186]** "the Bun
  listener forwards bounded raw wire components and reports non-authoritative delivery observations".
- **[INHERITED L111, L216, L3151, L3186]** This component is not the existing `src/aimock-module.ts` or
  `src/aimock-server.ts` stateless wrappers, which stay for ordinary E2E tests. **[INHERITED L3151,
  L915-917]** It is not the local C03 prototype `src/chaos/aimock.ts` or the separate
  `chaos-aimock-c03-local` binary, and it may not link or configure either.
- **[INHERITED L295, L303, L119]** Bun mounts only `authority-run` at `/run/cortexkit/chaos-aimock`, has no
  Store, PVC, `receiver.lock`, marker or runner socket, and can connect to `authority.sock` but cannot create,
  unlink or replace any entry there. **[INHERITED `charts/chaos-aimock/templates/chaos-aimock.yaml`
  L166-170]** That mount is `readOnly: true` (L169 of that file). **[INHERITED L295;
  `charts/chaos-aimock/templates/chaos-aimock.yaml` L131-142]** Bun runs as `runAsNonRoot: true`,
  `runAsUser: 65531`, `runAsGroup: 65531`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`
  (L136 of that file), `capabilities.drop: [ALL]`, seccomp Localhost `cortexkit-chaos-aimock-bun.json`.
  **[INHERITED `charts/chaos-aimock/templates/chaos-aimock.yaml` L127]** Its image is
  `images.bun.repository@images.bun.digest`. **[INHERITED same file L130]** Its command is
  `/usr/local/bin/chaos-aimock-listener`. **[INHERITED same file L143-149]** It declares ports `control`
  7445/TCP and `data` 8080/TCP.
- **[INHERITED L323]** Bun "sends bounded opaque bytes and receives bounded opaque results; it never
  supplies a parsed authority object, keyring, signer, clock, path, or verdict." **[INHERITED L476]** It
  cannot ask the sidecar for a cryptographic primitive or an arbitrary journal mutation.
- **[INHERITED L289]** It writes no delivery byte before the sidecar has appended and fsynced
  `DeliveryStarted`. **[INHERITED L472, L476]** The response script comes only from `BeginDeliverySuccess`;
  Bun supplies no script, digest, length, status or content type.
- **[INHERITED L476]** A compromised Bun can still write arbitrary network bytes. Those bytes fail evidence
  and campaign admission because they lack the sidecar receipt and joins. `CompleteDelivery` is
  non-authoritative.
- Bun may **not**, on its own authority: decide an episode terminal state; attest client death
  (**[INHERITED L385]** that is a host-witness-signed runner-channel frame, and **[INHERITED L283]** "A TCP
  reset, HTTP close, socket EOF, controller claim, or timeout alone authorizes no transition"); reconnect a
  lost authority session in-process (**[INHERITED L369]**); or parse or validate a command bundle's authority
  content (**[INHERITED L323, L813]**).
- **[NEW D19] No configuration input.** Ports, the authority socket path, the probe socket name and all limits
  are compiled constants. The binary reads no flags beyond NEW D4 and no configuration environment variables.
  Alternative: env or flag configuration, rejected because it recreates the "caller-selected configuration
  inputs" L319 forbids for the sidecar, on the untrusted side. Note: the sidecar's inherited-FD gate (L297)
  is **not** carried over. A Bun runtime opens its own descriptors before user code runs, so an exact
  `0,1,2` allowlist cannot hold at JS entry. Whether Bun needs an equivalent gate is left unruled.

##### 6.0.3.2 Lifecycle phases

The phase names below are **[NEW D2]**. The in-memory phase is the single source of the readiness verdict
(6.0.3.3).

1. `Starting`. Argv is checked (NEW D4). Then the probe socket is bound **first**, before any other socket
   (**[NEW D7]**), so that readiness answers `not-ready Starting` rather than connection-refused throughout
   startup.
2. `AwaitingAuthority`. Bun connects to `/run/cortexkit/chaos-aimock/authority.sock` (**[INHERITED L316]**).
   **[INHERITED L772]** The sidecar binds that socket only after its readiness receipt permits
   `AuthorityReady`, so `ENOENT` or `ECONNREFUSED` means "sidecar not ready", not an error. **[NEW D8]** Bun
   retries on a fixed 250 ms interval with no attempt cap. **The retry is bounded only through the O6
   ruling**: under the current chart the startup probe ends it after about 60 s; if O6 removes the startup
   probe, nothing in the listener bounds it and the wait lasts until the sidecar is ready or the Pod is
   deleted. Alternative: exponential backoff with a cap, rejected because a cap would make Bun exit on its
   own clock, a second deadline uncoordinated with whatever O6 rules.
3. `Authenticating`. **Blocked on O1 and O8.** Inherited constraints any ruling must keep: **[INHERITED
   L299]** `SO_PEERCRED` is only a UID/GID check and never identity. **[INHERITED L880]** Request IDs start at
   1 and increase by exactly one per connection. **[INHERITED L301]** Every frame has an 8-byte big-endian
   length prefix, canonical JSON, the per-class caps, a 16 MiB aggregate per connection and a 5 s progress
   deadline.
4. `Binding`. After an authenticated session exists, Bun binds 8080, then 7445 (7445 is blocked on O2).
   **[NEW D7]** No provider or control socket is bound before the session exists. Alternative: bind at
   start and refuse or hold requests, rejected because **[INHERITED L772]** only the readiness receipt
   permits "listener admission", and a bound port accepts TCP connections before any authority exists.
5. `Serving`. The only ready phase (6.0.3.3).
6. `Draining` (SIGTERM). **Blocked on O12.** What is settled: Bun stops accepting new connections on
   SIGTERM. **[INHERITED L466, L890]** `CloseClient` closes the connection only and is never an abort.
   **[INHERITED `charts/chaos-aimock/templates/chaos-aimock.yaml` L99]** The grace period is 30 s. How held
   and in-flight episodes end, in what order, and whether Bun exits 0 or 69 are O12.
7. `Failed`. Entered on authority-session loss: EOF, socket error, the sidecar closing it, or a malformed
   sidecar response. **[INHERITED L369]** "Bun or sidecar session loss does not reconnect in-process".
   **[INHERITED L371, L771]** The sidecar itself closes the Bun socket on runner loss or revocation.
   **[INHERITED L369]** A sidecar restart rotates the receiver incarnation, which the activation binds
   (**[INHERITED L299]**), so an old session can never be resumed. **[NEW D6]** Bun marks itself not-ready,
   closes every 8080 and 7445 connection without writing further bytes, and exits (code in NEW D5). The
   restarted container returns to `AwaitingAuthority`, and **[INHERITED L119]** "Replacement follows the
   persisted revocation/quiescence barrier before a new pair is admitted" (see O6's consequence).
   Alternative: stay alive and wait for a new sidecar, rejected because the new pair needs a new Bun
   activation bound to a Bun process (L731), and a long-lived process whose session died cannot be told
   apart from one that never had one.

##### 6.0.3.3 Readiness

**Predicate. [NEW D2]** Ready if and only if the in-memory phase is `Serving`. That requires, transitively, a
sidecar at `AuthorityReady` (L772), an authenticated session (O1, O8) and both ports bound (7445 is O2). This
is consistent with the Pod annotation `readiness-contract: authority-response-authorityready-exact-recovery-receipt`
(**[INHERITED `charts/chaos-aimock/templates/chaos-aimock.yaml` L56]**). **[NEW D2, by analogy to INHERITED
L1318-1321]** The verdict is served from the live in-memory phase and never re-derived on the reply path: no
sidecar round trip, no `Inspect`. The phase leaves `Serving` synchronously when the authority connection
fails, before Bun exits.

**Probes. [INHERITED `charts/chaos-aimock/templates/chaos-aimock.yaml` L150-165]** A readiness probe
(`periodSeconds: 2`, `timeoutSeconds: 2`, `failureThreshold: 3`) and a startup probe (`failureThreshold:
30`; its future is O6), both exec `/usr/local/bin/chaos-aimock-listener readiness`. There is **no liveness
probe** (the container spec, L126-170 of that file, has none). **[INHERITED L3091]** All harness probes
are `exec`, so kubelet probe traffic creates no network lane.

**Endpoint. [NEW D1]** The endpoint is an abstract-namespace Unix `SOCK_STREAM` socket named
`\0cortexkit-chaos-aimock-listener-probe`. The 6.0.2 mechanism, a filesystem socket on `authority-run`, is
unavailable: the mount is `readOnly: true` (`charts/chaos-aimock/templates/chaos-aimock.yaml` L169), Bun may
not create entries there (L303), and the root filesystem is read-only (same file L136). Candidates
considered:

- (a) **Abstract Unix socket. Chosen.** It needs no writable path, no mount and no chart change. It vanishes
  when the process dies, so a stale node cannot answer as alive: the stale-sweep hazard 6.0.2 had to handle
  (L1345-1347) does not exist. It is not a TCP/UDP port. Its weakness: abstract names are scoped to the
  network namespace, which the whole Pod shares, so the sidecar (UID 65532) could connect to it or squat on
  it. Mitigation: a two-way `SO_PEERCRED` check. The listener serves only a peer with UID 65531, and the
  probe client accepts only a server with UID 65531, so a squatter's answer is rejected. This uses
  `SO_PEERCRED` only as the connection-local UID check it is allowed to be (L299). Costs: the reviewed Bun
  seccomp profile (L295) must allow `bind`/`listen`/`accept4` on `AF_UNIX`, and the preflight listener
  inventory (L3126: "host/Pod listener inventory") must declare this name if it enumerates Unix sockets.
  L295 says `authority-run` "exposes only" `authority.sock`; this socket is not on that mount.
  **Required follow-ups for D1 to be admissible:** (1) declare the name
  `cortexkit-chaos-aimock-listener-probe` in the preflight host/Pod listener inventory (L3126) and the
  fixed-channel table (L305-317), because profile digests and listener sets are admission-pinned. (2) Confirm
  that the reviewed `cortexkit-chaos-aimock-bun.json` profile allows `socket`, `bind`, `listen` and `accept4`
  on `AF_UNIX`; the profile bytes are not in this repository. Also confirm that the Bun runtime can listen on
  an abstract name and read `SO_PEERCRED` without FFI. (3) **`EADDRINUSE`:** if the bind in `Starting`
  fails because the name is taken, Bun treats it as a squatter or a second listener, binds nothing else,
  prints one fixed line to stderr and exits 70 (NEW D5). It never unlinks, retries under another name or
  continues without a probe socket. The readiness probe then fails closed.
- (b) Loopback TCP. Rejected. It is equally Pod-wide with no credential gate unless one is added, and it is a
  new port listener that preflight blocks as "unexpected" (L3126) unless the listener set
  (`src/chaos/network-compiler.ts` L10) and the forbidden-complement file grow.
- (c) A filesystem socket on `authority-run`. Impossible: `readOnly: true` (`charts/chaos-aimock/templates/chaos-aimock.yaml` L169), and L303.
- (d) A new Bun-only writable `emptyDir`. Rejected. It needs a chart change and a second writable mount, and
  it brings back the stale-node sweep.
- (e) An exec probe that only connects to 8080 (or a `tcpSocket` probe). No new listener, because under NEW
  D7 8080 is bound only in `Binding` or later. Rejected: an unauthenticated connection touches the data port
  every 2 s, and a bound port does not distinguish `Serving` from `Draining`. A `tcpSocket` probe also
  breaks L3091's exec-only rule.
- (f) The probe reads `/proc/net/tcp` for a LISTEN on 8080. No socket at all. Rejected: it cannot tell
  `Serving` from `Draining` or `Binding`.
- (g) Probe the sidecar (`authority-probe.sock` or `Inspect`). Rejected. It measures the sidecar, not the
  listener, and `Inspect` needs a session the probe process does not have (O1, O8).
- (h) Probe 7445 or 8080 with a request. Rejected; see the next paragraph.

**Does 6.0.2's rejection of overloading existing endpoints apply here?** Yes, more strongly. 6.0.2 gave two
reasons (L1329-1335). The first was that probe traffic would erode a peer-credential check. On 7445 the
probe would need an mTLS client certificate, and no credential source exists even for the listener (O2). The
alternative, a loopback exemption, is exactly the "weakened for the probe" widening 6.0.2 warns about. The
second was that a gated wire would grow a verb. On 8080 every accepted request becomes `ProviderIngress`,
which durably spools a body and appends an audit fact (L285, L874). A probe there would write Store bytes
every 2 s, breaking the zero-Store-effect discipline 6.0.2 sets for probes (L1343-1344). Carving out a health
path instead adds a verb to the provider data plane that C15N measures (L2541, L3128).

**Protocol. [NEW D3, adopting INHERITED L1337-1341]** The probe is request-less. It connects, and the
listener writes one line (`ready Serving` or `not-ready <Phase>`, at most 64 bytes) and closes. The probe
subcommand connects with a 1 s timeout (below `timeoutSeconds: 2`) and exits 0 only on `ready`. It exits 1
on `not-ready`, connection refused, timeout, a peer-UID mismatch or a malformed line.

##### 6.0.3.4 Entrypoint argv

**[NEW D4]** The vocabulary is closed. `argc == 1` (the chart's command,
`charts/chaos-aimock/templates/chaos-aimock.yaml` L130) serves. `argv[1] == "readiness"` with `argc == 2`
runs the probe client of NEW D3 (same file L153-154, L161-162). Anything else, including `liveness`, prints
one fixed line to stderr and exits 64. `liveness` is excluded because the chart defines no Bun liveness
probe; a verb nothing calls is untested surface, and adding one is a chart and design change. Alternative:
accept `liveness` to mirror the sidecar (L1349), rejected for that reason.

**Why an argv-ignoring entrypoint is dangerous. [INHERITED L1349-1352, applied to Bun]** Every probe
execution would start a second full listener in the same container, every 2 s. That second process would
race the first for the 7445 and 8080 binds before the first reaches `Binding`, connect to `authority.sock`
as a second client, and turn a probe typo into a running process instead of a failed probe. The probe path
therefore binds nothing but its client socket and connects to nothing but the abstract probe name.

##### 6.0.3.5 mTLS on 7445

- **[INHERITED L3087, L3109]** 7445 is mTLS. **[INHERITED L3043]** "mTLS is transport authentication, not
  action authority". The sidecar verifies every signed control artifact whichever transport peer delivered
  it (**[INHERITED L321, L886]**). **[INHERITED L2051]** The runner creates the campaign CA.
- **Certificate source: OPEN O2.** Which client identities are accepted: **OPEN O3.**
- **[NEW D17] Verification policy. Blocked by O2**: it presumes a server key and a campaign-CA trust anchor
  whose source O2 has not ruled, and the accepted roles come from O3. Proposed policy once those exist:
  TLS 1.3 only; both sides present certificates; the server requires a client certificate chaining to the
  campaign CA with the role or roles O3 admits. A missing, expired, wrong-CA or wrong-role certificate fails
  the TLS handshake with an alert and the connection is closed. Zero bytes are forwarded to the sidecar and
  no sidecar frame is sent, because a failed handshake is not an authority event. Alternative: accept any
  campaign-CA certificate and rely on the sidecar's signature checks. Rejected: L3109 names an exact peer,
  and letting other campaign identities hold a forwarding lane widens the admitted graph (L3126).

##### 6.0.3.6 8080 provider request handling

- **[INHERITED L3088]** 8080 is plain HTTP. **[INHERITED L3110]** Ingress comes only from admitted
  cortexkit-stack Pods, in the aimock-eligible network classes. HTTP version, connection reuse, read
  deadlines and every byte written back to the caller are **OPEN O7**.
- **Limits. [INHERITED L872, L887]** Method from `GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS`; `rawTarget` 1-8192
  bytes; header name at most 128 bytes (lower-case RFC token), value at most 8 KiB (canonical unfolded
  UTF-8), sorted header vector at most 64 KiB; body at most 4 MiB decoded; `ProviderIngress` frame at most
  6 MiB. **[INHERITED L874]** "Over-4-MiB input is rejected/connection-closed by transport before file
  creation or Store bytes and cannot produce an ingress identity/outcome."
- **Local rejection: OPEN O11.** Which malformed requests Bun rejects without forwarding (and so without an
  audit fact) is a ruling. The candidate set, R1-R10 plus R-T, is listed under O11. Whatever the ruling,
  the 8080 parser must be a raw HTTP/1.1 parser, not the Bun runtime's `Request`/`Headers` API. `Headers`
  comma-joins repeated names, which would let the runtime, not the design, decide how duplicates reach the
  sidecar.
- **Flow.**
  1. Read the head and the bounded body, and compute `bodySha256` and `bodyByteLength`.
  2. Send `ProviderIngress` (**[INHERITED L887]**) and wait for `ProviderIngressResult` (**[INHERITED
     L900]**).
  3. `Unmatched` or `Rejected`: reply per OPEN O7 (no approved delivery).
  4. `Matched`: the episode is now `Held` (**[INHERITED L269]**). Bun keeps the client connection open.
     **[NEW D20]** There is no listener-side hold timeout; the hold ends when the sidecar's state changes or
     the client disconnects. **Before `DeliveryStarted`**, Bun reports a client disconnect to nobody:
     **[INHERITED L283]** EOF or reset alone authorizes no transition, and client-death authority is the
     host-witness-signed `ClientDeathAttested` (**[INHERITED L385]**). **After `DeliveryStarted`**, Bun
     records `DeliveryWriteResult{flushOutcome: ConnectionLost}` (**[INHERITED L876]**) but **cannot
     complete it on its own**. **[INHERITED L876]** `ConnectionLost` maps to
     `DeliveryAmbiguous{ClientLostAfterDeliveryStarted}` only "with exact client-loss evidence", whose
     `PostStartCauseEvidence` arm is `ClientLoss{clientDeathReceipt:StoreAppendReceipt}`, carried by
     `CompleteDelivery` (L889). Bun cannot mint a `clientDeathReceipt` from an EOF, and no Bun response
     returns one (`InspectSuccess`, L896, does not). So Bun keeps the write result, and the sidecar
     terminalizes the episode itself from the runner channel's `ClientDeathAttested` (**[INHERITED L287,
     L385]**). **Wire gap (reported, not ruled): L889 gives Bun no way to obtain the death receipt its
     `ClientLoss` arm requires.** It is next to O4 but separate from it: O4 concerns Broca delivery evidence,
     this concerns a death receipt. Alternative to the no-timeout rule: a Bun hold timeout, rejected because
     it would be a Bun-owned terminal decision.
  5. Learning of release or abort. **[NEW D14]** Bun issues `Inspect` (**[INHERITED L884, L896]**,
     read-only) at two moments: **immediately after every `Matched` `ProviderIngressResult`**, and after
     relaying each `AcceptControlCommand` response from 7445. Each time it compares `state` and
     `latestEpisodeReceipt` for each held request. The observed state, not the event that caused the look,
     is the trigger: a released episode leads to step 6, and `Aborted` or any other terminal ends the hold
     with no approved delivery (O7). **Why both moments:** not every state change reaches the sidecar through
     Bun. Runner-channel frames (`ClientDeathAttested`, revocation, `ClientReplacementEligibility`; L373-385,
     L907) arrive without touching Bun. Counterexample for the Inspect-after-control-only rule (C12
     attempt 2): attempt 1 dies and `ClientDeathAttested` arrives on the runner channel; a `ReleaseLatch`
     relayed over 7445 makes the episode `ReleaseAuthorized` while Bun holds nothing; replacement eligibility
     arrives on the runner channel; only then does the replacement request reach 8080 and match. With a look
     only after control responses, Bun would hold it forever, waiting for a change that has already
     happened. The look after `Matched` catches it. Remaining exposure: a runner-channel terminal that lands
     while Bun holds a request and no control command follows (for example revocation) is seen only through
     session loss (NEW D6) or client disconnect (D20). Alternative: periodic `Inspect` polling, rejected as
     redundant load with a detection delay equal to the interval; it would, however, close that remaining
     exposure. Which receipt this step hands to step 6 is **OPEN O10**; D14 fixes only when Bun looks.
  6. `BeginDelivery` (**[INHERITED L464, L888]**) with `authorizedPriorReceipt` as ruled by **O10** and, for
     attempt 2, `replacementEligibilityReceipt` as ruled by **O9**. `BeginDeliverySuccess` (**[INHERITED
     L901]**) returns the script bytes, status and content type. **[INHERITED L464]** The sidecar has already
     fsynced `DeliveryStarted`. The exact response bytes written are **OPEN O7**.
  7. Bun builds `DeliveryWriteResult` (**[INHERITED L876]**: `bytesWritten` over the script bytes,
     `flushOutcome`, `actualResponseSha256`, `nativeEvidenceProducer:"BunDeliveryObserver"`, evidence at
     most 64 KiB) and sends `CompleteDelivery` (**[INHERITED L889]**). **Blocked on O4**: the required
     Broca observer evidence has no source. Until O4 is ruled, the listener can build `DeliveryWriteResult`
     but cannot complete the operation.
- **[NEW D9] One outstanding request on the authority connection.** Requests are serialized. Alternative:
  pipelining, rejected because the design does not say responses may arrive out of order (L892 requires only
  `requestId` equality), and pipelined 6 MiB and 16 MiB frames can overflow the 16 MiB per-connection
  aggregate (**[INHERITED L341]**), which closes the connection. Cost: a 16 MiB `AcceptControlCommand`
  delays provider ingress while it runs.

##### 6.0.3.7 7445 control

- **[INHERITED L468, L813]** "The accepted Arm T0 command bundle is the sole source of response-script
  bytes". `responseScriptBytesBase64` is opaque `ControllerSignedArm/HttpResponseBodyBytes`. **[INHERITED
  L793, L795-803]** The action identity is controller-signed, and `ArmControlRequest` carries the matcher
  bytes. So a test scripts a response by having a signed `ArmLatch` command bundle, carrying both the
  matcher and the response script, submitted through 7445. `ReleaseLatch` and `AbortLatch` go the same way.
  Whether the submitter is the controller only or also the runner is O3.
- **[NEW D15] 7445 may trigger exactly `Inspect`, `LookupDuplicate` and `AcceptControlCommand`.** The command
  bundle bytes are forwarded unparsed (**[INHERITED L323]**), and the sidecar's response is relayed
  byte-for-byte, including `OperationError` (**[INHERITED L905]**). `ProviderIngress`, `BeginDelivery` and
  `CompleteDelivery` are never triggered from 7445: their inputs must come from Bun's own 8080 observation.
  `CloseClient` is Bun-internal. Alternative: forward any of the seven, rejected because a 7445 peer could then
  fabricate provider ingress or delivery. (O4 candidates (a)/(b) would require revisiting this.)
- **Framing: OPEN O5.** Caps any ruling must keep: **[INHERITED L462, L886]** `AcceptControlCommand` request at
  most 16 MiB; **[INHERITED L335]** command bundle at most 10 MiB; **[INHERITED L334]** control request at
  most 1 MiB; **[INHERITED L460-461]** `Inspect` 64 KiB and `LookupDuplicate` 128 KiB requests. **[NEW D16]**
  Bun enforces the per-operation request cap on 7445 input **before allocating the payload**, as the sidecar
  does on its own sockets (L301). An oversize declared length closes the 7445 connection without forwarding.
  Alternative: rely on the sidecar's cap, rejected because Bun would buffer up to 16 MiB of unverified bytes
  before learning they are refused.

##### 6.0.3.8 Failure modes

Observable behaviour and code for each case. Process exit codes are **[NEW D5]** and follow sysexits: 0 clean
drain, 64 usage, 69 authority unavailable or lost, 76 protocol violation from the sidecar, 70 internal error.
Alternative: a single nonzero code, rejected because a restart caused by sidecar loss must be
distinguishable in the logs from a Bun bug. Bytes written to provider callers are OPEN O7; the reply column
gives the O7 candidates.

| Condition | Observable behaviour | Exit / reply |
| --- | --- | --- |
| Unknown argv | fixed stderr line, nothing bound | exit 64 (NEW D4) |
| 8080 request in the O11 local-reject set (R1-R10, R-T; R7 withdrawn) | no sidecar frame, no Store bytes (L874 for the body cap) | per O11 table; bytes OPEN O7 |
| 8080 request that is representable but rejected or unmatched by the sidecar | audit fact appended by the sidecar (L874) | no approved delivery; bytes OPEN O7 |
| Sidecar not ready (`authority.sock` absent or refusing) | phase `AwaitingAuthority`; 8080 and 7445 not bound, so clients get TCP connection-refused; Service has no ready endpoint | probe exit 1; bound only as O6 rules (NEW D8) |
| Sidecar gone mid-run (EOF or error on `authority.sock`, or the sidecar closes it per L371 or L771) | not-ready immediately; all 8080 and 7445 connections closed with no further bytes; probe socket vanishes | process exit 69 (NEW D5, D6); restart is a pair-replacement event (O6) |
| Sidecar sends a malformed, oversize or out-of-order response | treated as session loss | process exit 76 (NEW D5) |
| Sidecar returns `OperationError` (L905) | 7445: relayed unchanged (NEW D15); 8080: no approved delivery | none; 8080 bytes OPEN O7 |
| Malformed 7445 frame (zero or oversize length, non-canonical, unknown operation, operation outside NEW D15) | 7445 connection closed, nothing forwarded, as the sidecar does for the same faults (L905) | connection close; framing waits on O5 |
| 7445 bad TLS peer | TLS handshake alert, close, nothing forwarded | connection close (NEW D17, blocked by O2) |
| SIGTERM | drain, blocked on O12 | exit 0 or 69, per O12 |

##### 6.0.3.9 Out of scope

- Everything the sidecar decides: authority, Store, replay, recovery, terminal states, client death,
  supersession (5.5.3, 5.5.5).
- Choosing a side on O1-O12, and editing any design line those items cite.
- Bun's seccomp profile contents, beyond noting that the profile must allow at least `socket`, `bind`,
  `listen`, `accept4` and `connect` for `AF_UNIX` and `AF_INET`. Seccomp cannot filter on `sockaddr`
  contents, so NEW D1 adds no syscall beyond those the TCP ports already need.
- The image, Dockerfile and build recipe (section 6); implementation code and tests.
- NetworkPolicy and the network compiler (section 17), except where O3 must be ruled there.
- A Bun liveness probe (NEW D4 excludes the verb).
- The existing stateless wrappers and the local C03 service (L111, L216, L915-917, L3151).

### 6.1 Acyclic artifact chain

Below the authenticated GitHub run/artifact root, the baked/release/runtime chain has seven typed artifacts with distinct producers and authority:

1. `chaos/runtime-image.v1.yaml` is reviewed repository policy and is never generated. It names the harness repository but does not contain the commit that contains itself. It fixes the exact release-workflow path and reviewed workflow-blob SHA-256; dependency repositories at full Git SHAs; source, output, runtime, host-witness, and fixed archive-member paths; probe argv/timeouts; build recipe/profile/target/toolchains; pinned base image and AFT asset; host-witness bundle hash; three fixed chaos-aimock per-container Localhost seccomp basenames with reviewed x86_64/aarch64 staged-byte hashes; model digests; exact allowlisted values variants and hashes; and exact pause-image repository, `linux/amd64` manifest/config digests with tags/indexes forbidden.
2. `/opt/cortexkit/source-lock.json` is generated from measured clean checkouts and baked into the image. The protected workflow checks out the harness at `github.sha`, verifies the actual harness HEAD/tree, and records those measured values plus `runtimeImagePolicySha256`; the policy never recursively predicts that commit. The lock also records every dependency HEAD/tree for `subconscious`, `commons`, `broca`, `magic-context`, `synapse`, and `callosum`, the exact AFT tag commit plus asset ID, URL, and hash, model origins and hashes, recipe hash, and measured toolchain versions.
3. `/opt/cortexkit/artifacts.json` is generated from staged bytes and baked into the image. It records `sourceLockSha256`, recipe hash, and platform, followed by canonically sorted discriminated entries for `source-built-binary`, `released-binary`, or `model`. All binary entries include fixed runtime path, hash, size, mode, source or release join, ELF validation, and fixed probe argv, timeout, and measured result. A source-built binary additionally includes command digest, profile, target, and compiler measured by the protected build. A released binary instead joins the exact release asset and target and does not invent source-build command, profile, or compiler fields. Models include fixed path, origin join, hash, size, and format validation and carry no fictitious build, compiler, ELF, or probe fields. The file contains no campaign ID, image digest, pause image, or post-push claim.
4. `release-manifest.json` is generated after image push and is never baked. It records `runtimeImagePolicySha256`; final single-platform OCI manifest/config digests and repository; exact pullback hashes of `source-lock.json`/`artifacts.json`; exact pause-image identity; chart, allowlisted values-variant, capability, scenario, and workload digests; exact architecture-specific Bun/authority/init seccomp profile bytes, fixed basenames, and hashes; host-witness path/hash; executor bootstrap inputs; and producer repository, workflow path/blob digest, workflow HEAD SHA, ref, run ID, and attempt as descriptive joins. Successful conclusion, environment approval, artifact ID, and artifact digest exist only in authenticated GitHub API evidence and are never embedded into the archive they digest.
5. `campaign.json` is generated by the authenticated external runner only after it creates the campaign CA and admission signer. It binds campaign parameters to authenticated GitHub run/attempt/artifact identity, exact archive SHA-256, exact extracted `release-manifest.json` SHA-256, runtime/pause digest references, chart and authenticated allowlisted-values digests, and the campaign-CA plus admission-signer SPKI SHA-256 values. Before any capability or admission exists, `/var/lib/cortexkit-chaos/active-campaign.json` stores the exact campaign-byte SHA-256 and both SPKI hashes; every capability and campaign-level evidence binding repeats them.
6. `runtime-image-attestations.jsonl` is produced only by enrolled host-witness processes after deployment. Each signed record binds campaign/release/policy/SPKI digests, enrollment and validity epoch, admission head/root generation, SSH-inventory/machine/Node/boot identity, Pod UID, canonical container ID/start time, containerd target manifest/config/image ID, sandbox pause identity, exact node name/UID/architecture, runtime-loaded per-container seccomp basename/digest, executable-root mount identity, policy-declared runtime limits when applicable, and witness signature.
7. `runtime-artifact-reports.jsonl` is produced only by enrolled host-witness processes. It binds baked manifests, fixed binary/model bytes, modes, containment, executable-root generation, final root leases, and dedicated probe results to CRI attestation. Declared action-bound `noexec` state/evidence transformations are reported separately by storage generation and never masquerade as executable-root changes. Product PID/exe observations remain evidence, not per-process admission; image-local hints are never provenance, death, or admission evidence.

The only provenance chain is:

```text
authenticated GitHub API run/workflow/environment/artifact responses
  -> non-null sha256:<archive-digest> authenticates exact downloaded archive bytes
  -> collision resistance + ambiguity-free deterministic extraction
  -> exact release-manifest.json and other fixed member bytes

active-campaign.json + campaign-CA/admission-signer SPKI hashes
  -> SHA256(exact campaign.json bytes)
  -> SHA256(exact transitively archive-bound release-manifest.json bytes)
  -> OCI manifest digest + SHA256(runtime-image.v1.yaml/source-lock.json/artifacts.json/chart/values bytes)
  -> OCI layers containing source-lock.json and artifacts.json
```

The extracted manifest hash is a join, not an independent authentication root. GitHub's API digest authenticates the exact archive; SHA-256 collision resistance and the single deterministic extraction interpretation transitively bind its members. The runner rejects duplicate or case-colliding names, Unicode/path-normalization collisions, symlinks, absolute/traversal paths, non-regular or encrypted members, unsupported compression, policy-ceiling count/expanded-size/compression-ratio bombs, local/central-header disagreement or trailing conflicting archive records, and any archive without exactly one fixed-path manifest member. No file contains its own hash. Exact serialized bytes are hashed; canonical serialization aids reproducibility but is not self-authentication.

Build profile, target, compiler, and source association are measured execution facts from the protected workflow. They are not cryptographic proof that arbitrary binary bytes have a semantic relationship to source; the exact source, command, staged bytes, pullback bytes, and runtime bytes are retained so that limitation remains explicit.

### 6.2 Release and runtime preflight

Protected `.github/workflows/chaos-image-release.yml` performs exact-SHA clean checkouts, locked builds, fixed staging, and source/artifact/policy measurement before registry credentials. It pushes, observes and pulls the registry digest, logs out, then rehashes and probes with no secret, network, or writable root. It verifies exact single-platform runtime/pause identities, source ship gate, chart and every allowlisted values variant, host-witness, and immutable release archive. The reviewed runtime policy pins this workflow path and blob digest. A release failure preserves diagnosis but cannot produce admission; `e2e.yml` remains non-promotable.

The external runner accepts a GitHub run ID and artifact ID, not local authority. Through the pinned GitHub API version it verifies the exact repository; exact workflow path and policy-pinned workflow blob digest; event `workflow_dispatch`; `run_attempt == 1`; successful protected `chaos-release` environment deployment with required human approval; recorded head SHA/ref/branch allowed by that approval; artifact ownership by that exact run/attempt; and a non-null `sha256:` API artifact digest. Pull-request, fork, unapproved branch/ref, unapproved environment, failed/cancelled run, or rerun artifacts are rejected. No OIDC or Sigstore is introduced.

The runner downloads the archive bytes without content transformation and requires their SHA-256 to equal the API digest. It applies the single deterministic extraction rules in section 6.1, records the extraction index, and hashes fixed members as transitively archive-bound joins. Mutation conformance proves any manifest-byte change changes the authenticated archive digest. A local cache is usable only after its exact bytes match freshly retrieved API metadata/digest. Manifest producer joins must match API fields, but neither those joins nor the extracted hash are independent roots. Exact secret-free API responses, environment deployment/approval response, archive digest, extraction index, and member hashes are retained.

The runner first creates the campaign CA and dedicated admission signer, records their public bytes/SPKI hashes in runner-owned state, generates `campaign.json` with those hashes, acquires the host fence, and writes the active marker with campaign/SPKI hashes. This occurs before any admission capability. It then verifies SSH host identity against inventory, matches machine/boot/Node identities, and installs/enrolls host-witness. Runner signatures are explicit delegation of the trusted runner's decision to RBAC-less receivers, not independent attestation of runner behavior. Each capability binds CA/signer SPKI, ConfigMap name/namespace/UID/data digest, phase tuple, campaign/release, admission head, and lease policy. Public CA/signer material is campaign-level provenance.

Provenance preflight uses dedicated no-network probe containers with no credentials, service-account token, writable `/opt`, workload, or fault capability. Host-witness, not the image, opens the stopped rootfs, hashes policy/manifests/fixed artifacts, establishes executable `rootGeneration`, and checks containment. It launches only fixed probes, captures results itself, and compares runtime/pause identities. Pod status and image-local reports are never authority.

After complete provenance reports pass, the runner creates immutable campaign provenance admission. It creates the exact non-restarting executor Pod with `automountServiceAccountToken: false`, no Secret, key, token, or mutation-credential mount, and only the fixed bootstrap-mTLS credential gate. Host-witness attests the executor's exact CRI identity, root, command, configuration, executable root generation, and admission head before the runner creates immutable executor-epoch admission. Only then does the runner request a short-lived audience- and Pod-UID-bound Kubernetes TokenRequest credential. Host-witness issues one short-lived, single-use credential-unseal lease bound to the executor Pod/CRI identity, root generation, admission head/freshness lease, executor-epoch admission, TokenRequest audience/Pod UID/expiry/response digest, and generation-key fingerprint. It holds the fixed credential gate at its designated pre-receive boundary, revalidates every field, then atomically consumes the lease as the runner transmits the token and generation private key over authenticated mTLS into executor memory. A pause, expiry, drift, replay, or mismatched receive refuses unseal and destroys the credential material. Neither credential is written to a Kubernetes Secret, volume, environment, argv, or disk. `ExecutorCredentialsUnsealed` is durable only after host-witness-signed lease consumption and proof of token/key possession; the campaign-global `EAD` checker consumes the entire sequence before `ExecutorReady` under the current executor epoch, root lease, and admission head. Refresh is allowed only while all remain current. Host-witness monitors the credential holder continuously; root/process/head drift freezes and kills it, revokes token/key/head, writes the host marker, and enters `InfrastructureFailed` with no replacement. Each calibration/serving stackd-only container receives epoch admission only after host-witness measures its executable root. Before every release it performs the final freeze/root/head lease in section 5.2. Module replacements inherit that epoch; only executable-root/container drift revokes it. Declared action-bound `noexec` state/evidence mount transformations advance separate storage generation and remain legal only under their injection/evidence/cleanup contract.

Behavioral calibration is post-provenance and pre-scenario. After executor readiness, the controller acquires its Lease and the executor assigns a term. The runner then creates calibration admission and submits the fixed signed calibration template as sender `external-runner`, binding campaign/calibration IDs, capability/template digest, exact action IDs/targets, controller Lease UID/holder/transitions, executor term, phase `calibration`, admission head, and calibration epoch. Calibration requires campaign + calibration + calibration-epoch admissions and requires scenario-enablement absent. It runs declared threshold/budget/reset actions, destroys its separate universe/PVC, and proves zero residuals. Only then may the runner create scenario enablement, followed by serving epochs/grants/products. Serving requests require campaign + scenario-enablement + serving epoch. Missing or mismatched phase, sender, template, term, admission, freshness, calibration, or provenance fails closed.

## 7. Helm packaging and single-command UX

The chart layout is:

```text
charts/chaos-fleet/
├── Chart.yaml
├── Chart.lock
├── values.yaml
├── values-ci.yaml
├── values-soak.yaml
└── templates/
    ├── stack-statefulset.yaml
    ├── controller.yaml
    ├── effect-executor.yaml
    ├── chaos-aimock.yaml
    ├── services.yaml
    ├── rbac.yaml
    ├── network-policy.yaml
    ├── storage-class.yaml
    └── preflight-job.yaml
chaos/
├── runtime-image.v1.yaml
├── capabilities.yaml
├── scenarios/
└── workloads/
```

`chaos-aimock.yaml` renders exactly the two-application-container, per-container-PID topology plus the terminating `authority-run-init` from section 5.5.3: the fixed runner socket hostPath and read-only `type: File` active-marker hostPath are mounted only in the authority sidecar at their identical fixed paths, `authority-run` emptyDir is mounted in both containers, and the Store/state PVC is mounted only in the sidecar. The chart pins the numeric IDs, capability drop, all three per-container Localhost seccomp basenames and authenticated architecture-specific profile digests, root filesystem, ownership, modes, `supplementalGroups: []`, `supplementalGroupsPolicy: Strict`, `enableServiceLinks: false`, and exact node name/UID/architecture binding; it has no value or caller path for any mount, and no streamed marker substitute is accepted.

Once an optional provider credential Secret exists, the operator invokes only the authenticated external runner:

```bash
cortexkit-chaos campaign start \
  --campaign campaign.yaml \
  --release-run CortexKit/cortexkit-e2e:<run-id>:<attempt> \
  --release-artifact-id <artifact-id> \
  --values charts/chaos-fleet/values-soak.yaml \
  --credentials-secret cke2e-provider-credentials
```

Campaign YAML supplies requested parameters but is not provenance authority. `--values` names bytes only: they must exactly match one authenticated release-bundle values variant and its policy/release digest; arbitrary caller values are rejected. The runner verifies the protected run/archive, policy/chart/values/pause bytes, CA/signer binding, and image digest reference. Normative order is GitHub/release authentication -> host witness/probes/provenance admission -> executor install/key binding/readiness -> controller Lease/executor term -> admitted disposable calibration/grant/actions/zero residual -> scenario enablement -> serving epochs/grants/products -> `CampaignAdmitted`. The runner applies phase-specific chart modes: probe-only first, executor/bootstrap second, disposable calibration third, and serving last. Direct Helm or local bundles remain non-promotable.

The packaged chart includes its pinned Chaos Mesh dependency when `chaosMesh.install=true`. Managed clusters with an existing compatible installation set `chaosMesh.install=false`; the preflight then validates required CRDs, Chaos Mesh controller readiness, runtime socket configuration, and namespace injection policy.

The two runtime profiles select the same chart resources through values:

- `values-ci.yaml`: deterministic chaos-aimock workloads, bounded conformance catalog, and only the security pools required by that matrix.
- `values-soak.yaml`: two initial universes across platform and deterministic pools, free-provider traffic only in `platform-real`, randomized event-driven schedules, and long retention.

A missing selected capability is an error; no Helm conditional yields a partial green. Before installation the runner acquires the exclusive host lease and writes `active-campaign.json` with the exact campaign-byte hash and CA/admission-signer SPKI hashes. A stale marker or quarantine blocks entry.

Cleanup is crash-resumable from a runner-owned fsynced phase journal. Each specimen first records a pre-GC intent without its own digest and closes. The runner then verifies host-witness death evidence, performs idempotent admission deletion, and appends completion only to detached campaign-level `admission-gc.jsonl`, including the finalized specimen digest. After all admissions are deleted and host-witness/executor final revocations, process stops, key destruction, and signed zero-residual records are durable, it finalizes the self-excluding campaign-provenance index, then `campaign-manifest.json` over campaign ledgers and every specimen, excluding itself; fsyncs both; uploads all evidence; verifies remote digests; and only then clears the active marker. On crash it rehashes immutable prior phases and resumes the first incomplete idempotent step; `NotFound` after a fsynced delete intent is reconciled by exact UID/digest/death evidence before appending completion, while unexplained absence fails. The marker remains until the full order completes. An outside-host cleanup receipt may bind the campaign-manifest hash after marker clearing and is never recursively indexed.

## 8. Scheduler decision

Chaos Mesh is selected as the Kubernetes fault injector, not as the scenario orchestrator.

Native Chaos Mesh `Schedule` is time-based. It cannot wait for a specific `tool_call`, WAL append, health cadence, or in-flight request boundary. Using it as the primary scheduler would violate observable-state synchronization and make pod-kill-mid-turn probabilistic.

The custom controller therefore owns only the deterministic scenario state machine and asks the stale-acquisition-fenced effect-executor to create one-shot Chaos Mesh resources after both external admission and an observable gate. It also calls the in-pod fault agent for process-level actions. Chaos Mesh `Workflow` can be used internally for a single compound platform action, but neither Chaos Mesh nor the controller is the source of provenance or campaign admission.

### 8.1 Campaign admission and scenario lifecycle

Before any scenario state exists, this is the sole persisted order. The runner exclusively advances admission objects; the controller/executor advance only their named Lease, term, and grant states after runner gates:

```text
GitHubRunArtifactAuthenticated
  -> ReleaseBundleDownloadedAndVerified
  -> CampaignTrustMaterialGenerated
  -> CampaignBound
  -> HostFenceAcquired
  -> ActiveMarkerWritten
  -> HostWitnessesEnrolled
  -> ProbeContainersDeployed
  -> ProbeRootsMeasured
  -> ProvenanceReportsValidated
  -> CampaignProvenanceAdmissionCreated
  -> ExecutorPodCreatedCredentialless
  -> ExecutorRootAttested
  -> ExecutorEpochAdmissionCreated
  -> CredentialUnsealLeaseIssued
  -> ExecutorCredentialReceiveHeld
  -> CredentialUnsealLeaseConsumed
   -> ExecutorCredentialsUnsealed
   -> ExecutorAdmissionCheckerPassed
   -> ExecutorReady
    -> ChaosAimockGenesisSelected | ChaosAimockOldRevocationDeathAndLockReleaseExternallyProven
    -> ChaosAimockNewPreLockRunnerHandshake
    -> ChaosAimockStoreLockAcquiredByNewSidecar
    -> ChaosAimockOldAuthorityAndStoreReplayVerified | ChaosAimockNoPriorEnrollmentProven
    -> ChaosAimockReceiverSupersededPersistedByNewSidecar | ChaosAimockGenesisSupersessionSkipped
    -> ChaosAimockReceiverEnrolled
    -> ChaosAimockSidecarStoreReplayHeadReceiptSigned
    -> ChaosAimockHostWitnessVolumeHeadAttested
    -> ChaosAimockRunnerVerifiedBytesWithoutStoreAccess
    -> ChaosAimockVolumeEnrollmentHeadAcknowledged
    -> ChaosAimockProcessActivated
    -> ChaosAimockSafePrefixRecoveryCompleted
    -> ChaosAimockAuthorityReadyReferencesRecoveryReceipt
    -> ChaosAimockBunSocketBoundAndListenerAdmitted
   -> ControllerLeaseAcquired
  -> ExecutorTermAssigned
  -> CalibrationAdmissionCreated
  -> CalibrationUniverseDeployedStackdOnly
  -> CalibrationRootMeasured
  -> CalibrationEpochAdmissionCreated
  -> CalibrationGrantReleaseAuthorized
  -> CalibrationGrantPrepared
  -> CalibrationGrantDelivered
  -> CalibrationGrantConsumed
  -> CalibrationSpawnLeaseIssued
  -> CalibrationChildExecHeld
  -> CalibrationSpawnLeaseConsumed
  -> CalibrationChildReleased
  -> CalibrationProductsSpawned
  -> CalibrationActionsProven
  -> CalibrationUniverseDestroyed
  -> CalibrationZeroResidualsProven
  -> ScenarioEnablementCreated
  -> ServingEpochsDeployedStackdOnly
  -> ServingRootsMeasured
  -> ServingEpochAdmissionsCreated
  -> ServingGrantReleaseAuthorized
  -> ServingGrantPrepared
  -> ServingGrantDelivered
  -> ServingGrantConsumed
  -> ServingSpawnLeaseIssued
  -> ServingChildExecHeld
  -> ServingSpawnLeaseConsumed
  -> ServingChildReleased
  -> ServingProductsSpawned
  -> CampaignAdmitted
```

GitHub states apply the exact authorization and extraction predicate in section 6. CA/admission-signer public hashes enter campaign/marker before any capability. Host enrollment precedes CRI authority. Bootstrap executor readiness requires campaign provenance admission, host-witness-attested credentialless executor root, immutable executor-epoch admission, in-memory credential unseal, and proof of current head/root lease. Calibration begins only after controller Lease acquisition and executor-term assignment; its runner-sent fixed template and every grant/request require campaign + calibration + calibration-epoch, while scenario-enablement must be absent. After calibration zero residual, the runner creates scenario enablement. Serving then requires campaign + scenario-enablement + serving epoch. Every grant follows all four post-authorization states, then the single-use spawn lease and pre-user-code exec-stop release; product spawn is legal only after both `Consumed` and `ChildReleased`. In the chaos-aimock branch, every non-genesis replacement externally proves old revocation, Bun/sidecar death, and lock release before the new pre-lock handshake. The new sidecar then acquires `receiver.lock`, opens only fixed sidecar-owned FDs, fully replays old authority and Store, and only then verifies signed supersession and appends/fsyncs `ReceiverSuperseded` itself. Genesis instead verifies the signed no-prior proof against the exact current `everEnrolled:false` volume head after locked empty replay and skips supersession. After enrollment and while holding `receiver.lock`, the sidecar must sign the exact Store replay/head receipt and host-witness must independently attest its volume/head identity; the runner verifies only those bytes, never opens/reads/replays/repairs/writes Store, and fsyncs the `everEnrolled:true` acknowledgment before activation; all repairs and the acyclic recovery seal precede readiness, whose frame alone references the seal's observed receipt. Any ambiguity or volume-head regression fails closed into quarantine. Controller state, NetworkPolicy, Pod status, and image output cannot advance admission.

Container re-attestation is a runner-owned subgraph:

```text
ExecutableRootInvariantChanged
  -> ProductAndMutationParticipantsFrozen
  -> PriorHeadActionsEnumerated
  -> ExternalEffectsTerminallyReconciled
  -> OldDeliveryAuthorizationRevoked
  -> OldMutationWorkersKilled
  -> NoOldContinuationEligibleProven
  -> RootGenerationIncrementedAndRevocationSigned
  -> AdmissionHeadAdvancedAndReceiverAcksPersisted
  -> ContainerEpochRevocationAcknowledged
  -> AffectedContainerKilledOrAlreadyDead
  -> PriorContainerDeathAttested
  -> ReplacementDeployedStackdOnly
  -> ReplacementRootMeasured
  -> ReplacementEpochAdmissionCreated
  -> GrantReleaseAuthorized
  -> GrantPrepared
  -> GrantDelivered
  -> GrantConsumed
  -> SpawnLeaseIssued
  -> ChildExecHeld
  -> SpawnLeaseConsumed
  -> ChildReleased
  -> ProductSpawnAllowed
  -> RuntimeEpochReadmitted
```

`ProductSpawnAllowed` always means post-`GrantConsumed` and post-`ChildReleased` under a consumed current spawn lease. `AdmissionHeadAdvancedAndReceiverAcksPersisted` is illegal until every prior-head action is terminally reconciled and every old mutation-worker incarnation is dead; old frames are never thawed. Same-container module/worker replacement does not enter this graph; C10 retains its own exec hold. Declared action-bound noexec state/evidence transformations advance storage generation outside this executable-root graph. Undeclared exec/root/mount drift or watcher/freshness gaps enter the freeze/head/revocation path; an unprovable cut kills/quarantines. Stale capability or Prepared-grant replay after a head/generation change fails.

For a chaos-aimock replacement, the sole persisted admission order is `ChaosAimockAdmissionRevocationRequested -> ChaosAimockPublicAdmissionClosed -> ChaosAimockActivationAndFreshnessRevoked -> ChaosAimockPriorActionsReconciled -> ChaosAimockOldBunAndSidecarDead -> ChaosAimockLockReleasedExternallyProven -> ChaosAimockNewPreLockHandshake -> ChaosAimockStoreLockAcquiredByNewSidecar -> ChaosAimockOldAuthorityAndStoreReplayVerified -> ChaosAimockSignedSupersessionVerified -> ChaosAimockReceiverSupersededPersistedByNewSidecar -> ChaosAimockNewSidecarEnrolled -> ChaosAimockSidecarStoreReplayHeadReceiptSigned -> ChaosAimockHostWitnessVolumeHeadAttested -> ChaosAimockRunnerVerifiedBytesWithoutStoreAccess -> ChaosAimockVolumeEnrollmentHeadAcknowledged -> ChaosAimockNewProcessActivated -> ChaosAimockSafePrefixRecoveryCompleted -> ChaosAimockNewAuthorityReadyReferencesRecoveryReceipt -> ChaosAimockNewListenerAdmitted`. The runner/host-witness supplies signed supersession and external proof but no Store write; the dead old sidecar writes nothing. Genesis takes `ChaosAimockGenesisSelected -> ChaosAimockNewPreLockHandshake -> ChaosAimockStoreLockAcquiredByNewSidecar -> ChaosAimockNoPriorEnrollmentProven -> ChaosAimockGenesisSupersessionSkipped` and then joins the enrollment sequence. `NoPriorEnrollmentProven` is legal only after locked empty replay against the exact current signed volume head with `everEnrolled:false`; an `everEnrolled:true`, lower-generation, or lower-head Store quarantines. No activation, recovery seal, readiness, or listener may overlap the old receiver or bypass its listed prerequisite.

Admission ConfigMaps are immutable and digest-named. Before specimen close, each affected specimen stores only `admission-gc-intents.jsonl` with object UID/digest and death-proof digest; an intent never references that specimen's digest. After close the runner deletes idempotently and writes completion, including finalized specimen digest, only to detached campaign-level `admission-gc.jsonl`. Campaign/calibration/scenario objects remain until their phase permits the same process. Crash recovery follows the fsynced ordering in section 7. No completion tombstone appears inside a specimen and no in-cluster identity performs GC.

Every post-baseline conformance scenario then moves through persisted success states:

```text
Declared
  -> CampaignAdmitted
  -> BaselineProven
  -> FaultArmed
  -> GateObserved
  -> PreFaultCaptured
  -> DurabilityBarrierAcknowledged
  -> InjectionGuardRequested
  -> InjectionGuardProven
  -> InjectionRequested
  -> InjectionProven
  -> InvariantsObserved
  -> HealRequested
  -> HealProven
  -> Reconciling
  -> PostHealProven
  -> SpecimenFinalized
  -> Passed
```

C01 is a predeclared boot fault and uses its own complete persisted lifecycle after global scenario enablement; it does not join the post-baseline graph after its launch fault has already occurred:

```text
BootFaultDeclared
  -> ScenarioEnablementObserved
  -> LaunchProfilePersisted
  -> BootInjectionRequested
  -> LowLimitContainerDeployedStackdOnly
  -> ContainerRootAndLimitsAttested
  -> ContainerEpochAdmitted
  -> GrantReleaseAuthorized
  -> GrantPrepared
  -> GrantDelivered
  -> GrantConsumed
  -> SpawnLeaseIssued
  -> ChildExecHeld
  -> SpawnLeaseConsumed
  -> ChildReleased
  -> StackProductSpawnAllowed
  -> StackProductSpawned
  -> LaunchAttested
  -> BootstrapCorrectionObserved
  -> LoadGateObserved
  -> InvariantsObserved
  -> PostBootstrapProven
  -> SpecimenFinalized
  -> Passed
```

`BootInjectionRequested` is durable before creation. Host-witness signs the exact CRI/runtime configuration, soft/hard launch limits, executable root, root/storage generations, and current freshness and final-root leases. The runner admits the epoch, the executor completes `ReleaseAuthorized -> Prepared -> Delivered -> Consumed`, and host-witness completes `SpawnLeaseIssued -> ChildExecHeld -> SpawnLeaseConsumed -> ChildReleased`; `StackProductSpawnAllowed` is legal only after both chains. C01 selects `FEN(genesis)`: it proves executor term, first-container identity, complete grant handshake, admission head/root generation, and no pre-Consumed spawn, while deliberately requiring no prior-death proof. `LaunchAttested` then proves the host-witness-signed limits and daemon correction. No state is retroactive.

An invariant violation, ambiguous effect, or progress-deadline expiry latches failure and enters a persisted cleanup saga from any non-terminal state:

```text
ViolationObserved
  -> IsolationRequested
  -> IsolationProven
  -> FailureSnapshotCaptured | FailureSnapshotUnavailable
  -> FailureHealRequested
  -> FailureHealProven
  -> FailureSpecimenFinalized | FailureSpecimenDegraded
  -> Failed

IsolationRequested | FailureHealRequested
  -> QuarantineRequested
  -> QuarantineProven
  -> FailureSpecimenFinalized | FailureSpecimenDegraded
  -> Failed
```

`IsolationProven` requires the effect-executor to reject new workload/fault actions and generation grants while allowing only manifest-predeclared cleanup action IDs and every live workload/fault receiver to acknowledge dispatch shutdown before optional evidence collection. A missing isolation acknowledgement takes the bounded `QuarantineRequested` branch immediately; it cannot stall on snapshot collection. Snapshot or universe-evidence failure records `FailureSnapshotUnavailable` in the separate controller ledger and cannot block heal. If normal heal cannot be proven, `QuarantineRequested` invokes the exhaustive containment contract in section 14.5; unrelated universes may continue only after either `FailureHealProven` or `QuarantineProven`. Any missing containment proof escalates the entire campaign to the external runner's `InfrastructureFailed` terminal. Finalization failure writes a minimal `FailureSpecimenDegraded` terminal record containing campaign, universe, action ID, last durable state, error, and available digests to the controller ledger, then reaches `Failed`. Loss of the controller ledger itself is also campaign-level `InfrastructureFailed`. Negative properties use a bounded observation predicate such as a counted health cadence or replay convergence point; completing that predicate without the forbidden event passes the checker. An arbitrary wall-time window never proves a negative.

Repeated budget scenarios contain indexed subactions. Every kill or wedge has its own stable action ID, live-operation gate, pre-fault capture, durability acknowledgement when abrupt, injection guard, activation proof, and settlement before the next iteration. The outer scenario advances only after the indexed sequence reaches its declared terminal boundary.

### 8.2 Injection cut

`DurabilityBarrierAcknowledged` alone never authorizes an abrupt fault. Client writer acceptance is only transport-boundary evidence and never satisfies a mid-operation gate. Before the cut, each mid-operation row must open a source-backed target-local witness proving the selected production target is executing the exact action and is blocked before completion. The immutable witness template also names the authoritative completion source and requires that completion to be absent. C07 and C11 instead declare a quiescent/no-in-flight baseline and make no mid-operation claim.

| Row | Target-local incomplete-execution witness |
| --- | --- |
| C03, C06 | action-specific chaos-aimock request is durably `Held`, and the same Broca live actor reports `session.status=Active` with synced WAL start |
| C04 | AFT has opened the unique action-ID FIFO and is blocked in `read_magic`; agent proves the FIFO inode/FD plus a target TID blocked in `read` on that FD, the route/correlation ID, live response-task delta, and no response-frame record |
| C05 | exact request-ID `pending_bind_breadcrumb` says queued/running inside AFT configure and the matching completion is absent |
| C10, C12 | the stronger scenario-specific chaos-aimock/WAL gates in sections 10.10 and 10.12 |
| C13 | Synapse admission ID is assigned to the exact worker PID/epoch and the durable result/completion record is absent |

The controller then persists `InjectionGuardRequested` with an exact, nonempty participant manifest. The guard creates a progress-impossible cut and revalidates the same target-local witness, absent completion, and final evidence offsets while that cut is held:

- For module or worker process faults, host-witness and the surviving agent use pidfds plus start-time checks to stop every declared progress participant: the target process/thread group, subc-core routing process, workload driver, and any module parent that can publish the terminal. A ptrace-held target may replace its own stop, but the other participants remain stopped. The agent then opens and fsyncs the declared authoritative sources through the evidence mount, proves the target-local incomplete witness plus absent completion or the explicit quiescent predicate, and returns signed final offsets, digests, and the exact stopped task set.
- For stack-container faults, host-witness freezes the declared stack and workload container cgroups. For whole-pod C12 it freezes the complete pod cgroup. After `cgroup.freeze=1` and a stable task-set snapshot, host-witness opens the frozen pod's authoritative files through the host/container root, fsyncs the declared ranges, and signs the final target-local or quiescent predicate. Chaos-aimock must independently remain in the expected `Held` state when selected.

The controller fsyncs `InjectionGuardProven` with those final bytes and identities before requesting the effect. The cut stays held until target-local activation: fatal signals may kill a stopped process, C04 transfers its ptrace stop to the declared `SIGSTOP`, a ptrace clean-exit target runs alone while router/workload publishers remain stopped, and container/pod cuts remain frozen until host-witness proves exact death. Surviving participants are resumed only after `InjectionProven`. Any terminal, participant drift, unstopped task, evidence mismatch, or guard deadline fails activation without injecting.

Injection-guard cancellation is also a persisted state machine; its `Abort`-named controller records do not grant chaos-aimock abort authority. Before an uncommitted or failed injection can enter the failure saga, the controller records `InjectionGuardAbortRequested` and starts the selected gate's release contract. Chaos-aimock may reach `Aborted` only when a valid current signed `AbortLatch` independently passes section 5.5 authority checks and is durably `AbortAuthorized` before `DeliveryStarted`. Missing, invalid, stale, or conflicting abort authority is rejected; if containment closes the episode, a conclusively pre-watermark episode becomes `Abandoned` with its required cause, while any post-watermark uncertainty becomes `DeliveryAmbiguous`. C04 closes the FIFO keeper so a later read observes EOF; quiescent rows have no target gate to release. The controller then resumes every surviving stopped process/cgroup and verifies `TracerPid`/process state or `cgroup.freeze=0`. After resume, C04 must receive or honestly settle the response, remove the FIFO, and prove no inode holder; C05/C13 must settle or quarantine. Only those gate-specific proofs authorize fsynced `InjectionGuardAborted`. An effect whose execution may already have started is reconciled from the agent, host-witness, effect-executor, or chaos-aimock receiver journal before cancellation; it is never guessed. Failure to prove release or containment escalates to campaign-level `InfrastructureFailed`. This final cut, not an earlier acknowledgement, closes the DUR-to-injection TOCTOU and C12 post-barrier-write window.

### 8.3 Controller replay protocol

The Kubernetes Lease provides controller liveness but has no server-issued fencing term. Each controller process uses a random incarnation UUID as `holderIdentity`. After acquiring the Lease, it sends the effect-executor the exact Lease UID, holder identity, `leaseTransitions`, and observed resource version. Under its global transaction lock, the executor independently GETs the current Lease, verifies the same UID/holder/transitions and an unexpired renewal against the API server `Date` clock, then assigns and signs its own monotonically increasing executor term. Effects and grants carry that executor-issued term. API-server `Date` is used only to validate the Kubernetes Lease protocol, never as provenance/admission freshness evidence; receiver freshness uses local monotonic elapsed time. Before every effect request, the controller persists deterministic action ID, type, target, request digest, expected receiver, and signed acquisition token.

Replay rules are exhaustive:

- The effect-executor is the only holder of Kubernetes mutation credentials and the runner-provisioned generation-signing private key. Its Pod starts credentialless with `automountServiceAccountToken: false`, no key/token/Secret mount, and only the fixed bootstrap-mTLS credential gate. Host-witness attests its exact CRI/root/command/configuration and current root/head before the runner creates executor-epoch admission. The runner then obtains a short-lived audience- and Pod-UID-bound TokenRequest credential. Host-witness issues a single-use credential-unseal lease, holds the fixed gate at its pre-receive boundary, revalidates executor CRI/root/head/epoch and the TokenRequest/key digests, and atomically consumes the lease as the runner transmits the token and generation key into memory over authenticated mTLS; neither reaches a Secret, volume, environment, argv, or disk. `stackd` receives the public fingerprint only through runner-anchored immutable admission data. Token refresh and key use require current executor epoch, admission head, freshness lease, and root lease. The executor has `restartPolicy: Never`, no owner, immutable admitted Pod UID, pinned node UID, and an `O_EXCL` host journal. Host-witness continuously monitors this credential holder. Drift freezes/kills it, revokes token/key/head, writes the host marker, and enters `InfrastructureFailed`; there is no in-campaign failover or replacement.
- Admission checks are phase-exact. Bootstrap readiness GETs campaign provenance admission and verifies executor-key binding; calibration/scenario objects must be absent. Calibration requests/grants require campaign + calibration + calibration-epoch and require scenario-enablement absent. Serving/scenario requests require campaign + scenario-enablement + serving epoch and reject calibration identity as authority. The fixed calibration sender is the external runner; its signed template carries sender identity/SPKI, phase, campaign/calibration/template/action/target digests, Lease UID/holder/transitions, and assigned executor term. Before each effect/grant state the executor re-GETs only that phase tuple, verifies current admission head and direct freshness lease, and serializes term/effect state under its lock. Controller state is insufficient.
- Chaos Mesh and other Kubernetes objects use deterministic names derived from the action ID and carry immutable campaign, action-ID, executor-term, Lease-holder-incarnation, request-digest, and canonical-spec-digest annotations. The executor adopts `AlreadyExists` only when kind, namespace, target selector, immutable annotations, and canonical spec digest exactly match its durable action record; any mismatch latches failure. Before heal-by-delete, it persists UID, resource version, active status, and delete intent, then sends both UID and resource-version delete preconditions. Conflict causes re-observation and a new persisted precondition only if identity and spec still match. `NotFound` before delete intent is a violation; after delete intent it still requires target-local heal proof before a tombstone. Finalizer delay has a progress deadline and ends in heal proof or quarantine. A resource already proven active is never recreated.
- Host-witness and separate control-plane receivers outside the target pod (controller, executor, chaos-aimock) independently consume direct runner mTLS freshness streams, persist their highest `(campaign, witnessValidityEpoch, rootGeneration, revocationSequence)` head, and hold a short lease measured by local monotonic elapsed time. Host-witness is the sole freshness/action ingress for target-pod stackd, agent, and workload, which expose no cluster control port and accept only current-head one-shot local deliveries from their enrolled witness. A requester cannot supply freshness. Every new receiver action verifies phase-exact capabilities and current head; stream expiry, stale replay, lower term, or mismatch fails closed. C11 freezes the declared stack and workload cgroups before stack-container kill; C12 freezes the complete target pod. Host-witness remains live outside both cuts. Before a head acknowledgement, each control plane reconciles all prior-head work, revokes delivery, kills the old worker incarnation, and proves no old continuation eligible; old frames are never thawed. General receiver duplicates return stored results only while head, lease, phase, term, worker incarnation, and identity remain current. Chaos-aimock's narrower exact-byte nonce replay rule may return only the already signed historical result after advancement; it performs no action, grants no current authority, and rejects any byte difference.
- State-correct operator commands are executed through the agent journal, not sent directly by the controller. On an unknown reply, the controller observes supervisor state and PID epoch; if it cannot prove the command's result, it requests quarantine rather than repeating an ambiguous command.
- Fencing grants use only `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed`. No grant exists before authorization. `Prepared`, each duplicate/delivery, and `Consumed` ack revalidate phase tuple, term, admission head, direct freshness lease ID/digest/expiry, witness validity epoch, host-witness root generation/final lease, storage generation, incarnation, action, and prerequisites. Any change invalidates the stored grant. After `Consumed`, host-witness alone issues and consumes the single-use spawn lease at the mandatory child exec stop; `stackd` has no controller delivery path and cannot release user code itself.
- Workload barriers, injection guards, and reconciliation requests are action-ID-bound and receiver-deduplicated. Production latch transitions additionally use the section 5.5 production v3 signed envelope/action/receiver authority, executor term/fence, direct freshness, unique nonce/ordinal, canonical control bytes, and exact prior-receipt/state CAS; no unsigned controller method can reach the receiver.

A controller restart reacquires the Lease under a new holder-incarnation UUID, obtains a new executor-issued acquisition token, advances receiver high-water terms, reloads durable state, and reconciles the executor/receiver record. Missing or contradictory evidence enters the failure saga; it never causes a guessed reinjection. Conformance pauses an old controller before and after effect submission, lets a newer term heal/delete the fault, then releases the old controller and proves the executor rejects reactivation. The controller-restart suite interrupts every side-effecting state, including injection cuts and failure cleanup.

A selected conformance scenario has only `Passed` or `Failed`. Optional free-provider observations close as `NotObserved` at their configured observation deadline and do not count as conformance passes.

### 8.4 Scenario definition

Each YAML scenario declares:

- stable ID and schema version;
- conformance or observational class;
- eligible tier, required capabilities, phase admission tuple, and fencing mode (`genesis` or `replacement`);
- universe and target selector;
- workload and stable operation IDs;
- observable injection gate;
- exactly one fault owner and action, or one explicitly typed composite/repeated action with ordered indexed substeps;
- target-local activation proof;
- invariant checker/assertion IDs, immutable symbolic witness slots, one-time identity resolvers, and closed authoritative source intervals;
- settlement strategy and reconciliation predicate for each operation class;
- heal action and heal proof;
- specimen collectors;
- per-state progress deadlines and negative-observation predicates;
- deterministic parameters or soak distribution.

No scenario contains an arbitrary pre-fault sleep.

### 8.5 Soak randomization

Soak schedules are randomized by a recorded seed, but fault timing is event-driven. The scheduler chooses only among actions whose deterministic or local gates are currently eligible, for example a run with no terminal, an in-flight tool request, WAL advancement, module registration, health-cadence advancement, or an established federation peer. Free-provider progress is never a conformance injection gate.

The controller records the eligible set, PRNG state, chosen action, target, and operation sequence. Reproduction uses the decision ledger as the authority. The seed alone is not claimed to reproduce external free-provider timing.

## 9. Fault ownership

Each class has one owner in a given profile.

| Fault class | Owner | Mechanism |
| --- | --- | --- |
| Whole machine/pod death | Effect-executor | creates Chaos Mesh `PodChaos` `pod-kill`, zero grace; host-witness attests death |
| Daemon restart/key rotation | Effect-executor | creates Chaos Mesh `PodChaos` `container-kill` of `stack`; workload container survives |
| Stack CPU or memory pressure | Effect-executor | creates Chaos Mesh `StressChaos` for selected-container cgroup pressure |
| Inter-pod/provider network delay or partition | Effect-executor | creates Chaos Mesh `NetworkChaos` for selected pod and peer path |
| Deterministic provider 429/5xx/truncation/reset | chaos-aimock | scripted response journaled before delivery |
| One module `SIGKILL`, `SIGSTOP`, `SIGCONT` | In-pod agent | PID plus start-time verified signal |
| Clean process exit with code 0 | In-pod agent | ptrace-injected `exit_group(0)`, causal trace plus public `Stopped` |
| Low inherited descriptor limit | Stack profile | container launch limit plus daemon structured-log attestation |
| Target-only descriptor exhaustion | In-pod agent | `prlimit` plus real `EMFILE` |
| Port squatter | In-pod agent | real loopback listener that survives `stack` container restart |
| Connection-file deletion or corruption | In-pod agent | one mutation per scenario, durable backup, exact restore |
| Store disk-full | Storage-profile agent | `nsenter` into the stack mount namespace, bounded loop filesystem, real `ENOSPC` |
| Sync latency | Storage-profile agent | target mount-namespace device-mapper delay with block-I/O and same-mount sync-barrier proof |
| WAL torn tail | In-pod agent | typed repeated composite: ptrace-gate and kill every budget epoch, host-witness proves terminal death, truncate active tail |

The store backend is not assumed portable. Before `stackd` starts products, the storage-profile agent uses `nsenter` into the stack mount namespace, attaches a per-target image on the state PVC to a loop device, places a device-mapper layer above it, and mounts the filesystem at the target store. Disk-full uses fixed filesystem capacity; fsync latency switches the mapper to a measured delay target. Each declared transition advances the action-bound storage generation while preserving `noexec`; it does not change executable `rootGeneration` or revoke the admitted container. The profile requires `/dev/loop-control`, `/dev/mapper/control`, and the necessary kernel targets. Blacksmith and k3s conformance must prove product-visible mount identity, target isolation, delay/error accounting, cleanup, and unaffected evidence I/O. Failure returns this backend to design review. Chaos Mesh IOChaos may replace it only after proving the same contract.

NetworkChaos does not own loopback faults between processes in one pod. Those peers share the pod network namespace. NetworkChaos owns provider and capability-gated federation paths only.

## 10. Fault injector mechanics

### 10.1 FD limit and exhaustion

C01 follows the separate boot-fault lifecycle in section 8.1. Its persisted low-limit launch profile is the armed fault and stack creation is the injection. The profile sets soft `RLIMIT_NOFILE=256` and hard limit at least 65,536. The daemon raises the soft limit before the agent can inspect its original `/proc` value, so activation uses two independent facts:

1. host-witness writes `runtime-image-attestations.jsonl` for the exact CRI/runtime configuration and pre-product `stackd` `/proc` limits showing soft 256 and the configured hard limit, joined to the admitted first-container identity and `FEN(genesis)` grant;
2. the daemon structured log records `previous_soft=256`, `new_soft=65536`, and the hard limit.

The agent then verifies the effective daemon and child limits through `/proc`. A multi-root AFT workload opens real SQLite WAL, callgraph, watcher, and shell descriptors until measured child usage reaches at least 300. Failure to reach that floor fails activation. Assertions require no `EMFILE`, continued AFT service, and a successful neighbor process spawn.

C17 is a separate agent-owned soak fault. It lowers one running target with `prlimit`, drives it to real `EMFILE`, and accepts only an honest delivered I/O error or non-ok health. It does not expect the daemon's best-effort startup raise to produce a typed refusal. Daemon and neighbor spawns must remain available.

### 10.2 CPU saturation

C02 uses a short explicit test health cadence and applies StressChaos to the `stack` container while real dispatch work is active. Activation requires all of:

- a cgroup `throttled_usec` or CPU pressure delta above the declared threshold;
- at least `failure_threshold + 1` observed probe attempts for the target during pressure;
- concurrent target dispatch work proven by request or module metrics;
- AFT as the default non-insulated control, or a source-justified replacement named by the capability manifest, recording `failure_threshold` consecutive transport misses under the same pressure.

For `subc-mcp`, the checker proves that its separate supervision socket/task answers every observed probe and is not restarted while the control path is affected. This is an empirical control-path result, not a claim that its Tokio runtime and relay locks are physically CPU-isolated.

A deterministic AFT threshold variant reproduces the shipped daemon mechanism with one ordered, same-incarnation causal chain. The evidence template predeclares symbolic AFT-incarnation and spawn-nonce slots, which bind once to the observed PID and start time and nonce. The checker requires `failure_threshold` consecutive transport-probe misses for that exact process, then public `Unresponsive`, then the shipped structured `health-triggered module restart` record naming the same module/incarnation, followed by exact old-PID death and one replacement. It rejects any crash/waitpid respawn, agent signal, reported `Failing`/`Degraded` state, PID change before threshold, or missing causal restart record. No restart may occur before the threshold. If AFT later advertises and proves an insulated runner, it moves to the no-false-kill target set and another production module must serve as the non-insulated control.

A delivered `degraded` report under `on_degraded: report` must not restart the module. No content assertion is made against a free provider during saturation.

### 10.3 Crash loops

C03 is an indexed repeated action. Before every `SIGKILL`, chaos-aimock arms a unique 1-based episode through the production signed path, the identical stable send reaches a durable `Held` provider request, and the same Broca actor reports `session.status=Active` with synced WAL start. Those target-local records plus absent run/provider completion cross `DUR`. The section 8.2 process cut then stops the exact target, subc-core publisher, and workload driver, revalidates `Held`/Active/no-completion from final authoritative offsets, and persists `InjectionGuardProven`. The agent sends the fatal signal only after that commit; enrolled host-witness proves exact death. That proof, never socket close alone, authorizes chaos-aimock to fsync `Abandoned{ClientLostBeforeDelivery}` before closing the handler. The agent then resumes the surviving publishers, settles the operation, waits for a replacement PID to reach `Running`, and opens the next separately armed episode. It repeats until the configured budget is exhausted.

Activation proof includes every subaction ID, target PID and start time, agent signal transcript, replacement PID, and observed automatic respawn. The public terminal state must be `Failed`, not an infinite sequence. Public `Failed` plus the causal agent transcript is the escalation oracle; the shipped crash-budget path emits no structured exhaustion event, so this row does not require one and no checker depends on the internal, non-public exit report.

The public control response does not expose `restart_count`, so the checker never invents that observation. It proves the boundary by counting PID epochs and terminal state. After `ck module restart` recovers the module, a second bounded crash cycle must receive the full configured automatic restart budget before `Failed`; this black-box cycle proves operator restart reset the budget. The module is recovered again and the original surviving client issues a fresh successful request.

### 10.4 Wedge and shared health-disable budget

C04 is an indexed repeated action. Before every fault, the agent creates a unique action-ID FIFO inside the seeded project and holds its writer open without bytes. A production AFT `read` reaches `read_magic`, whose blocking `File::read` is proven by the FIFO inode/FD in the exact AFT PID, a target TID blocked in `read` on that FD, the action's route/correlation ledger, an increased live response-task count, and absence of the matching response frame. The process cut holds AFT under ptrace and stops its exact subc-core/workload publishers while that target-local witness and absent completion are revalidated. After `InjectionGuardProven`, the agent converts the held target to the declared process-wide `SIGSTOP`, resumes publishers, and `/proc/<pid>/status` must show stopped state while the process remains alive. Health probes must escalate exactly at the configured failure threshold, restart the module, and settle that operation before the next gate.

The scenario repeats those independently journaled wedges until health-restart budget exhaustion produces `Disabled`, `enabled=false`. Health restart log records and PID epochs prove each budget increment. `ck module restart` must return typed `module_disabled`. `ck module start` must then re-enable the module, spawn a new PID, reach `Running`, and serve a fresh request from the original client.

Because `restart_count` is not in the public control response, the first all-health cycle calibrates the black-box boundary. After `ck module start`, C04 runs a deterministic `BUD.shared` cycle containing at least one crash-path `SIGKILL` and at least one health-path `SIGSTOP`. Every mixed subaction receives its own fresh FIFO gate, `DUR` barrier, injection cut, cause label, and settlement; settlement closes the FIFO keeper, removes the path, and proves no surviving process holds its inode before the next subaction. The combined ordered subaction count must reach the same terminal boundary as the calibration, even though neither path alone reaches it; the final health-path fault must produce `Disabled`. Two independent counters would permit an extra restart and fail this assertion. The scenario then performs one final `ck module start`, proves the full reset with a fresh healthy request, and leaves the module healthy.

### 10.5 Slow warm and slow configure

C05 starts AFT against a cold seeded multi-root state, then injects one module `SIGKILL` while concurrent clients are active. Cold state is a fixture and client load is the workload, so the only fault action is the kill.

Activation requires a new AFT PID and spawn nonce plus at least one bind observed inside configure. `stackd` tees raw AFT stderr/stdout directly to the evidence PVC with byte offsets and fsync barriers. The workload ledger maps the exact route and configure request ID to the scenario action; the controller accepts only a post-gate `pending_bind_breadcrumb` with that pair, persists its raw bytes, offset, and digest, then joins it to the compact dispatch-path pending-bind metric. `configure_state` must be `queued` or `running`; `scheduler_busy`, `actor_missing`, `not_found`, missing detail, a log gap, or a daemon `{truncated:true}` health payload fails activation. The request ID/state/blocker fields are not claimed to exist in health metrics. A bind merely waiting in the daemon is not enough. Preflight boots real AFT, forces the breadcrumb, and proves lossless action-bound collection before C05 is eligible.

Until `module_warming` ships, accepted transient outcomes are current typed retryable errors such as `module_timeout` or `target_unavailable`. The checker requires every bind to settle, rejects permanent config errors, treats `executor actor is not registered` as a non-regression guard rather than a reproduced fault, and rejects an unbounded registration storm. After warm work converges, a real AFT operation must succeed; catalog presence alone is insufficient.

### 10.6 Clean-exit trap

C06 first opens the same action-bound Broca gate as C03: chaos-aimock is `Held`, the live actor is Active with synced WAL start, and no run/provider completion exists. A ptrace action then makes the selected production module perform `exit_group(0)`. During the section 8.2 cut, every target TID is ptrace-held and the subc-core/workload terminal publishers remain stopped; after `InjectionGuardProven` the injected target thread alone runs the exit syscall, and publishers resume only after zero-exit proof. Enrolled host-witness death proof, not the provider socket close, authorizes the episode's durable `Abandoned{ClientLostBeforeDelivery}` before handler close; operator restart and same-send reconciliation then prove recovery. This injects process state from outside the binary and does not require a test hook or signal handler. Runner architecture, seccomp policy, Yama policy, register injection, and the exact syscall sequence are mandatory platform conformance inputs.

The public supervisor response does not expose `last_exit`. Activation therefore requires an agent-signed ptrace transcript bound to action ID, PID and start time, and executable hash, recording attach, register/syscall setup, `PTRACE_O_TRACEEXIT`, and zero exit-event status, plus the public transition to `Stopped`; host-witness independently proves the exact PID and starttime dead. The daemon must remain alive, and `ck module restart` must return the module to `Running`. A command-channel-closed error is the direct regression failure. Failure to perform and causally attest the ptrace primitive fails preflight; it is never substituted with a signal.

### 10.7 Port squatter

C07 runs only in an agent-bearing process profile and is a journaled ordered composite. The section 8.2 container cut precedes the effect-executor's `stack` kill, and host-witness proves death before surviving participants resume. The replacement `stackd` requests a grant, host-witness attests its exact runner-admitted container incarnation, and the executor holds it in `AwaitingSpawnRelease`; every retry returns the same non-deliverable pending record and no signed grant exists. The surviving agent then binds the now-free configured loopback port and records the listening inode and owner PID. Only after that activation proof does runner/controller policy request the executor's `ReleaseAuthorized` CAS; atomic preparation, delivery, and consumption then complete before daemon startup. The daemon must fail loudly without overwriting a live foreign listener or publishing connection material that authenticates to the wrong process.

The failed stack container exits after persisting the bind error. Its next replacement remains grant-blocked while the squatter owns the port. Heal releases the listener, attests death of the failed stack generation, and authorizes the effect-executor to grant the new incarnation; Kubernetes then starts a fenced stack successfully with a new key and daemon ID. The surviving workload client recovers through the normal reconnect path.

### 10.8 Connection-file hostility

C08D tests deletion and C08C tests valid-shape corruption of port or key. Each has one mutation and one action ID. The agent fsyncs a byte-for-byte backup before mutation. Activation is the missing path or changed hash plus a failed fresh-client connection.

Before mutation the controller opens an authoritative interval in the complete daemon structured log and binds the exact daemon PID and connection-file path. `WDG` requires the first post-mutation watchdog failure for that same daemon/path to have `stage=connection_file` and `consecutive_failures=1`; C08D requires the missing-file error and C08C requires key/port divergence. Existing authenticated connections must also complete a control request, proving file damage did not retroactively poison them. The checker does not require republish.

Heal restores the original bytes and permissions atomically. The original connection still works and a fresh client must authenticate afterward.

### 10.9 Disk-full and fsync delay

Before product startup, the storage-profile agent enters the `stack` process mount namespace with `nsenter`, attaches the target's state-PVC image to a loop device, creates a device-mapper target, mounts the filesystem at the store root, and returns a readiness attestation that releases `stackd`. Matching mount IDs and sentinel digests from agent and product views prove visibility. Evidence remains on a separate PVC and mount.

For disk-full, the agent writes and fsyncs ballast through the product-visible mount until it returns real `ENOSPC`, then drives a mutating operation. For latency, the agent atomically reloads the target's mapper table with a declared delay. Activation joins mapper-device I/O deltas with measured completion latency of a sentinel sync barrier on the same mounted filesystem; it does not claim device-mapper can count product `fsync` syscalls. Each scenario has one store target; neighbor stores are separate images and mapper devices.

The target may succeed before the fault boundary or fail honestly. It may not emit a success terminal for data absent after restart. The daemon and unrelated modules remain alive. Heal removes ballast or delay, verifies mount and filesystem state from both namespaces, and requires a fresh successful operation. If mount-namespace entry, loop-device access, propagation, or cleanup fails conformance, these rows remain blocked rather than falling back silently.

### 10.10 WAL torn tail

The Broca WAL writer is an in-process Tokio blocking task, not a separately killable process, and the shipped daemon does not expose a per-module zero-restart setting. C10 therefore uses the shipped restart policy rather than inventing one.

C10 runs in `process-deterministic`. Before the workload baseline, the agent establishes thread-group-complete tracing of subc-core. It enumerates every `/proc/<tgid>/task/<tid>`, `PTRACE_SEIZE`s each TID with `PTRACE_O_TRACEFORK|PTRACE_O_TRACEVFORK|PTRACE_O_TRACECLONE|PTRACE_O_TRACEEXEC|PTRACE_O_TRACEEXIT` and without `PTRACE_O_EXITKILL`, interrupts each tracee, waits for its ptrace-stop, then re-enumerates and repeats until all known TIDs are stopped and no uncovered TID remains. TID start times and installed options are verified before the agent fsyncs `TraceCoverageProven`; only then are all threads continued and the functional baseline reproved. Exit-during-bootstrap is accepted only with a causal wait record, while attach denial, another tracer, uncovered TID, or non-convergence fails closed.

After coverage, every fork, vfork, clone, exec, exit, and signal-delivery stop is journaled. Newly created TIDs remain stopped until the agent verifies their identity/options. Non-target children and signals are passed through immediately and unchanged; only a matching Broca replacement is held at `PTRACE_EVENT_EXEC` before module code runs. The agent fsyncs `HeldAtExec` before acknowledging it, so a Tokio supervisor future spawning from any traced worker TID cannot hide a PID epoch. The controller arms the next chaos-aimock episode, then continues that exact PID and start-time/executable-hash generation. On controller restart the still-live agent returns the journaled held event by action ID; agent restart, tracer loss, uncovered TID, or unclassified event fails the scenario rather than continuing an unobserved generation.

For each generation, the surviving workload client reissues the identical `session.send` with the original `send_id`; shipped `FreshOrResume` reconstructs the unfinished run while chaos-aimock uses a separately armed 1-based episode. The gate requires the current live actor's `session.status=Active` (never WAL-only `run.status`) and a new chaos-aimock request-arrival record for that indexed episode. The controller crosses a fresh indexed durability barrier whose durable WAL head is strictly beyond the prior barrier, then obtains the process cut over Broca, subc-core, and workload. While they are stopped, the agent fsyncs and revalidates the advanced WAL head, current `Held`/Active witnesses, and absent provider/run completion; only `InjectionGuardProven` authorizes `SIGKILL`. Enrolled host-witness exact PID death proof, not socket closure, authorizes `Abandoned{ClientLostBeforeDelivery}` before handler close and surviving publishers resume; the subaction settles before the next episode is armed. The source-pinned effective budget in `expected-evidence.json` declares one symbolic generation/subaction witness per expected index; each binds once before its guarded kill. At its boundary public lifecycle must be `Failed`, `live=false`, the agent must attest no process, and the trace must show no unconsumed replacement event; an early or late boundary fails instead of discovering a count dynamically.

At that boundary the cached public health field may still be stale `ok` under shipped behavior and is recorded as such, not used as activation. The agent records WAL size/digest and truncates a nonzero suffix from the active final record. Before operator recovery, `TraceDisarmRequested` interrupts every live tracee, converges the tracked set, detaches each while preserving any pending signal, and verifies `TracerPid: 0` plus no ptrace-held/stopped tracee for subc-core or any surviving descendant. The agent fsyncs `TraceDisarmed`; only then may the state-correct operator restart spawn an untraced Broca. Every trace transition, kill, latch episode, truncation, and disarm is separately journaled, so controller replay cannot skip a gate, repeat a mutation, or trap the recovery generation.

After restart:

- the last complete record prefix replays;
- the torn tail is discarded or truncated according to the shipped WAL contract;
- no terminal event is invented;
- no side effect executes twice;
- `run.status` and subscription replay converge on the same state;
- the original client resumes or reconciles without process restart.

Mid-stream corruption is a separate fail-loud case and must not be mislabeled as a recoverable torn tail.

### 10.11 Daemon restart with key rotation

Deterministic C11 does not claim a mid-operation cut. It first proves established authenticated managed-client sessions, drains all operation ledgers to an explicit zero-in-flight quiescence marker, then uses the section 8.2 container cut to freeze stack/workload cgroups and revalidate that marker from closed authoritative intervals. Only `InjectionGuardProven` may authorize the effect-executor's `container-kill`. Soak may observe organically in-flight calls, but those observations cannot satisfy the deterministic C11 conformance oracle. The container runtime, not an in-process signal, owns daemon-generation cleanup. The workload and fault-agent containers survive, and workload is unfrozen only after old stack-container death is attested.

Activation requires host-witness attestation that the old stack container cgroup and every old daemon/module PID are gone. Host-witness must measure the new stackd-only root, the runner must create exact epoch admission, and `stackd` must complete the release-authorized grant handshake before spawning a daemon. Evidence includes admission, signed grant, new container ID, daemon PID, daemon ID, and authentication key. The old key must be rejected. `FEN` fails if product startup precedes the grant or any old-generation process overlaps.

All surviving managed clients must reread the connection file and recover. Authentication failure during the race is transient, but successful old-key authentication is forbidden. The original quiesced client processes must reconnect and issue fresh post-heal operations; C11 makes no deterministic settlement claim for a pre-fault operation. Any organically in-flight soak operation still uses its declared settlement strategy and can only add a failure, never satisfy conformance.

### 10.12 Whole-pod kill

C12 runs only in the agent-bearing `process-deterministic` profile. Before dispatch, the controller persists the action and a production signed `ArmLatch` reaches `Armed` under the exact term, freshness, receiver, nonce/ordinal, and prior-receipt contract in section 5.5; the workload then sends the preallocated stable `send_id`. Chaos-aimock's pre-decision ingress ledger persists the request bytes and identity, then atomically enters `Held` with that locked digest before withholding the selected nonterminal response. LLM-runner must report the live session Active with synced WAL start. The workload quiesces new dispatch, fsyncs its operation/acceptance ledger, and confirms no terminal. The agent fsyncs WAL observation, process snapshot, and cgroup snapshot. Barrier acknowledgements bind action ID, scenario revision, pod/container/fencing epochs, the exact expected participant manifest, offsets, and digests.

That barrier does not authorize PodChaos. Host-witness next freezes the complete target pod cgroup, waits for a stable frozen task set, opens the evidence files through the frozen container/host mount, fsyncs any final bytes, and signs a second Active/WAL-synced/no-completion snapshot. The controller simultaneously requires the exact chaos-aimock episode to remain `Held`, then fsyncs `InjectionGuardProven`. Only the effect-executor may create zero-grace PodChaos, and the pod remains frozen until host-witness attests every old CRI container/cgroup dead. A provider arrival before `Armed`, any terminal in the final cut, participant drift, inability to freeze, or chaos-aimock restart fails activation. Failure cleanup may request a signed `AbortLatch`; only valid current authority durably written as `AbortAuthorized` before `DeliveryStarted` yields `Aborted` before the pod is unfrozen. Invalid, missing, stale, or conflicting authority never does. Otherwise the section 5.5 pre-/post-watermark disposition applies before unfreeze; there is no path that resumes an uncommitted stale barrier.

If the controller restarts before the injection cut, the independent chaos-aimock process remains `Held`; the controller verifies that durable state and requests a fresh barrier. If it restarts while the pod is frozen, it reconciles the host-witness guard journal and effect-executor record: an unstarted effect may take the signed abort/unfreeze path only with current verified authority, while `Executing` or later must reconcile PodChaos and death without releasing the cut. Invalid abort authority follows the watermark disposition and never fabricates `Aborted`. If evidence is inconsistent or the pod is unexpectedly absent without an executor action, it enters the containment saga; it never proceeds from a stale acknowledgement. A chaos-aimock restart follows the exact recovery table in section 5.5 and fails the scenario; malformed, truncated, hash-invalid, or contradictory aimock evidence prevents both listeners and escalates the campaign to `InfrastructureFailed`.

API deletion and socket close are not death proof. Activation requires enrolled host-witness attestation that every old CRI container and cgroup is gone. The exact host-witness envelope and closed attempt-1 `AimockDeathProof` close only the immutable dead handler attempt and leave the episode `Held`, with its locked request identity and script unconsumed. A valid current signed `ReleaseLatch` must then compare-and-set the exact Held receipt to `ReleaseAuthorized`. Host-witness must directly observe the newly enrolled client process and sign `chaos.aimock-client-replacement-eligibility/v1`, binding that process/incarnation/binding, the exact closed attempt-1 death receipt/proof, exact prior Held or ReleaseAuthorized receipt, original accepted Arm T0 receipt/digest and four response identities, locked provider, attempt 2, and campaign/action/episode/receiver/freshness/admission. The sidecar verifies the full chain under `receiver.lock`; only ReleaseAuthorized permits one replacement to append and fsync `DeliveryStarted` and receive the script. The artifact is not a control command, reserves no nonce/ordinal, and any drift, pre-release use, or second attempt is rejected without transition. Death after that watermark is `DeliveryAmbiguous{ClientLostAfterDeliveryStarted}` and cannot authorize replacement delivery. Host-witness measures the replacement's stackd-only roots, the runner creates exact container-epoch admissions, and only then may the executor complete the release-authorized grant handshake and product startup with the same ordinal/PVC identities but new Pod UID and containers. Failure to attest death/root, admit the epoch, consume the grant, or attach the PVC before the deadline fails the scenario and blocks startup.

The old client machine dies, so C12 does not claim original-client recovery or a client-side `NotSent`/`OutcomeUnknown` callback. A replacement client reconciles the durable operation by resending/querying the same `send_id`. The prime assertions are controller generation fencing, WAL replay and durable run recovery, stable `send_id` to `run_id`, at-most-once side effects, no invented terminal, and successful post-heal work without deleting persistent state. The separate capability-gated `C12F` variant uses `process-deterministic/federation-direct-aimock`, selects `FED`, and snapshots federation identity alongside the C12 operation. The same PVC recovery must preserve the fed-store incarnation and its monotonic counter; the first post-replacement effect must continue the full federation identity sequence rather than deriving identity from the new stackd boot key or fencing epoch. This evidence is never conditionally added to plain C12.

### 10.13 Federation network partition

This family is enabled only when `fed-module` is present in the artifact and capability manifests. Two `platform-real/federation-direct-only` stack pods establish a real `fed:` peer relationship over their exact bidirectional `fed-peer:17443` Services, with rendezvous/relay configuration absent and no aimock or external-provider data edge. The compiled and actively probed forbidden complement proves those alternatives unreachable before NetworkChaos partitions only the inter-pod link.

Activation requires the Chaos Mesh resource to report active and a nonce probe on the selected federation path to stop arriving while an unpartitioned control path remains live. The checker then requires:

- peer reaping within three observed keepalive windows;
- correct dormant-versus-partitioned classification;
- no cross-universe daemon death;
- every cross-peer effect settles exactly once after heal, joined by `(authenticated origin device public key, fed-store incarnation, monotonic sequence)`;
- original surviving clients recover without restart.

That full tuple is the shipped federation identity and is carried unabridged in both peer ledgers. A digest or display effect ID may index it but cannot replace any component. Stackd's ephemeral boot key, pod/container identity, and fencing epoch are transport-generation evidence only, never federation identity. The checker snapshots the fed-store incarnation/counter before the partition and proves monotonic continuity after heal.

Heal asks the effect-executor to delete the exact NetworkChaos CR with section 8.3 identity preconditions, waits for finalizer removal, and requires the blocked federation nonce plus keepalive traffic to resume. The controller counts protocol keepalive observations rather than sleeping for a nominal duration.

### 10.14 Provider faults

C15N is deterministic NetworkChaos between a `platform-real/aimock-only` stack and the exact `chaos-aimock-data:8080` edge; the admitted network graph has no external-provider, proxy, rendezvous, relay, or federation data edge. Activation requires active Chaos Mesh status, target-side connection failure or bounded delay, and chaos-aimock non-arrival for a known nonce while a control service remains reachable. Heal asks the effect-executor to delete the exact CR with the replay preconditions in section 8.3, waits for finalizer removal, and requires the same nonce path to work again.

C15R is deterministic chaos-aimock response injection. Chaos-aimock journals a selected 429, 5xx, truncated stream, or reset action before serving it. The journal plus client observation proves activation.

Free-provider failures are observational soak inputs, not injected conformance faults. They close as `NotObserved` at the configured observation deadline when an organic gate never opens, never block the conformance matrix, and never substitute for C15N or C15R.

### 10.15 Memory pressure

C18 applies StressChaos memory pressure to the `stack` container below its memory limit while real work is active. Activation requires a declared `memory.current` watermark and pressure or reclaim delta. `memory.events.oom_kill` is snapshotted before pressure and must have zero delta through `HealProven`. The daemon, modules, and workload outcomes must remain honest and recover after pressure removal.

A targeted OOM-kill row is not claimed until the platform can place a real production worker in a dedicated delegated cgroup and prove the kernel killed only that target. Whole-stack OOM is treated as a machine casualty, not a module-isolation test.

## 11. Workload driver

The workload driver is a first-class test component. Faults are injected only after it proves the target behavior is active.

### 11.1 Deterministic traffic

Nightly scenarios use production chaos-aimock for byte-exact assertions. It runs outside the stack pods so NetworkChaos can affect provider traffic. Its receiver/action journal is keyed by campaign, scenario, universe, action, session, 1-based episode, operation, nonce/ordinal, receiver incarnation, and canonical request identity, persisted on its own PVC, and copied into the campaign specimen. The pre-decision ingress ledger and signed control/receiver attestations are separate authoritative source intervals joined by exact positions and digests.

Deterministic workloads include:

- real AFT read and edit calls against seeded repositories with unique nonces;
- multi-root indexing and callgraph work;
- Broca multi-turn sessions with queued work, subscribers, cursor replay, and `run.status`;
- Magic Context transform traffic with realistic conversation shapes and durable store checks;
- Synapse local embed, batch, result, admission, and worker traffic using pinned local models;
- federation effects when the capability is present.

A served-turn journal entry, matching tool result, durable state mutation, and final terminal are separate proofs. One cannot substitute for another.

### 11.2 Real free-provider traffic

Soak adds normal provider catalog entries for OpenRouter `:free` models and the opencode-go free tier only in `platform-real/free-provider-observe` C15O universes. Those pods do not run a privileged in-pod agent. The authenticated capability fixes exact provider FQDNs and the runner-resolved finite port-443 endpoint set admitted by section 17; no direct provider edge exists in any deterministic network class. Ephemeral credentials are supplied through an existing Kubernetes Secret and normal CortexKit configuration. They never appear in chart values, logs, specimens, or the repository.

Organic 429, 5xx, truncation, rate limiting, and provider disconnects are observational chaos inputs. The suite reports classification, liveness, and recovery but does not count an unobserved organic error as a failed or passed conformance injection. Raw provider payloads are redacted before specimen storage.

Free traffic never replaces chaos-aimock. Every byte-exact, network-activation, or exactly-once oracle remains deterministic.

### 11.3 Operation ledger

Before dispatch, the driver fsyncs an intent record containing:

- operation ID and universe;
- session, `send_id`, and expected or observed `run_id`;
- route, client, daemon, module, pod, and fencing epochs;
- request digest and side-effect nonce;
- for federation, the authenticated origin device public key, fed-store incarnation, monotonic sequence, and any derived display effect ID;
- provider mode;
- expected settlement classes and strategy ID.

It then appends writer acceptance, protocol events, durable observations, and the terminal. Before an abrupt fault, the driver fsyncs through a known ledger offset and returns its digest to the controller's durability barrier. The invariant checker joins this ledger with client events, chaos-aimock journal, target filesystem state, WAL, and supervisor state.

### 11.4 Settlement strategies

Every operation class declares one strategy:

| Strategy | Eligible operations | Post-fault proof |
| --- | --- | --- |
| `durable_run` | Broca and Magic Context operations with stable durable IDs | `send_id`/`run_id`, status or replay, WAL/store cursor, and effect nonce converge |
| `queryable_effect` | AFT edits and other uniquely tagged mutations | read the real target state and prove the nonce exists zero or one time |
| `idempotent_read` | AFT reads, catalog, health, Synapse embed/query | retain honest original classification, then reissue after heal for recovery; no side effect is inferred |
| `federated_effect` | federation operations with the shipped identity tuple | join both peer ledgers and remote durable state by `(authenticated origin device public key, fed-store incarnation, monotonic sequence)`; a derived effect ID is only an index |
| `provider_stream` | deterministic chaos-aimock/provider streams | provider journal, received bytes, terminal framing, and truncation/error flags agree |

`OutcomeUnknown` is a valid terminal classification for the original call. A side-effecting strategy must additionally reconcile by its persisted progress deadline. Non-idempotent operations without a durable or queryable strategy are not eligible for fault scenarios.

## 12. Invariant checkers

Checker IDs and stable core-assertion IDs are part of the scenario schema and specimen. A selected checker cannot be dropped by a capability conditional, and compilation rejects any core assertion with no consuming checker.

Before checker compilation, the controller verifies exact campaign and phase admission. Post-baseline scenarios also require their serving epoch; C01 instead predeclares a genesis-epoch slot that binds after its low-limit container is measured and before grant authorization. Authenticated GitHub/release evidence, host-witness enrollment plus `runtime-image-attestations.jsonl`/`runtime-artifact-reports.jsonl`, and executor public-key binding establish the admitted container epoch and its fixed executable set. Later PID and starttime/exe/spawn observations are evidence within that epoch, not per-process admission. Controller-selected paths/probes, Pod status, image-local claims, and agent hints cannot establish provenance. Every control request and evidence binding carries campaign/release/policy, CA/admission-signer SPKI, phase admission, current admission head/root/storage generation, witness validity, and executor-key digests. Missing, expired, revoked, replaced, stale, or mismatched state blocks the machine before a fault can arm.

Before baseline, or before C01's `BootInjectionRequested`, scenario compilation persists and fsyncs immutable `expected-evidence.json`. It contains deterministic action/subaction IDs, an authoritative-source registry, and symbolic witness slots. Each slot declares its checker and assertion IDs, exact nonzero witness cardinality, record kinds, resolver predicate, source interval, and required/forbidden predicate. Future values such as replacement PID and start time, pod/CRI UID, fencing generation, or probe sequence are symbols, never guessed physical identities. An asynchronous predicate occupies one exact witness slot whose witness may reference a complete variable-length record sequence; exact cardinality applies to required witness objects, not to every background record in that source.

Every authoritative source is opened with an fsynced start cursor/digest before the action that can affect it. C01 opens runner, OCI, and host-log intervals before creating the stack pod. As physical identities appear, `evidence-bindings.jsonl` binds each symbolic slot once through a controller SQLite compare-and-set to the concrete identity and source range; rebinding or a second candidate fails. Action requests carry the immutable template digest plus the current append-only binding-root digest. Every pre-effect targeting/admission slot must be bound before its effect; post-effect identity slots remain symbolic and bind on first observation against a parent authoritative stream whose start boundary was already open. At `InvariantsObserved`, `PostHealProven`, or the first failure/containment terminal, the controller fsyncs closing cursor/digests for every source interval.

Checkers scan the complete authoritative bytes between those boundaries and derive witnesses from raw product, receiver, kernel, Kubernetes, and workload records rather than trusting a producer-selected checker stream. Every checker-relevant record in the interval must classify as a consumed witness, explicitly allowed background, or forbidden; forbidden or unclassified relevant records fail. A diagnostic stream that can contain an adverse fact for a selected assertion must be authoritative and closed, not placed in an unrestricted raw-log category. Physical records shared by multiple checkers are produced once and referenced by explicit evidence key. Missing/zero slots, unresolved or multiply resolved symbols, missing records, forbidden/unclassified records, duplicate witness identity, unconsumed slots, incomplete intervals, or digest mismatch fail the scenario. The template, binding log/root, closed interval table, derived witness objects, and assertion-consumption map are all specimen evidence.

### 12.1 `ACT`, fault activation

Rejects a scenario unless the platform reports the requested action and target-local evidence confirms it. Platform status alone is insufficient. Examples include stopped process state, changed PID epoch, observed probe misses, real `ENOSPC`, a path probe blocked by NetworkChaos, or host-witness-attested container death. For C15N and C16, ACT additionally consumes the admitted `network-allowlist.json` and `network-forbidden.json`, the pre-injection observed reachable graph, every required allowed/forbidden connectivity result, and the post-injection nonce/control probes. C15N fails if any provider/proxy/relay/federation data edge other than selected aimock exists; C16 fails if any aimock/provider/proxy/rendezvous/relay or second federation data edge exists. Missing graph evidence or an unexpected successful forbidden edge fails before NetworkChaos status can activate the fault.

### 12.2 `DUR`, durability barrier

For abrupt process, container, or pod faults, verifies the exact binding-resolved ledger and snapshot participants were fsynced, then requires the section 8.2 progress-impossible cut, final manifest-predicate revalidation (target-local incomplete execution plus absent completion for mid-operation rows, explicit quiescence for C07/C11), and durable `InjectionGuardProven` before the effect. It fails on participant drift, writes by a manifest-declared frozen participant beyond its final offset, missing guard abort/release evidence, or injection before the guard commit; external agent/executor activation records use separately declared streams.

### 12.3 `DS`, daemon survival

Whenever selected, the evidence template predeclares a daemon-identity slot and interval; baseline binds the slot once to the observed PID/ID and opens the interval. Module, store, descriptor, and bounded whole-stack pressure rows require that daemon identity to remain unchanged, `server.describe` to succeed, and a control request to complete after the guarded or pressure interval. C01 measures from `BootstrapCorrectionObserved` through `PostBootstrapProven`; C18 measures baseline through pressure heal. A full daemon/container/pod replacement row does not select `DS`.

### 12.4 `HH`, health honesty

For a running health-capable module, each observed cadence must contain a current probe result or the shipped non-ok transition at the configured threshold. A running module without a configured health probe must instead remain explicitly `unknown`; the checker never relabels that value as healthy and requires lifecycle `running` plus `live=true` and a successful module-specific admission request before and after the fault. For terminal `Failed`, `Stopped`, or `Disabled`, the oracle is the lifecycle state plus public `live=false` and host-witness-attested process absence; the last cached health value is recorded but never treated as a current probe. Thus shipped stale `ok` on terminal exit neither blocks activation nor passes a liveness assertion. Capability entries name the supervision transport, task/runtime dependencies, locks touched by the probe, and whether the exposed value is current or cached.

### 12.5 `SET`, settlement

Every binding-resolved intent witness receives one terminal client classification: proven success, typed module/provider error, `NotSent`, or `OutcomeUnknown`. Side-effecting strategies then reconcile through their declared source of truth before their persisted progress deadline. Federated effects must reconcile by the full shipped identity tuple, not a display ID. A latched chaos-aimock episode independently closes as exactly one of its four public durable terminals with a legal required cause; client classification and provider terminal cannot substitute for each other.

The checker rejects a missing terminal where the client survived, two success terminals, success without the required effect, more than one effect nonce, or an effect incompatible with its result. For chaos-aimock it also rejects an unknown terminal/cause pair, operational failure labeled `Aborted`, `Aborted` without one embedded complete proof joined to the exact `AbortAuthorized` prior receipt, any separate abort-completion frame, pre-watermark ambiguity without uncertainty, any post-watermark abandonment, `CrashRecoveredBeforeAbortTerminal` without an exact pre-watermark unterminalized `AbortAuthorized` cut plus old-sidecar death/closure proof, and any delivery attempt after a terminal. It requires exact closure/death proof for every handler, one post-closure `EpisodeBoundary` per terminal episode, and matching recovery-seal summaries. Death inputs must satisfy the closed `AimockDeathProof` attempt union; C12 attempt 2 additionally requires the signed replacement-eligibility chain, exact attempt-1 death and prior receipt, observed new client process/incarnation/binding, accepted Arm T0 receipt/script identity, locked provider identity, and ReleaseAuthorized before delivery. For whole-pod death, where the client cannot emit a terminal, the durable operation identity must reconcile from the replacement client without an invented classification.

### 12.6 `ISO`, cross-module isolation

During a target-scoped module, store, or descriptor fault, a designated neighbor control and data operation completes. Process epoch, route, result, and store/device identity prove that the neighbor was not silently restarted, faulted, or bypassed. Whole-container, whole-pod, and whole-stack resource faults instead use their explicitly scoped machine-level invariants.

### 12.7 `BUD`, supervisor anti-flap

Counts automatic PID epochs and causal health-restart records against the shipped budget, requires the state-correct terminal, and proves no further automatic spawn occurs. `boundary` mode ends there; `reset` mode additionally requires a second bounded fault cycle after the operator recovery verb to receive the full budget. `shared` mode calibrates a single-path boundary, resets, then requires a mixed crash-plus-health sequence to exhaust at the same combined ordinal while neither individual path reaches its own calibrated count. C03 uses `reset`, C04 uses `shared` plus final reset recovery, and C10 uses `boundary`. The evidence template lists a symbolic witness for every indexed subaction and its `crash` or `health` path; missing, extra, reordered, or wrong-cause evidence fails. This is a black-box proof because public supervisor control responses do not expose `restart_count`.

### 12.8 `REC`, post-heal recovery

When the workload process survives, its original PID/client epoch must reconnect or reuse its connection and complete a fresh operation. Daemon replacement must expose the new daemon epoch; module replacement must expose the new spawn nonce. A replacement client does not satisfy these cases.

For C12 whole-pod death only, a replacement client is required. It must recover the same durable operation identity and prove at-most-once effect before new work.

### 12.9 `BYT`, byte honesty

Compares ingress method/raw-target/selected-header/body and domain-separated request-identity digests, locked episode identity, control request bytes, nonce-bearing effects, immutable accepted Arm T0 canonical-byte digest and `ArmT0PublicationReceipt`, `armCommandBundleSha256`, `responseScriptSha256`, byteLength, status, content type, stream terminal shape, independent Broca received-byte evidence, and provider error flags. Through the preopened safe directory descriptor it reopens the exact prior Armed T0 bundle, requires receipt identity/metadata equality, and recomputes its canonical digest and response identity at Arm, Release, Abort, provider, delivery, replay, evidence, C12 replacement, and duplicate cuts. It rejects a caller-supplied arm pointer or script/digest field, `commandBundleSha256 != armCommandBundleSha256` at Arm, a missing/symlinked/mutated bundle, digest or descriptor drift, script bytes not loaded from that T0 bundle, truncated content labeled complete, error payloads labeled success, a `DeliveryStarted` watermark not fsynced with the exact identity before the first delivery side effect, and a fixed expected string not derived from the real operation.

### 12.10 `FEN`, generation fencing

Requires a current executor term; phase-exact admission and admission head; receiver-local freshness-lease ID/digest/expiry evidence; witness validity epoch; executable root and applicable storage and chaos-aimock volume generations; current signed volume-enrollment head with non-regressing authority/Store heads; host-witness final lease; grant-Consumed digest; executable fd/hash; and complete `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed -> SpawnLeaseIssued -> ChildExecHeld -> SpawnLeaseConsumed -> ChildReleased`. It rejects spawn after freshness expiry or before host-witness releases the pre-user-code exec stop. Replacement mode additionally consumes the exact receiver-generation quiescence record and proves `PriorHeadActionsEnumerated`, every prior-head action terminally reconciled to `NotStarted|Completed|OutcomeAmbiguous`, `OldDeliveryAuthorizationRevoked`, `OldMutationWorkersKilled`, `NoOldContinuationEligibleProven`, external old receiver revocation/death/lock release, new-sidecar lock and full replay, sidecar-owned supersession, volume-head acknowledgment, recovery seal plus subsequent readiness receipt, required new-head acknowledgements, old CRI/cgroup death, and no serving overlap. `OutcomeAmbiguous` cannot pass FEN and enters quarantine. `FEN(genesis)` additionally requires locked no-prior proof against the exact current `everEnrolled:false` runner ledger and rejects wipe/rollback/snapshot re-genesis; it otherwise binds the admitted first-container identity and proves the spawn chain without prior-death or prior-head-quiescence prerequisites.

### 12.11 `FED`, federation

Joins both universe ledgers by the exact `(authenticated origin device public key, fed-store incarnation, monotonic sequence)` tuple and proves path activation, dormant/partition state transitions, counted keepalive-window reaping, and exactly-once settlement after heal. It rejects a tuple component missing from either side, tuple reuse, sequence regression, or substitution of stackd's ephemeral boot key/fencing epoch. For the distinct C12F row, it also requires the fed-store incarnation and counter to persist across PVC remount before the next monotonic effect.

### 12.12 `WDG`, watchdog detection

Selected by C08D/C. It scans the complete closed daemon-log interval opened before connection-file mutation and requires one action-bound first failure after `ACT`: same daemon PID, exact connection-file path, `stage=connection_file`, `consecutive_failures=1`, and monotonic action-to-log delay no greater than configured interval plus its source-defined 10% jitter bound plus watchdog deadline. C08D consumes the missing-file error witness; C08C consumes the key/port divergence witness. Absence, another stage/path, streak greater than one as the first post-action record, daemon replacement, recovery before detection, or a failure outside the authoritative interval fails. This checker proves the shipped detection-only contract and never infers file repair.

### 12.13 `EAD`, executor admission

This campaign-global checker is a prerequisite of `ExecutorReady`, calibration, scenario enablement, and every scenario. It consumes the exact credentialless executor Pod specification; host-witness CRI/root/config/command and root/head attestations; immutable executor-epoch admission; TokenRequest audience, Pod UID, expiry, and response digest; generation-key fingerprint; the single-use credential-unseal lease and held receive boundary; lease consumption; in-memory-only credential receipt; proof that no token/key Secret, volume, environment, argv, or disk artifact exists; and the final possession/readiness acknowledgement. Every refresh repeats the current epoch/head/root and bound-token checks. Missing, reordered, stale, replayed, persisted, pre-attestation, or post-drift credential evidence fails `EAD` and enters `InfrastructureFailed`; executor replacement is forbidden. The passing campaign-level result digest is copied into every specimen provenance index so no scenario can be finalized without consuming it.

### 12.14 Mandatory sets

- Every campaign and scenario: add campaign-global `EAD`; its passing result is required before any phase effect or scenario checker.
- Every conformance fault: `ACT`, `SET`, `REC`, `BYT`.
- Abrupt process/container/pod fault: add `DUR`. Store pressure without process/container/pod death does not require `DUR`.
- Module-only lifecycle fault: add `DS`, `HH`, `ISO`; budget-boundary scenarios add `BUD`.
- C01 boot genesis: add `FEN(genesis)`. Stack-container or whole-pod replacement: add replacement-mode `FEN`. Whole-pod fault also replaces original-client `REC` behavior with its C12 branch.
- Federation fault: add `FED`.
- Connection-file hostility: add `WDG`.

A row may add checkers but may not remove its mandatory set. The scenario compiler expands every matrix core-assertion phrase into stable predicate IDs and requires at least one consuming checker: campaign executor admission (`EAD`), activation (`ACT`), pre-fault durability/cut (`DUR`), daemon continuity (`DS`), health/cadence (`HH`), settlement/side effects (`SET`), neighbor isolation (`ISO`), budget/state transition (`BUD`), post-heal client/product behavior (`REC`), byte/digest/authenticity (`BYT`), generation genesis/death/fence (`FEN`), federation identity (`FED`), or watchdog-stage detection (`WDG`). Checker results return the assertion IDs they consumed; finalization rejects an unmapped assertion, consumption by an unselected checker, or a selected assertion with no passing consumer. The prose matrix is therefore a review surface, while compiled scenario predicates are the executable contract.

## 13. Scenario matrix

`D` means deterministic nightly. `S` means randomized soak. `O` means observational only and never counts as conformance. Capability-gated conformance rows fail preflight if selected without the capability. The scenario compiler assigns the immutable network class: C12F=`federation-direct-aimock`, C16=`federation-direct-only`, C15O=`free-provider-observe`, and every other row=`aimock-only`; a row/profile mismatch is a compilation error.

| ID | Fault | Primary target | Observable gate | Activation proof | Core assertions | Checkers | Tier |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C01 | Low inherited FD limit plus multi-root load | subc-core, AFT | AFT roots active | host-witness CRI/runtime limits, admitted genesis container, consumed grant plus current spawn-lease exec release, daemon raise log, measured FD count at least 300 | `FEN(genesis)`, no pre-Consumed or pre-ChildReleased spawn, no `EMFILE`, daemon/AFT and neighbor serve | ACT, FEN(genesis), DS, HH, ISO, SET, REC, BYT | D, S |
| C02I | CPU saturation, separated supervision path | subc-mcp plus AFT control | both modules dispatching and probe cadence active | pressure delta, target probes observed, control reaches miss threshold | subc-mcp answers; no false restart; control follows threshold | ACT, DS, HH, ISO, SET, REC, BYT | D, S |
| C02T | CPU saturation, threshold policy | AFT | exact AFT incarnation dispatch and probes active | pressure delta; same-PID misses -> Unresponsive -> causal health-restart record -> death/replacement | reject crash/report/signal causes; no restart before threshold; one at threshold; recovery | ACT, DS, HH, ISO, SET, REC, BYT | D, S |
| C03 | Repeated module `SIGKILL` mid-request | Broca | aimock Held + actor Active/WAL sync + no completion | guarded signal 9 and PID epochs | public `Failed`, causal escalation evidence, no flap, full budget after restart | ACT, DUR, DS, HH, ISO, BUD, SET, REC, BYT | D, S |
| C04 | Repeated `SIGSTOP` plus mixed crash/health budget proof | AFT | exact AFT PID holds unique action FIFO in blocked `read_magic`; no response | guarded process state `T`; indexed crash/health causal records | exact threshold, `Disabled`, restart rejected, `BUD.shared`, start reset | ACT, DUR, DS, HH, ISO, BUD.shared, SET, REC, BYT | D, S |
| C05 | Cold respawn and slow configure | AFT | new PID plus pending bind inside configure | exact request ID, queued/running breadcrumb, untruncated health | typed transients, no actor storm, every bind settles, eventual operation | ACT, DUR, DS, HH, ISO, SET, REC, BYT | D, S |
| C06 | Unexpected clean exit 0 | Broca module | aimock Held + actor Active/WAL sync + no completion | guarded causal ptrace exit transcript plus public `Stopped` | command loop alive, daemon/neighbor survive, same-send restart recovery | ACT, DUR, DS, HH, ISO, SET, REC, BYT | D, S |
| C07 | Port squatter across stack-container restart | subc-core, process profile | quiescent authenticated baseline under cut; old death; replacement grant pending | agent listener inode, executor grant, fenced failed daemon start | safe loud bind failure, no foreign auth, reconnect after release | ACT, DUR, FEN, SET, REC, BYT | D, S |
| C08D | Connection-file deletion | watchdog | original and fresh clients proven | missing path plus fresh-auth failure | first watchdog tick logs connection_file/missing with streak 1; original socket works; exact restore | ACT, WDG, SET, REC, BYT | D, S |
| C08C | Connection-file valid-shape corruption | watchdog | original and fresh clients proven | changed digest plus fresh-auth failure | first watchdog tick logs connection_file/divergence with streak 1; original socket works; exact restore | ACT, WDG, SET, REC, BYT | D, S |
| C09 | Store `ENOSPC` | Broca store | WAL/index mutation active | product-visible mount returns `ENOSPC` | no fabricated durable success, honest health, daemon/neighbor isolation, heal | ACT, DS, HH, ISO, SET, REC, BYT | D, S |
| C10 | Crash-budget drain plus torn WAL tail | Broca, process profile | thread-group trace coverage, held exec, same-send redrive, live actor Active, chaos-aimock arrival, advanced durable WAL head | every traced epoch, public `Failed`, process absent, tail truncation, trace disarm | no skipped/recovery-trapped epoch, prefix replay, no invented terminal/effect | ACT, DUR, DS, HH, ISO, BUD, SET, REC, BYT | D, S |
| C11 | Stack-container kill and key rotation | full stack, process profile | authenticated clients + zero-in-flight quiescence revalidated under cut | old cgroup dead, executor incarnation grant, new container/daemon/key | no generation overlap, original clients reconnect, old key rejected, fresh work succeeds | ACT, DUR, FEN, SET, REC, BYT | D, S |
| C12 | Abrupt whole-pod kill mid-turn | full stack, process profile | Held latch plus whole-pod `InjectionGuardProven` | no post-cut writes, old CRI/cgroups dead, executor new-epoch grant | old attempt closed without terminalizing episode, valid signed release, one exact-digest replacement delivery, PVC/WAL/run recovery, at-most-once effect | ACT, DUR, FEN, SET, REC, BYT | D, S |
| C12F | C12 plus federation identity persistence | full stack plus fed-module, process-deterministic/federation-direct-aimock | C12 cut plus pre-fault fed-store identity snapshot | C12 death/grant plus same PVC fed-store incarnation/counter | first post-heal full tuple continues monotonically; no boot-key/fence substitution | ACT, DUR, FEN, FED, SET, REC, BYT | D, S, gated |
| C13 | Worker crash | Synapse worker | embed admitted and worker active | worker PID epoch changes | typed engine crash/recovery, module and neighbors live | ACT, DUR, DS, HH, ISO, SET, REC, BYT | D, S |
| C14 | Store sync delay | AFT, Magic Context, Synapse | mutating operation active | mapper I/O delta plus same-mount sync-barrier latency | typed outcome, honest health, daemon/neighbor isolation, durable state agrees | ACT, DS, HH, ISO, SET, REC, BYT | S |
| C15N | Provider network partition/delay | Broca to chaos-aimock, platform-real/aimock-only | provider request journaled | CR active plus failed/delayed nonce probe plus live control | byte-honest classification and recovery | ACT, SET, REC, BYT | D, S |
| C15R | Provider 429/5xx/truncation/reset | Broca to chaos-aimock | scripted episode selected | chaos-aimock fault journal plus client observation | exact typed/framing classification, later success | ACT, SET, REC, BYT | D, S |
| C15O | Organic free-provider failure | Broca provider path, platform-real/free-provider-observe | organic error observed | provider response or disconnect journal | classification and recovery report only | SET, REC, BYT | O |
| C16 | Two-universe federation partition | fed-module, platform-real/federation-direct-only | peer and keepalive established | CR active plus blocked fed nonce plus live control path | three-window reap; full origin-key/store-incarnation/sequence tuple settles exactly once | ACT, FED, SET, REC, BYT | D, S, gated |
| C17 | Target-only hard FD exhaustion | AFT | target FD workload active | lowered limit plus real `EMFILE` | daemon and neighbor spawn survive, target reports honestly | ACT, DS, HH, ISO, SET, REC, BYT | S |
| C18 | Bounded memory pressure | full stack | real operations active | memory watermark/pressure delta, zero OOM-kill delta through heal | daemon survives, honest outcomes, no silent zombie, recovery | ACT, DS, HH, SET, REC, BYT | D, S |

### 13.1 Fault by module coverage

`P` is the deterministic primary target, `S` is a soak rotation target, and `G` is capability-gated.

| Fault family | subc-core | AFT | Broca | Magic Context | Synapse | subc-mcp | fed-module |
| --- | --- | --- | --- | --- | --- | --- | --- |
| FD limit/exhaustion | C01 P | C01 P, C17 S | C17 S | C17 S | C17 S | C01 neighbor | G neighbor |
| CPU saturation | C02I/T policy | C02T P | C02I/T S | C02I/T S | C02I/T S | C02I P | C02I/T G |
| Crash loop | must survive | C03 S | C03 P | C03 S | C03/C13 S | C03 S | C03 G |
| Wedge/health disable | must survive | C04 P | C04 S | C04 S | C04 S | C04 S | C04 G |
| Slow warm/configure | route oracle | C05 P | not eligible | not eligible | not eligible | not eligible | not eligible |
| Clean exit 0 | must survive | C06 S | C06 P | C06 S | C06 S | C06 S | C06 G |
| Port squat | C07 P | neighbor | neighbor | neighbor | neighbor | neighbor | neighbor |
| Connection file | C08D/C P | original route | original route | original route | original route | original route | original route |
| Disk full/delay | must survive | C14 S, SQLite WAL | C09 P, app WAL | C14 S, durable store | C14 S, durable store | no persistent store | C14 G |
| App WAL torn tail | must survive | SQLite WAL only | C10 P | store integrity | store integrity | none | G store |
| Daemon/key rotation | C11 P | surviving client; new module | surviving client; new module | surviving client; new module | surviving client; new module | surviving client; new module | C11 G |
| Whole-pod kill | C12 P | C12 | C12 P | C12 | C12 | C12 | C12F G/P |
| Provider fault | daemon survives | tool target | C15N/R P | transform path | local inference control | control path | G transport |
| Federation partition | peer host | neighbor | effect client | transform neighbor | inference neighbor | control neighbor | C16 G/P |
| Memory pressure | C18 P | C18 | C18 | C18 | C18 | C18 | C18 G |

### 13.2 Module coverage expansion

The deterministic matrix uses the incident-owning or highest-value target above. Soak rotates applicable process, pressure, and store faults across capability-declared products, but C05 remains AFT-only. Another module may enter the slow-configure row only after its capability entry names a concrete module-specific in-configure gate, durable action/request identity channel, and non-vacuous checker that pass preflight; AFT's pending-bind breadcrumb cannot authorize another module. Rotation never changes checker contracts silently. Per-module capability entries declare supervision transport, probe dependencies, persistent store path, side-effect oracle, worker hierarchy, recovery surface, fencing mode support including C01 `genesis`, exact failure threshold/restart budget, and any automatic budget-reset window. Calibration rejects missing values or observed drift, so C04 `BUD.shared` cannot race an unspecified reset.

## 14. Specimen capture

### 14.1 Durability model

The effect-executor is the only issuer of Kubernetes faults; the in-cluster agent is a receiver and runner-owned host-witness is the independent host observer. Evidence is split by closure time. A specimen contains exact records available by its scenario close, including a pre-GC intent that never references the specimen digest. Detached campaign provenance contains archive extraction, CA/admission-signer material, complete admission-head and epoch-revocation ledgers, final witness revocations, admission-GC completions, and zero-residual/cleanup records; the sibling final campaign manifest indexes that ledger and every specimen. Boundary-bearing events are fsynced before acknowledgement. Before abrupt injection, workload and agent collectors fsync the scenario-required range and snapshots to the universe evidence PVC, then return action/epoch-bound offsets and digests. When a latch is required, chaos-aimock's durable episode state is a barrier participant. The initial barrier is followed by the section 8.2 progress-impossible cut: agent or host-witness freezes the exact manifest participants, fsyncs and revalidates final target-local incomplete/no-completion or explicit quiescence evidence while participants cannot advance, and the controller fsyncs `InjectionGuardProven`. Only then may the receiver execute the process action or the effect-executor create PodChaos. Bulk diagnostic logs use a recorded bounded flush cadence, but no correctness assertion depends on bytes after the final guarded offsets.

A dead pod can lose process memory and any evidence-PVC write after the acknowledged fsync offsets. It cannot erase the runner-owned volume-enrollment ledger outside the PVC. It also cannot erase:

- controller fault intent and action ID;
- acknowledged ledger and snapshot bytes;
- prior fsynced daemon/module logs;
- state and evidence PVC identity;
- fencing epoch and host-witness death attestation;
- Kubernetes and Chaos Mesh object history captured by the controller.

The replacement is blocked at stackd-only state until host-witness attests old-container death and the new immutable root, the runner creates exact epoch admission, and the release-authorized fencing grant is consumed. `preStop` is not part of the evidence guarantee because abrupt pod kill may not run it.

### 14.2 Directory format

```text
campaigns/<campaign-id>/
├── campaign.json
├── campaign-manifest.json                 # finalized last; excludes itself
├── campaign-provenance/
│   ├── index.json                         # path/size/hash; excludes itself
│   ├── runtime-image.v1.yaml
│   ├── github-run-response.json
│   ├── github-artifact-response.json
│   ├── github-workflow-blob-response.json
│   ├── github-environment-approval.json
│   ├── release-bundle.zip
│   ├── release-bundle-digest.json
│   ├── extraction-index.json
│   ├── release-manifest.json
│   ├── source-lock.json
│   ├── artifacts.json
│   ├── chart.tgz
│   ├── values.yaml
│   ├── active-campaign.json
│   ├── campaign-ca.pem
│   ├── admission-signer.pem
│   ├── executor-public-key-binding.json
│   ├── executor-epoch-admission.json
│   ├── credential-unseal-leases.jsonl
│   ├── executor-credential-unseal.json
│   ├── executor-admission-checker.json
│   ├── admissions.jsonl
│   ├── admission-capabilities.jsonl
│   ├── volume-enrollment-heads.jsonl       # runner-owned host ledger exported as exact signed bytes
│   ├── freshness-leases.jsonl
│   ├── spawn-leases.jsonl
│   ├── receiver-generations-quiescence.jsonl
│   ├── network-allowlist.json
│   ├── network-forbidden.json
│   ├── network-observed.json
│   ├── network-conformance.json
│   ├── rendered-services.yaml
│   ├── rendered-network-policies.yaml
│   ├── observed-services-endpoints.json
│   ├── observed-listeners.json
│   ├── observed-host-firewall.json
│   ├── calibration-evidence.jsonl
│   ├── runtime-image-attestations.jsonl
│   ├── runtime-artifact-reports.jsonl
│   ├── storage-generations.jsonl
│   ├── host-witness-enrollments.jsonl
│   ├── host-witness-final-revocations.jsonl
│   ├── admission-head.jsonl
│   ├── admission-head-acks.jsonl
│   ├── epoch-revocations.jsonl
│   ├── admission-gc.jsonl
│   ├── host-quarantine.json               # when applicable
│   ├── clean-host-attestations.jsonl
│   ├── zero-residual-attestations.jsonl
│   └── cleanup-records.jsonl
├── controller-events.jsonl
├── actions.jsonl
├── fencing.jsonl
├── resource-profile.jsonl
└── universes/<ordinal>/scenarios/<scenario-id>/
    ├── specimen.json
    ├── timeline.jsonl
    ├── fault.json
    ├── provenance/
    │   ├── index.json                     # path/size/hash; excludes itself
    │   ├── campaign.json
    │   ├── active-campaign.json
    │   ├── release-manifest.json
    │   ├── relevant-admissions.jsonl
    │   ├── relevant-capabilities.jsonl
    │   ├── relevant-volume-enrollment-heads.jsonl
    │   ├── relevant-aimock-authority-recovery.jsonl
    │   ├── relevant-aimock-recovery-audit.jsonl # plan/intent/completion/inventory frames and receipts
    │   ├── admission-head-at-close.json
    │   ├── executor-public-key-binding.json
    │   ├── executor-admission-checker.json
    │   ├── relevant-freshness-leases.jsonl
    │   ├── relevant-spawn-leases.jsonl
    │   ├── relevant-receiver-generations-quiescence.jsonl
    │   ├── relevant-network-allowlist.json
    │   ├── relevant-network-forbidden.json
    │   ├── observed-reachable-graph.json
    │   ├── network-conformance.json
    │   ├── runtime-image-attestations.jsonl
    │   ├── runtime-artifact-reports.jsonl
    │   ├── storage-generations.jsonl
    │   └── admission-gc-intents.jsonl     # no specimen digest
    ├── expected-evidence.json
    ├── evidence-bindings.jsonl
    ├── source-intervals.json
    ├── assertion-consumption.json
    ├── workload.jsonl
    ├── supervisor-before.json
    ├── supervisor-after.json
    ├── health-before.json
    ├── health-after.json
    ├── server-before.json
    ├── server-after.json
    ├── catalog-before.json
    ├── catalog-after.json
    ├── processes-before.json
    ├── processes-after.json
    ├── process-events.jsonl
    ├── cgroup.jsonl
    ├── kubernetes.jsonl
    ├── daemon.log
    ├── modules/
    ├── clients/
    ├── provider/
    └── storage/
```

`campaign-manifest.json` indexes the detached campaign-level ledger and every finalized specimen by relative path, exact size, and SHA-256, but excludes itself. The exported volume-enrollment ledger preserves exact runner-signed envelopes from the fixed host campaign root; relevant scenario evidence cross-joins those digests to ReceiverEnrollment, ProcessActivation, every authority frame, the recovery seal, and readiness receipt. It is written only after admission GC and zero-residual/final-revocation records are complete. The optional outside-host cleanup receipt is stored outside this tree and is never indexed back into the campaign it acknowledges.

### 14.3 `specimen.json`

The manifest contains:

- schema version, campaign ID, scenario ID, universe, and seed;
- result and exact failed invariant;
- the digest of `provenance/index.json`, whose entries contain only relative path, exact byte size, and SHA-256 for scenario-close provenance, including the exact freshness/spawn leases and receiver-generation quiescence consumed by FEN, and exclude the index itself; `specimen.json` does not redeclare provenance claims;
- cluster, node, kernel, container runtime, cgroup, filesystem, and storage class data;
- security profile, admitted executor pod/node UID and host-journal identity, Lease UID/holder/transitions, executor terms, pod UIDs, canonical CRI container IDs, boot nonce/public-key bindings, grant states, process PIDs/start times, daemon IDs, module spawn nonces, client epochs, and fencing epochs;
- fault request, action ID/episode, owner, target, activation evidence, heal evidence, ptrace transcript digest, host-witness attestation, and Chaos Mesh object identity/status;
- evidence-template digest, append-only binding root/log, closed source intervals, exact consumed witness-slot cardinalities, assertion-consumption map, workload operation IDs, strategy IDs, settlements, guarded fsynced offsets, and barrier digests; delivery evidence includes the exact duplicate/result `resultBytesBase64` bytes with `resultSha256`/status, the independent client-side Broca WAL/observer received-byte digest joined to sidecar `DeliveryStarted`, approved script digest, response digest/status, and completion; `CompleteDelivery` alone is never delivery authority;
- chaos-aimock death/replacement evidence includes the exact signed death envelope, `AimockDeathProof` payload/digest and attempt receipts, prior-state receipt, attempt-1 closure receipt, signed C12 replacement-eligibility bytes, observed new process/incarnation/binding, accepted Arm T0 canonical-byte digest/publication receipt, all four response-script identity fields, locked provider identity, receiver/freshness/admission joins, attempt-2 receipt, and reducer fact/terminal consumption; missing or inconsistent links cannot satisfy `SET`, `BYT`, or readiness;
- federation origin-device keys, fed-store incarnations, monotonic sequences, and pre/post-C12 counter continuity when selected;
- monotonic and wall timestamps for correlation, without using wall time as correctness evidence;
- path, size, and hash entries for captured files other than `specimen.json` and any enclosing index;
- redaction report.

`specimen.json`, per-specimen provenance index, campaign-provenance index, and campaign manifest each exclude themselves and any enclosing index; no mutual hash exists. Per-specimen GC intent is copied before close and contains no specimen hash. Post-close GC completion is campaign-level only. After every specimen, GC completion, final revocation, cleanup, and zero-residual record is durable, the runner finalizes the self-excluding campaign manifest, fsyncs/uploads/verifies it, and only then may clear the active marker as section 7 specifies.

### 14.4 Snapshot surfaces

At pre-fault, violation, heal, and post-heal, collectors capture where available:

- `server.describe`;
- `catalog.list`;
- `supervisor.list`;
- `supervisor.health`;
- client and route epochs;
- process tree, limits, open FD count and type summary;
- `/proc` process state;
- cgroup v2 `cpu.stat`, memory, PIDs, pressure, and I/O counters;
- Kubernetes Pod, Event, PVC, Node, Chaos Mesh, rendered/applied Service and NetworkPolicy objects, EndpointSlices, admitted CoreDNS/API/provider endpoint sets, compiled allowlist/forbidden complements, host-witness firewall rules plus runner/host-witness cgroup bindings, observed listening sockets, and active allowed/forbidden connectivity results;
- chaos-aimock control/request journal or real-provider journal;
- WAL tail bytes, SQLite integrity result, file sizes, and digests;
- raw daemon, module, client, controller, and agent logs.

Raw logs are retained. A summary never replaces the source specimen.

### 14.5 Failure handling

A release or preflight failure occurs before the controller can admit a scenario. The external runner preserves the immutable release bundle and available preflight reports, records `AdmissionDenied`, and performs normal cleanup; it cannot create campaign admission. If image/runtime identity or cleanup is ambiguous, it writes host quarantine and uses the same out-of-band reset contract below.

On the first post-admission invariant violation, ambiguity, or progress-deadline expiry, the controller durably enters `ViolationObserved` and executes the persisted failure saga in section 8.1. `IsolationProven` and `QuarantineProven` are evidence states, not labels.

Scenario compilation derives a nonempty containment manifest alongside `expected-evidence.json`. `QuarantineProven` requires every declared item in all six groups to be attested with no missing or extra receiver/resource:

1. the effect-executor has durably denied all new workload/fault effects and generation grants for the universe, permits only manifest-predeclared containment actions, rejects every lower-term or other same-term request, and only returns stored results for exact cleanup duplicates;
2. every workload, agent, host-witness action receiver, and stackd incarnation has acknowledged shutdown/revocation, or host-witness proves its exact process/container death;
3. every chaos-aimock episode is in exactly one terminal `Delivered`, `Aborted`, `Abandoned`, or `DeliveryAmbiguous` state, every handler attempt is closed, and no script remains authorized for delivery;
4. every Chaos Mesh/quarantine object has an identity-safe disposition: deleted with UID/resource-version preconditions and target-local heal proof, or retained under an explicitly attested deny-all quarantine selector;
5. every ptrace tracee is detached, every stopped/frozen survivor is resumed unless it is then proven dead, and every loop/device-mapper/mount/storage fault is torn down and verified from product and host namespaces;
6. host-witness proves every product/workload process and cgroup for the failed universe dead, and the executor durably denies startup grants for every later incarnation. A deny-all NetworkPolicy is supplementary defense only; it never substitutes for old-generation death because it cannot stop loopback work, filesystem writes, or a force-deleted/partitioned process.

Only after all six groups match the expected containment manifest may unrelated universes continue. Any missing receiver, open latch, live product process, ambiguous Chaos resource, failed trace/storage teardown, selector mismatch, or inability to prove exact old-generation death transitions the whole campaign to external `InfrastructureFailed`; it never degrades to local quarantine. Snapshot and specimen failures may take their explicit degraded branches only after containment. A controller restart resumes the exact cleanup state. The failed scenario is never rerun and the overall campaign remains failed.

`InfrastructureFailed` is an out-of-band runner state, not merely a controller record. The runner first atomically writes `/var/lib/cortexkit-chaos/host-quarantine.json` outside the cluster, revokes host-witness and container-epoch validity, leaves the active-campaign marker uncleared, and stops all new campaign/universe admission. It then captures available host evidence and performs a runner-owned reset: destroy the ephemeral Blacksmith VM; on the standing dedicated host, stop k3s, remove/recreate the campaign cluster state, and reboot the node; on managed Kubernetes, delete the harness namespace through cluster-admin control, cordon, and recycle the exact node. No in-cluster credential or surviving executor is required. If reset credentials or evidence are unavailable, the host stays quarantined indefinitely rather than running another campaign.

After reset, the runner requires a changed boot/node incarnation where applicable, enrolls a fresh host-witness, and obtains its privileged zero-residual scan over every campaign CRI/process/cgroup/freeze/mount/loop/mapper/network/executor/key/volume class. It appends that scan and final witness revocation to campaign provenance, stops the witness, destroys campaign/executor keys with durable records, completes detached admission GC, finalizes/fsyncs/uploads/verifies the campaign manifest, and only then clears the marker and releases the lease. Crash resume starts from the first unverified phase while the marker remains. Conformance strands each resource class and proves no later campaign enters early.

CI uploads the entire campaign directory with `if: always()`. The soak controller closes each specimen atomically and retains failures, `NotObserved` records, and a bounded sample of passing scenarios under the persistent host path.

## 15. Resource profile

Every campaign records raw per-universe resource series from cgroup v2 and the Kubernetes Metrics API:

- CPU usage and throttled time;
- memory current, peak, events, and OOMs;
- process count;
- I/O bytes and operations;
- network bytes;
- open descriptors by process;
- state and evidence volume growth;
- workload throughput and active operation count.

Reports preserve raw samples and identify baseline, fault, heal, and post-heal phases. Capacity is based on measured peak memory, CPU saturation, disk growth, and recovery headroom, not token counts or a developer-machine estimate.

The standing soak host begins with two universes. Every campaign records the node's actual provider type, vCPU, RAM, disk, kernel, and runtime rather than trusting a marketing label. A third universe is enabled only if the declared worst-case profile run leaves at least 25 percent memory and disk headroom, records no controller/evidence starvation, and stays below the configured CPU pressure ceiling. The same measured per-stack profile determines managed-Kubernetes replica count.

## 16. Release and tier CI

### 16.1 Protected image release

Protected `.github/workflows/chaos-image-release.yml` is the only promotion path. Reviewed policy pins its path/blob digest. Only attempt-one `workflow_dispatch` runs whose head SHA/ref is approved through the protected `chaos-release` environment with required human approval may promote. It measures exact checkouts/policy, builds and stages before credentials, publishes/pulls one `linux/amd64` image, verifies runtime/pause/artifacts/probes, hashes chart plus all allowlisted values/capability/scenario/workload inputs, and uploads one deterministically interpreted release archive.

Promotion fails on mutable refs, source/policy/workflow-blob/value mismatch, archive ambiguity, wrong artifact/runtime/pause/host-witness bytes, or incomplete GitHub identity/approval. GitHub API records exact run, event, head/ref, attempt, environment deployment/approval, conclusion, artifact ownership, and non-null SHA-256 digest. PR/fork/unapproved/rerun outputs and failed diagnostics are ineligible. Existing `.github/workflows/e2e.yml` deliberately remains a default-branch/latest-AFT drift and smoke gate; nothing it builds, downloads, caches, or reports can authorize a release.

### 16.2 Nightly Blacksmith

The authenticated external runner retrieves the protected GitHub release artifact, installs k3s, installs/enrolls root host-witness through local VM control, and drives provenance, calibration, admitted-epoch, and scenario phases of the same Helm chart used on Hetzner. It runs one deterministic instance of every required fault family, including a two-universe federation row when that capability is part of the image.

Blacksmith must first pass platform conformance proving:

- authenticated GitHub verification of exact repo, workflow path plus policy-pinned blob digest, `workflow_dispatch`, attempt one, protected `chaos-release` human approval, allowed head/ref, success, exact artifact ownership, and non-null SHA-256; rejection of PR/fork/unapproved/rerun output;
- API digest equality over exact archive bytes; rejection of duplicate/case/path-normalization collisions, symlink/absolute/traversal/non-regular/encrypted/unsupported-compression members, bombs/trailing conflicts, or non-single manifest; and proof that manifest-byte mutation changes archive digest;
- single-platform `linux/amd64` runtime and pause-image publication with exact policy/release repository, manifest, and config digests and rejection of tags, indexes, or platform ambiguity;
- `--values` acceptance only when bytes equal an authenticated release-bundle allowlisted variant digest; arbitrary caller variants fail;
- SSH host-key (or inventory-bound local machine) match plus machine-ID/boot-ID/containerd-Node-UID join before host-witness enrollment; rejection of process/key/identity/anchor drift;
- host-witness-direct containerd/rootfs/`/proc`/cgroup measurement rather than Pod status or image-local reports, with rejection of stale, missing, wrong-campaign/release/policy/node/container/config/pause/path/probe/executable-or-undeclared-mount/signature evidence;
- probe isolation with no provider credentials, service-account token, writable `/opt`, network, workloads, faults, or serving product spawn;
- monotonic executable root generation, atomic mutation-participant freeze, final root and freshness leases, current-head rechecks at Prepared/duplicate/Delivery/Consumed, then single-use spawn lease, mandatory pre-user-code ptrace exec stop, fd-bound `/proc/exe` verification, spawn-lease consumption, and only then child release; lease expiry, stackd pause, or watcher gap refuses release and kills/quarantines; declared action-bound noexec storage generations do not revoke executable admission, while undeclared/executable-affecting mounts do;
- exact phase order and tuples: campaign+key bootstrap; Lease/term; campaign+calibration+calibration-epoch with scenario absent and fixed runner sender/template/term; zero residual; scenario enablement; campaign+scenario+serving epoch;
- campaign CA/admission-signer SPKI binding in campaign/marker before capabilities; runner-delegation honesty; direct mTLS admission-head streams only to host-witness and separate control-plane receivers, with host-witness current-head one-shot local delivery to target-pod components; C11 stack-plus-workload cgroup freeze and C12 complete-pod freeze leave host-witness live outside; no target-pod freshness/control Service or forbidden NetworkPolicy port; fail-closed heartbeat loss and stale replay, with wall-clock jumps unable to extend receiver-local monotonic leases;
- closed network compilation: namespace-wide ingress/egress default-deny selects every harness Pod; cgroup-v2/nftables default-deny closes node-originated NetworkPolicy exemptions and permits only the enrolled runner cgroup to declared control Services while witness/wrong host cgroups fail probes; exact role/profile/class policies equal `network-allowlist.json`; the full admitted-identity/listener/external-sentinel complement equals `network-forbidden.json`; CoreDNS/API/provider endpoint bindings are exact; every allowed probe succeeds and every forbidden probe fails; observed Services, EndpointSlices, listeners, host firewall, and connectivity equal the hash-bound graph; C15N and C16 prove their selected edge has no reachable provider/relay/rendezvous/federation alternative;
- drift ordering conformance: product/mutation workers frozen -> all prior-head actions enumerated and externally reconciled to `NotStarted|Completed|OutcomeAmbiguous` -> old delivery revoked -> old workers killed -> no old continuation proven -> root generation/revocation signed -> runner ledger fsync/broadcast -> new receiver incarnations/head acknowledgements -> revocation acknowledged; old frames are never thawed and any ambiguity enters quarantine;
- external-runner-only admissions; pre-close per-specimen GC intent without specimen hash; detached post-close campaign GC completion; crash-resume; final-revocation/zero-residual -> campaign manifest fsync/upload verification -> marker-clear order;
- pinned Chaos Mesh CRDs and daemon operation with the k3s containerd socket;
- `container-kill` removes every old stack-container PID while the workload container survives;
- process, container, and pod `InjectionGuardProven` cuts: exact participant stop/freeze, post-cut fsync and target-local incomplete-execution/no-completion or quiescence revalidation, target activation while the cut stays held, verified resume on abort/heal, and no post-cut C12 participant writes;
- zero-grace PodChaos, host-witness CRI/cgroup death attestation, PVC continuity, and evidence upload;
- the sole grant CAS through Consumed for genesis, calibration, serving, and replacement, followed by current freshness-bound single-use spawn lease and pre-user-code child exec release; exact phase/head/witness/root/storage/final/freshness/spawn-lease values are retained and consumed by `FEN`/`FEN(genesis)`, which reject pre-Consumed, expired-lease, or pre-ChildReleased spawn;
- credentialless executor bootstrap with token automount disabled and no key/token/Secret mount; host-witness CRI/root/config/command attestation; executor-epoch admission; Pod-UID/audience-bound TokenRequest plus generation key delivered only into memory; current-head/root-gated refresh; then acquisition terms from exact Lease UID/holder/transitions. A dual-executor, pre-attestation credential request, credential replay, drift, or force-delete attempt proves no mutation authority exists or survives and the campaign enters external host reset;
- StressChaos CPU/memory activation, target-local probes, and zero `memory.events.oom_kill` delta through heal for bounded pressure;
- shared PID visibility for the process/storage stack fault-agent profiles without assuming `stackd` is PID 1;
- chaos-aimock direct isolation on both x86_64 and aarch64: rendered `shareProcessNamespace:false`, separate PID namespaces, exact `65532:65532` sidecar and `65531:65531` Bun identities, `supplementalGroups: []`, `supplementalGroupsPolicy: Strict`, `enableServiceLinks:false`, exact node name/UID/architecture, three per-container Localhost basenames with authenticated architecture-specific staged/runtime digests, init pre-mutation `no_new_privs` plus TSYNC second filter, and dropped all capabilities; failed Bun access to `/proc/<sidecar-host-pid>/root` and every visible `/proc/<pid>/fd/*`, failed signal/kill/ptrace/process_vm attempts, rejected UID/group manifest drift, and a successful same-UID dumpable positive control under only the permissive conformance profile;
- native-journal conformance through the production Rust encoder on real files/descriptors: exact domain-separated deterministic v3 frame bytes with no `at` or receipt self-field; write-all/fsync/same-descriptor-reread/metadata-stability receipt creation; replay reconstruction; P0-stored exact planned T1 payload-byte equality with external post-fsync T1 receipt; actual P0/T1 receipts consumed only by T2, T2 only by T3, and T3 only by indexes; external receipts for rejected/abandoned/recovery frames; real crash cuts and receipt mutation; no fabricated `position()`/`journalBase()` data;
- production authority API isolation: only methods on private opaque `AuthorityContext`; fixed paths/policy/marker, independently verified streamed public bytes, lock+replay, enrollment/activation, and native clock construction; no public/caller-constructible keyring, signer, clock, path, verdict, brand, or `Validated*` authority. Every supplied-key utility is offline/parity-only `verify...AgainstSuppliedKeys -> CryptographicallyVerifiedAgainstSuppliedKeys`, and Bun transports opaque bytes only;
- exhaustive inclusive cap registry exact-boundary and `+1` rejection in TypeScript and Rust; positive/zero-reservation rules; canonical decimal-u64 and safe-integer rejection; every signed interval `notBefore < expiresAt`; boot-ID-bound `CLOCK_BOOTTIME` checks at context construction, every operation, after expensive verification, and immediately before signing, with expiry equality rejected;
- exact closed dispatch from operation/frame type to one parser, with unknown and correctly signed v2 inputs absent before key generation, Store open/mutation, or socket bind and no generic fallback/blacklist/substring authority route;
- causal ptrace `exit_group(0)` and subc-core thread/fork/vfork/clone/exec/exit transcripts on the actual architecture, seccomp, and Yama configuration; C10 must reach thread-group-complete `TraceCoverageProven`, capture an actual replacement spawned by a non-leader Tokio worker TID at the held exec stop, pass through non-target events without an ISO/health transition, and reach `TraceDisarmed` before proving the operator-restart child is untraced;
- real AFT slow-configure evidence with untruncated queued/running request identity captured losslessly from the action-bound raw log offset and joined to health metrics;
- C04's production AFT `read_magic` FIFO gate: unique action-path inode held by the exact AFT PID, route/correlation identity, live response-task delta, absent response, guarded stop, and post-heal FIFO cleanup;
- supervisor recovery-verb behavior, full black-box reset budget, a `BUD.shared` mixed crash-plus-health cycle that exhausts one counter, and C02T's ordered same-PID probe-miss -> Unresponsive -> causal health-restart chain;
- C08's complete daemon-log interval, exact action/path/PID binding, first `connection_file` watchdog failure with streak one inside the source-derived interval-plus-jitter-plus-deadline bound, and rejection when `WDG` is missing or points at another stage;
- `nsenter` store visibility, separate action-bound storage generation, noexec enforcement, real `ENOSPC`/delay, cleanup, unaffected evidence I/O, and proof C09 storage changes do not revoke executable-root admission;
- NetworkChaos CR activation plus a blocked target nonce and live control path;
- chaos-aimock's complete legal/illegal transition matrix; pre-decision ingress ledger; signed arm/hold/release/abort authority under executor term/fence, freshness, nonce/ordinal, and exact prior-receipt CAS; one proof-bearing `Aborted` terminal fsync with no separate abort-completion frame or `CompleteAuthorizedAbortFact`; proof that death or generic closure after `AbortAuthorized` cannot yield `Aborted`, with sidecar death becoming only `Abandoned{CrashRecoveredBeforeAbortTerminal}` and client death/closure using its honest `Abandoned` cause; `DeliveryStarted` append+fsync before every delivery side effect; invalid-abort rejection; exact `AimockDeathProof` action/episode/prior/proof/enrollment/witness/client/handler/process/incarnation/provider bindings and attempt-0 versus attempt-1/2 union; C03/C06/C10 witness-authorized `Abandoned{ClientLostBeforeDelivery}` versus C12 old-attempt-only closure; signed `chaos.aimock-client-replacement-eligibility/v1` with new-process, attempt-1 death, prior Held/ReleaseAuthorized, original Arm T0 receipt/script, provider, receiver/freshness/admission joins and no nonce/ordinal; the observable `Held`-with-dead-handler intermediate; stale/pre-release rejection; a fresh signed `Held -> ReleaseAuthorized` CAS; one post-release exact-digest attempt 2; and no redelivery;
- chaos-aimock startup crashes across orphan-temp/T0, pre-P0, P0, P0-abandoned, T1, T2, T3, Armed/Held/ReleaseAuthorized, AbortAuthorized, DeliveryStarted, handler/boundary, recovery plan/intent/effect/completion/inventory, seal, and readiness cuts; under `receiver.lock`, exact `chaos.aimock-recovery-plan/v1`, `chaos.aimock-repair-intent/v1`, `chaos.aimock-repair-completion/v1`, and four categorized `chaos.aimock-recovery-inventory/v1` frames append+fsync in `aimock-audit.v3.jsonl` with externally returned plan receipt, no payload's own receipt, intent-before-effect, completion-after-all-fsync, canonical completion-vector and inventory digests, pre-inventory prefixes, and final audit receipt; only then one acyclic authority seal with zero pending repairs; mutation or premature/cyclic/self-referential artifacts refuse readiness;
- recovery crash-table totality explicitly tests one-sided ingress body/audit/episode references with retain-or-quarantine and no seal until exact; durable or incomplete `CommandRejected` nonce burns with exact same-byte rejection replay/different-byte conflict/no accepted state; durable or incomplete `CommandPreparationAbandoned` reservations with exact abandonment replay/different-byte conflict/fresh nonce; closures without boundary plus premature/duplicate boundary rejection and exactly one post-closure boundary; and durable seal without readiness plus readiness without the exact observed seal receipt, which never rewrites the seal and keeps listeners closed on mismatch;
- rollback-safe chaos-aimock genesis and replacement: runner-signed host-root volume enrollment heads outside the PVC; after enrollment, the locked sidecar signs an exact Store replay/head receipt, host-witness independently attests volume/head identity, and runner verifies only those bytes without ever opening/reading/replaying/repairing/writing Store before fsyncing `everEnrolled:true`; wipe/pre-enrollment-restore/older-snapshot negatives, replacement supersession/lock/full-replay-before-receipt, non-regressing heads, activation, recovery seal, and readiness;
- exact abandonment nonce behavior and Arm pointer behavior: P0 alone reserves nothing, durable abandonment conflict-reserves authenticated nonce plus exact request bytes, same bytes return the exact abandonment, different bytes conflict, retry requires a fresh signed nonce; the exact accepted Arm T0 canonical bytes and `ArmT0PublicationReceipt` are stored; `armCommandBundleSha256` is recomputed through the preopened safe directory descriptor with exact identity/metadata equality at Arm/Release/Abort/provider/delivery/replay/evidence/C12/duplicate, never caller-supplied, and all mutation cases fail before transition or return;
- full federation identity tuple joins and fed-store incarnation/counter continuity across C12 PVC recovery;
- immutable nonzero symbolic witness slots, one-time CAS identity binding, complete closed-source scans, and rejection of missing, multiply bound, forbidden, unclassified, duplicate, or unconsumed evidence; mutation cases place an adverse record only in the raw authoritative stream and add an unmapped matrix assertion, and both must fail;
- identity-safe `AlreadyExists` adoption and UID/resource-version-preconditioned delete handling through the sole effect-executor;
- the negative-RBAC and network-surface matrix in section 17, including absence of target-pod control/freshness Services and ports;
- controller restart replay for deterministic Kubernetes names, receiver journals, barriers/cuts, fencing grants, repeated subactions, and every failure-cleanup state without duplicate injection;
- paused-old-holder release after a newer executor acquisition heals an effect, proving executor/receiver high-water rejection prevents reactivation;
- exhaustive `QuarantineProven` containment, plus campaign-level `InfrastructureFailed` for every missing containment group;
- out-of-band quarantine and finalization: stranded resources block entry; detached campaign provenance/index and every specimen are covered by a self-excluding final manifest; upload digest verification precedes marker clear; an outside-host receipt is not recursively indexed.

These are implementation acceptance tests, not permanent skips. They also require malformed/truncated/hash-invalid/contradictory chaos-aimock journals to preserve evidence and refuse both listeners; unarmed, unmatched, malformed, exact-duplicate, rejected-nonce conflict, abandoned-nonce same-bytes exact return/different-bytes conflict/fresh-nonce retry, and request-digest-drift cases; rollback/wipe/snapshot, supersession-writer/order, arm-pointer, proof-bearing abort, recovery-head/vector/inventory, handler-boundary, and no-partial-repair corruption cases; mutation of every signed join in TypeScript and Rust; the C03/C06/C10 versus C12 death distinction; absence of every legacy terminal name outside the explicit migration fixture; and production binary/API/configuration symbol tests proving no unsigned or local direct surface is linked, accepted, or instantiable. If the runner cannot provide a required primitive, the affected conformance architecture returns to design review. It does not silently downgrade to a green bare-process subset.

### 16.3 Hetzner soak

The standing Ubuntu 24.04 Hetzner soak host runs k3s with persistent volume roots under the durable CortexKit data path. For each campaign the external runner verifies the inventory-pinned SSH host key and machine/boot/Node join, then installs, enrolls, and later revokes root host-witness. Its address is deployment configuration, not repository documentation. A seeded campaign runs for a configured duration and schedules faults at eligible workload events across the fleet.

Soak combines:

- deterministic aimock episodes for exact oracles;
- free-provider traffic for realistic remote failure input;
- randomized module, process, pressure, storage, network, daemon, and pod faults;
- periodic baseline controls with no fault;
- continuous invariant checking and specimen finalization.

A soak pass requires zero invariant violations. Provider unavailability is not itself a violation when it is classified honestly and the stack remains recoverable.

## 17. Security, trust, and containment

The authenticated external runner is intentionally the admission trust root; its signature delegates decisions to RBAC-less receivers and is not an independent attestation of itself. Supporting roots are reviewed policy/workflow blob, authenticated GitHub exact-archive digest and approval metadata, release builder until OCI digest, registry addressing, runner-owned state, verified SSH inventory/local root/containerd, enrolled host-witness, and runner-provisioned campaign/executor keys. Campaign CA/admission-signer SPKI hashes are bound into campaign and active marker before delegation and their public bytes are evidence. There is no Sigstore/OIDC. Local inputs, mutable refs, Pod/image output, agents, and controller remain non-authoritative.

Every source/output/runtime/archive/host/probe path and probe argv/timeout comes only from reviewed policy. Release and host-witness enforce lstat/realpath containment and deterministic archive rules. Image root and `/opt` are read-only; state/evidence mounts are `noexec`; launcher paths are fixed. Executable-root generation covers only executable/root/path invariants. Declared action-bound state-store and noexec mount transformations use separate storage generation and do not revoke execution admission; undeclared or executable-affecting mount drift does. Build associations remain measured facts, not semantic cryptographic proof.

- A privileged in-pod agent is stack-root-equivalent but cannot attest provenance, death, or admission. `stackd` and `subc-core` are trusted only to launch fixed premeasured executables after epoch admission; compromise, path bypass, or undeclared exec by either invalidates that epoch and the campaign. Compromise of an agent, host-witness, executor key, or runner host-control channel invalidates the campaign.
- External provider credentials exist only in `platform-real`, which has no agent and keeps each container in its own Linux PID namespace. The Secret is mounted as a restrictive file only into the stack container, never injected through argv or environment. Process and storage profiles use chaos-aimock and never mount it.
- Provider credentials are ephemeral, referenced by Secret name, and absent from Helm values, repository files, and specimens.
- The production chaos-aimock Pod has exactly two application containers plus the terminating `authority-run-init`, with rendered `shareProcessNamespace:false`, distinct Linux PID namespaces, exact UID/GID pairs `65532:65532` (sidecar) and `65531:65531` (Bun), `supplementalGroups: []`, `supplementalGroupsPolicy: Strict`, `enableServiceLinks:false`, exact node name/UID/architecture binding, and three distinct per-container Localhost seccomp basenames whose architecture-specific staged bytes and runtime-loaded digests are authenticated. Both application containers are non-root, `capabilities.drop:[ALL]`, no-escalation, read-only-root containers under their respective reviewed Bun/authority profiles; only the sidecar has `PR_SET_DUMPABLE=0` and core dumps disabled. Only the sidecar mounts the state PVC, fixed host runner socket, and read-only active-marker File hostPath; Bun sees only the fixed emptyDir Unix socket and cannot open Store files, `receiver.lock`, the marker, or any runner path. The init mounts only `authority-run`; its runtime profile permits initial OCI exec, then the binary immediately installs `PR_SET_NO_NEW_PRIVS` and a TSYNC second filter before mutation to deny subsequent exec, network, mount, ptrace, and keyring operations, performs only the fixed CHOWN-class preparation, and exits before either application starts.
- The runner provisions campaign mTLS identities and maintains direct freshness streams to host-witness and the separate control-plane receivers outside target pods: controller and executor over their fixed mTLS lanes, and chaos-aimock through the fixed host runner `SOCK_STREAM` socket into its authority sidecar. Host-witness is the freshness/action ingress for target-pod stackd, agent, and workload and delivers only one-shot current-head local requests. Consumers persist the highest signed admission head and require an unexpired lease using local monotonic elapsed time; requester-carried freshness and wall time are invalid. Requests carry phase tuple, current head/root/storage/receiver and chaos-aimock volume generations, exact current volume-enrollment-head digest where applicable, revocation sequence, capabilities, executor term/fence, action/template/binding digests, canonical request bytes digest, unique nonce/ordinal, expected prior durable receipt/state, and expected receiver identity/incarnation/key/SPKI. Stream loss, stale replay, nonce conflict, prior-receipt mismatch, or signature/witness failure fails closed. Host-witness enrollment still requires verified host control; mTLS alone cannot enroll it. Target-pod components expose no Kubernetes freshness/control Service; NetworkPolicy allows only the separate control-plane mTLS ports. Chaos-aimock additionally enforces section 5.5's `chaos.signed-control-envelope/v3`, `action-identity/v3`, and `receiver-attestation/v3` contract under the effect-executor acquisition term; mTLS is transport authentication, not action authority.
- The controller and effect-executor use separate service accounts. The controller is observation-only except for its Lease. The non-restarting executor starts with token automount disabled and no credentials; only after host-witness attestation and executor-epoch admission does the runner deliver its short-lived Pod-UID-bound token and generation key into memory. Neither identity has wildcard access, `pods/exec`, Secret reads, workload-controller mutation, or node mutation. Host-witness has no Pod, service account, Kubernetes RBAC, or DaemonSet lifecycle.

| Identity | API group | Resource | Verbs | Scope/purpose |
| --- | --- | --- | --- | --- |
| controller | `chaos-mesh.org` | `podchaos`, `stresschaos`, `networkchaos` | `get,list,watch` | observe exact chaos namespace |
| controller | core | `pods`, `pods/status`, `persistentvolumeclaims`, `events` | `get,list,watch` (`pods/status`: `get`) | operational identity/status/evidence observation only; never image provenance |
| controller | core | digest-named campaign/executor-key/calibration/scenario/epoch admission `configmaps` | `get` | observe exact external-runner admission objects only |
| controller | `coordination.k8s.io` | `leases` | `create,get,watch,update,patch` | controller leadership lease only |
| controller | `networking.k8s.io` | `networkpolicies` | `get,list,watch` | quarantine proof only |
| effect-executor | `chaos-mesh.org` | `podchaos`, `stresschaos`, `networkchaos` | `create,get,list,watch,delete` | exact chaos namespace, journaled effects only |
| effect-executor | core | `pods`, `pods/status` | `get,list,watch,delete` (`pods/status`: `get`; `pods/delete`: quarantine only) | effect identity and proven quarantine death |
| effect-executor | `networking.k8s.io` | `networkpolicies` | `create,get,list,watch,delete` | exact-selector quarantine only |
| effect-executor | `coordination.k8s.io` | `leases` | `get,watch` | validate exact UID/holder/transitions/renewal before executor-term advance |
| effect-executor | `authentication.k8s.io` | `tokenreviews` | `create` | cluster-scoped stackd token authentication |
| effect-executor | core | exact digest-named campaign/executor-epoch/calibration/scenario/container admission `configmaps` | `get` | independently gate credential refresh, readiness, and every effect/grant |
| stackd | all | all resources, including admission `configmaps` | none | projected audience token is for executor TokenReview only; one-shot local deliveries from host-witness, no control Service |
| fault-agent | all | all resources, including admission `configmaps` | none | process/file/store action worker behind host-witness ingress; hints only, no control Service |
| workload | all | all resources, including admission `configmaps` | none | workload action worker behind host-witness ingress; no control Service |
| chaos-aimock | all | all resources, including admission `configmaps` | none | Rust sidecar owns signed authority/Store; Bun mTLS/provider listeners are bounded non-authoritative bridges; no Kubernetes authority |
| preflight probe | all | all resources, including admission `configmaps` | none | no service-account token |
| host-witness | all | all resources | not applicable | root host process outside Kubernetes; no service account |
| external runner | core | digest-named admission `configmaps` | `create,get,delete` | authenticated out-of-cluster authority; delete only after GC prerequisites |
| external runner | core | exact executor `serviceaccounts/token` subresource | `create` | mint short-lived audience- and Pod-UID-bound executor token only after `EAD` preconditions; no other TokenRequest |
| external runner | core, apps, batch, RBAC, networking, storage | exact reviewed chart/namespace/node-reset resources | install/observe/delete as required | out-of-cluster campaign install, evidence, and reset credential; never delegated in cluster |
| Chaos Mesh controller/daemon | pinned upstream chart groups | chart-declared fault/runtime resources | pinned chart allowlist | dedicated-cluster fault implementation; zero admission-ConfigMap verbs |

The network surface is a closed compiler input, not an implementation guideline. Every campaign namespace first applies two policies with `podSelector: {}` and no allow rules: one default-deny ingress policy and one default-deny egress policy. They select every harness Pod, including Pods added after campaign admission. Role policies are additive and may contain only rows emitted from the authenticated matrix below. The compiler rejects a Pod without exactly one known role/profile/network-class tuple, a role policy not selected by the namespace-wide denies, a wildcard peer, an empty selector, an undeclared port, or any rendered edge absent from the matrix. Unlisted traffic is `FORBIDDEN`, not implementation-defined. Installation is staged from one authenticated render: create the namespace and both default-deny policies, then exact Services and role policies with no harness Pods, bind allocated ClusterIPs, install the host-firewall baseline/runner exceptions, and only then create any harness Pod. A Pod observed before all three cuts are proven fails campaign admission.

Network classes are immutable for a Pod lifetime and orthogonal to the capability security profile:

- `aimock-only`: deterministic provider traffic may reach only chaos-aimock. It has no external provider, rendezvous, relay, or federation peer lane.
- `federation-direct-aimock`: C12F only, on `process-deterministic`; adds one fixed direct federation peer pair while retaining chaos-aimock for C12's held mid-turn provider episode.
- `federation-direct-only`: C16 only, on `platform-real`; adds the same fixed direct peer pair and has no chaos-aimock or external-provider data edge. Both federation classes fix `listen_addr=0.0.0.0:17443`, exactly one static peer Service/address, and no rendezvous or relay configuration or egress.
- `free-provider-observe`: allowed only for observational C15O on `platform-real`. The authenticated capability declares exact provider FQDNs, always port `443/TCP`, and a runner-resolved finite IP host-prefix set (`/32` or `/128` only) whose bytes and digest enter admission. NetworkPolicy uses only those `ipBlock`s; DNS drift may make the observation unavailable but never widens the set. No `0.0.0.0/0`, generic Internet `443`, proxy, relay, or undeclared provider lane is legal; `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` are absent from admitted product environments.

Every deterministic scenario selects `aimock-only` unless C12F selects `federation-direct-aimock` or C16 selects `federation-direct-only`. C15N therefore has no free-provider edge, and C16 has no aimock, external-provider, rendezvous, or relay edge. `free-provider-observe` cannot run a deterministic partition or satisfy a conformance checker.

Hash-bound Services are exactly:

| Service | Type | Selector | Port | Profiles/classes |
| --- | --- | --- | --- | --- |
| `chaos-controller-control` | ClusterIP | exact admitted controller Pod set | `7443/TCP` mTLS | all |
| `effect-executor` | ClusterIP | exact immutable executor role/campaign labels; EndpointSlice must join the admitted Pod UID | `7444/TCP` mTLS | all |
| `chaos-aimock-control` | ClusterIP | exact chaos-aimock Pod | `7445/TCP` mTLS | all |
| `chaos-aimock-data` | ClusterIP | exact chaos-aimock Pod | `8080/TCP` HTTP | `aimock-only`, `federation-direct-aimock`, and `free-provider-observe` |
| `fed-peer-<universe>` | headless ClusterIP | exact admitted stack Pod ordinal | `17443/TCP` Noise transport | `federation-direct-aimock` or `federation-direct-only` only |

Every Service selector uses immutable campaign/role/profile/class/ordinal labels, and preflight requires its EndpointSlice targetRefs to equal the admitted Pod UIDs before traffic is allowed. No target-pod stackd, workload, or fault-agent control Service exists. All harness liveness/readiness probes are `exec` probes, so kubelet probe ingress creates no network lane. There is no generic stack-discovery port. No NodePort, LoadBalancer, ExternalName, externalIP, hostPort, hostNetwork harness Pod, unauthenticated control listener, or Service without an exact selector is legal.

The only harness Pod roles are controller, effect-executor, chaos-aimock, cortexkit-stack, and deny-only preflight probe; no other role may render. Chaos Mesh runs in its pinned separate namespace. In the review table, `all` is compact notation only: the compiler expands it to one concrete row per declared security profile and network class, and no rendered policy contains a wildcard role/profile/class or peer.

The closed Pod-role/profile/class matrix is:

| Security profile / network class | Pod role | Direction | Exact peer | Port/protocol | Purpose |
| --- | --- | --- | --- | --- | --- |
| all / all | controller | ingress | external-runner admitted `/32` plus enrolled runner host cgroup | `7443/TCP` mTLS | freshness and campaign control |
| all / all | controller | egress | effect-executor Pod/Service | `7444/TCP` mTLS | term, grant, and effect requests |
| all / all | controller | egress | chaos-aimock Pod/control Service | `7445/TCP` mTLS | episode control |
| all / all | controller | egress | enrolled host-witness host `/32` | `7446/TCP` mTLS | guarded host cut/action requests |
| all / all | controller | egress | exact API-server endpoint `/32` | kubeconfig TLS port | Lease and observation RBAC only |
| all / all | controller | egress | admitted CoreDNS Service/endpoints | `53/UDP`, `53/TCP` | only declared `.svc` resolution |
| all / all | effect-executor | ingress | external-runner admitted `/32` plus enrolled runner host cgroup | `7444/TCP` mTLS | freshness, credential delivery, opaque host-witness lease forwarding |
| all / all | effect-executor | ingress | controller Pod | `7444/TCP` mTLS | term/effect/release requests |
| all / all | effect-executor | ingress | admitted cortexkit-stack Pods | `7444/TCP` mTLS | stackd grant request/Consumed acknowledgement; mTLS/token identity narrows the shared Pod network lane to stackd |
| all / all | effect-executor | egress | exact API-server endpoint `/32` | kubeconfig TLS port | TokenReview, Lease/admission reads, fault/quarantine mutation |
| all / all | chaos-aimock | ingress | exact controller Pod | `7445/TCP` mTLS | bounded episode-control forwarding; runner authority/freshness uses only the fixed host `SOCK_STREAM` socket |
| all / `aimock-only`,`federation-direct-aimock`,`free-provider-observe` | chaos-aimock | ingress | exact admitted cortexkit-stack Pods | `8080/TCP` | deterministic provider data only |
| all / all | cortexkit-stack Pod (all containers) | egress | effect-executor Pod/Service | `7444/TCP` mTLS | stackd grant path; other containers possess no accepted mTLS/token identity |
| all / `aimock-only`,`federation-direct-aimock`,`free-provider-observe` | cortexkit-stack Pod (all containers) | egress | chaos-aimock Pod/data Service | `8080/TCP` | deterministic provider traffic |
| all / all | cortexkit-stack Pod (all containers) | egress | admitted CoreDNS Service/endpoints | `53/UDP`, `53/TCP` | only declared `.svc` resolution |
| `process-deterministic` / `federation-direct-aimock`; `platform-real` / `federation-direct-only` | cortexkit-stack Pod universe A | ingress | exact universe B stack Pod | `17443/TCP` | direct pinned federation peer |
| `process-deterministic` / `federation-direct-aimock`; `platform-real` / `federation-direct-only` | cortexkit-stack Pod universe A | egress | exact universe B `fed-peer` Service/Pod | `17443/TCP` | direct pinned federation peer |
| `process-deterministic` / `federation-direct-aimock`; `platform-real` / `federation-direct-only` | cortexkit-stack Pod universe B | ingress | exact universe A stack Pod | `17443/TCP` | direct pinned federation peer |
| `process-deterministic` / `federation-direct-aimock`; `platform-real` / `federation-direct-only` | cortexkit-stack Pod universe B | egress | exact universe A `fed-peer` Service/Pod | `17443/TCP` | direct pinned federation peer |
| `platform-real` / `free-provider-observe` | cortexkit-stack Pod (all containers) | egress | exact admitted provider endpoint `/32` or `/128` `ipBlock` set | `443/TCP` TLS | C15O observation only; application TLS hostname remains mandatory |

The preflight-probe Pod role is explicitly deny-only: it is selected by both namespace-wide policies, receives no additive ingress or egress policy, exposes no listener, and must fail every network probe.

CoreDNS admission binds the `kube-system` namespace UID, `k8s-app=kube-dns` Pod UIDs, Service ClusterIP, endpoint IPs, and ports before policies are rendered. Only rows that name DNS receive the scoped namespace-plus-Pod-selector egress rule. API-server admission similarly binds the exact kubeconfig endpoint and port; controller and executor clients use that direct admitted endpoint rather than an implicit `kubernetes.default.svc` destination. Kubernetes response traffic is statefully associated with an allowed ingress/egress connection and never creates a new edge. External-runner ingress is dual-gated by the exact source `/32` observed through the installed CNI and the campaign runner mTLS SPKI. If host SNAT causes runner and host-witness to share a transport source IP, the graph records that `/32`, endpoints still authorize only the declared mTLS identity, and negative identity probes prove the witness/controller certificates cannot use runner-only lanes.

Host-witness remains outside Kubernetes. Because Kubernetes NetworkPolicy may exempt node-originated traffic to local Pods, the runner installs a root-owned host-firewall baseline before any harness Pod creation: deny every node-originated TCP/UDP edge to campaign PodCIDRs and ClusterIPs, then allow only the enrolled runner process cgroup to the exact controller/executor/aimock ClusterIPs and ports in the matrix. The enrolled host-witness cgroup has no campaign-Pod network egress. The required cgroup-v2/nftables identity match is a platform capability gate; absence or mismatch blocks the campaign. Separately, host firewall permits ingress on `7446/TCP` only from the admitted runner cgroup/source and the exact controller Pod IP set, with campaign mTLS; host-witness opens no other network listener. Its containerd, `/proc`, cgroup, and target namespace-local Unix channels are non-network host-local edges. A controller replacement cannot inherit this host edge: before it obtains a term, the runner admits its Pod UID/IP, atomically advances the signed host-firewall generation to add the new exact IP and remove the old one, and host-witness snapshots the applied rule; failure blocks the controller. Host-witness sends signed final-root and credential-unseal leases over its runner-initiated bidirectional `7446` stream; the runner forwards the opaque signed bytes to executor on the already-declared runner-to-executor `7444` stream. The runner cannot alter a witness signature, and no direct host-witness-to-executor network lane exists.

The rendered policy compiler produces `network-allowlist.json` containing every row with role/profile/class, source/destination Pod or IP identities, Service/EndpointSlice UIDs, direction, port, and policy name; and `network-forbidden.json` containing the complement over every admitted identity, every declared/listening port, provider/relay/rendezvous sentinels, and representative external endpoints. Their digests enter scenario admission and `expected-evidence.json`. Preflight compares the rendered default-deny and role policies, Services, EndpointSlices, DNS/API/provider endpoint sets, host firewall including enrolled process-cgroup bindings, and host/Pod listener inventory to those files. It actively proves each allowed row and each forbidden complement row from the relevant source identity. An unexpected Service, EndpointSlice, listener, policy edge, DNS/provider IP, successful forbidden probe, or failed required probe blocks admission.

For ACT on C15N and C16, the specimen freezes this observed reachable graph before injection. C15N must show only `chaos-aimock-data:8080` as a provider data edge, then prove that exact nonce edge blocked while listed control edges remain live. C16 must show only the exact bidirectional `fed-peer:17443` pair as any product data transport, then prove the selected peer nonce/keepalive edge blocked while listed control edges remain live. Any alternate provider, federation, rendezvous, relay, proxy, Service, listener, endpoint, or successful forbidden probe fails ACT rather than becoming diagnostic evidence.

Negative RBAC and network conformance exercises every identity, profile, class, allowed row, and forbidden complement. Only controller/executor receive narrow admission `get`; all service accounts lack admission mutation. The runner alone creates/deletes admissions and alone receives `create` on the exact executor `serviceaccounts/token` subresource. Admission deletion requires host-witness death, pre-close specimen GC intent, specimen close, and detached campaign-level GC completion; no completion record is written back into the specimen.

- Capability sets, seccomp policy, device access, service-account token mounts, and PID-namespace mode are static per security profile and recorded in the specimen. Pods are recreated when profiles change.
- Fault actions target disposable state stores only. Their declared noexec mount/device transformations and static evidence-mount identity are tracked by storage generation; evidence contents, host roots, and controller state are never fault targets.
- Chaos Mesh namespace filtering is enabled, and every selector resolves to exact pod names or ordinals before injection. Its containerd-socket DaemonSet is the highest-privilege dependency and is confined to the dedicated chaos cluster.
- The dedicated chaos cluster is the containment boundary. Compromise of a privileged agent, host-witness, or Chaos Mesh daemon invalidates the campaign; no evidence produced after that compromise can restore trust within the same campaign.

## 18. Current gap and implementation layout

### 18.1 Current gap

The repository does not yet implement this design:

- Current E2E CI builds the exact reviewed `ck-subc`, Broca, Synapse, and Magic Context binaries and acquires reviewed AFT, but it does not build the immutable k3s stack image or federation. It also does not yet exercise the explicit B2 crash-table rows for one-sided ingress body/reference reconciliation, durable or incomplete `CommandRejected` nonce burns, durable or incomplete `CommandPreparationAbandoned` reservations, closure-without-boundary or premature/duplicate boundary handling, and seal-without-readiness or readiness-without-exact-seal-receipt handling.
- Magic Context's required-binary and `transform-spine` gate is part of E2E CI, but it is not the full production stack-image or authority-sidecar gate.
- `Rig` owns only the daemon process, captures limited stderr in memory, stores its run under a temporary directory, and deletes that directory on stop.
- Supervised module PIDs, process epochs, durable logs, cgroup state, and Kubernetes state are not exposed by reusable harness objects.
- Existing client wrappers contain duplicated parsers and fixed timing assumptions that the chaos layer must not copy.
- Local C03 failure specimens are prepared and uploaded, but no complete multi-universe or full-campaign specimen exists.
- No current reviewed runtime policy, deterministic release-archive/approval verifier, measured manifests, external campaign authority, inventory-enrolled host-witness root/storage generations, CA/SPKI binding, admission-head freshness stream, phase admission/calibration, or split campaign/specimen finalizer exists.
- No current durable effect-executor, symbolic-evidence compiler, closed role/profile/class NetworkPolicy compiler, allowed/forbidden connectivity prover, injection-cut receiver, or quarantine containment implementation exists.
- Current `src/aimock-module.ts` and `src/aimock-server.ts` wrappers are stateless. Current `src/chaos/aimock.ts` is a local bare-process C03 prototype with a direct API and the six-terminal legacy vocabulary mapped only in section 5.5.1; it has no production signed-control authority, receiver attestation, executor term/fence join, independent freshness, k3s receiver enrollment, or structural production/local binary and schema split. These surfaces are non-promotable and do not satisfy the production contracts in sections 5.5, 10.3, 10.6, 10.10, or 10.12.
- The fail-closed chaos-aimock Helm scaffold exists, but it remains blocked on real sidecar/Bun binaries, per-architecture seccomp, runc/Helm, and host-witness conformance; no production sidecar or listener is implemented.
- Current `src/chaos/aimock-production-store.ts` recovery remains inspection-only v2 code with path-bearing temporary identities, generic field records, and non-authoritative repair kinds. It is not a source for section 5.5.5.1, and no native exact recovery parser or two-layer production corpus exists yet.
- Immutable source candidate `f75f6f3` is unintegrated and invalid against this corrected contract. Advisory candidate `a052d6d09a7dd861f37f67267fa4572004efdd7d` is also unintegrated: its generated v3 schemas/encoders cover only a partial guessed family and conflict with the final staged recovery, no-handler abort, volume joins, closed reasons, full lifecycle/episode/provider/transport tables, and transitive metadata normalization. Neither candidate can be used for source cutover or listener admission; every parser guessed beyond these tables must be corrected or removed.

The design therefore makes no claim that current green tests cover any chaos row.

### 18.2 Planned layout

The planned code surfaces are:

```text
chaos/
└── runtime-image.v1.yaml # reviewed source/build/path/probe policy
src/chaos/
├── release/             # measured source/artifact and post-push release manifests
├── campaign-runner/     # GitHub archive/approval verification, host control, admissions, freshness
├── host-witness/        # root host binary for root/storage generations, containerd/proc evidence
├── preflight/           # dedicated no-network probe containers and calibration
├── controller/          # admitted persisted scenario state machine
├── executor/            # stale-acquisition-fenced Kubernetes effects and generation grants
├── agent/               # process, file, port, and store injectors
├── stackd/              # stack-container parent and startup fencing
├── workload/            # deterministic and free-provider drivers
├── aimock/
│   ├── production/
│   │   ├── authority/   # minimal Rust authority/Store sidecar, replay, P0-T3, and signing boundary
│   │   └── listener/    # bounded TypeScript/Bun protocol client and provider-data listener; no Store writer
│   └── local-c03/       # structurally separate loopback-only local-posix-c03-only API/binary
├── checkers/            # invariant implementations
├── specimen/            # scenario-close specimens and detached campaign finalization
├── kubernetes/          # Chaos Mesh and pod/PVC client
└── schema/              # scenario, capability, event, and specimen types
```

Existing `Rig`, client parsing, route binding, cursor replay, and durable status logic are reused through shared abstractions rather than copied into a second harness. Production command nonce and ordinal logic is defined only by section 5.5 and implemented by the native sidecar. The stateless aimock wrappers remain for ordinary E2E tests. At the native cutover, the production TypeScript Store writer, recovery, resign, and repair code is removed from the runtime build; no TS Store writer coexists with the sidecar and the existing TS resign/repair path is not ported. TS retains only protocol client and pure types. The production chaos-aimock response engine is reachable only through the sidecar-owned signed journal, P0-T3 transaction, replay, freshness, delivery, and latch contract; the Bun listener forwards bounded raw wire components and reports non-authoritative delivery observations. The local C03 binary uses its separate direct type and schema and cannot be linked or configured by production. Bare-process E2E tests remain fast non-promotable component-spine gates; the k3s chaos controller, sidecar, and listener become the system-failure layer.

## 19. Implementation plan and validation gates

### 19.1 Gate and implementation order

1. The approved full-suite contracts remain closed. Sections 5.5.1 through 5.5.5 define the chaos-aimock terminal, topology, authority, storage, protocol, transaction, recovery, and separation contracts. The named versioned schemas are normative design contracts; their source schema files remain future implementation artifacts. No chaos-aimock production implementation, production schema change, or cloud credential request precedes the validation gates below; unrelated approved contracts are not weakened or reopened. Source candidates `f75f6f3` and `a052d6d09a7dd861f37f67267fa4572004efdd7d` remain unintegrated and invalid as source truth. All production lifecycle, action/control, command, episode/handler, provider/delivery, runner/Bun transport, recovery, and normalized-corpus parsers/APIs remain absent as one cutover family until every exact section 5.5.3.6-5.5.3.10 and 5.5.5.1 field/tag/type/null/cap/preimage/order/cross-join table passes its named targeted `SUBCONSCIOUS` gate. Enrollment-only or other partial-family parser/corpus cutover is forbidden.
2. Implement reviewed policy with workflow blob digest, full-SHA dependencies, allowlisted values, deterministic archive schema, fixed runtime/pause/host/product paths, nonrecursive source joins, and negative fixtures.
3. Implement attempt-one approved-environment release and API verification of repo/workflow blob/event/ref/approval/artifact, exact archive hashing, ambiguity-free extraction, member mutation tests, cache validation, and local-authority rejection.
4. Implement SSH-inventory/machine/boot/Node identity enrollment, CA/SPKI campaign binding, host-witness root/storage generations, atomic revocation and old-worker quiescence cuts, direct control-plane freshness streams plus host-witness target-pod ingress, phase admissions, closed role/profile/class network compiler with namespace-wide ingress/egress default-deny and forbidden-complement probes, detached GC/final manifest, crash-resume, and quarantine.
5. Implement no-network probes; credentialless host-attested executor epoch followed by single-use credential-unseal lease, held receive, in-memory bound-token/key unseal, and passing `EAD`; explicit executor readiness and controller term; phase-exact calibration before enablement; final root/freshness leases and mandatory single-use ptrace exec-stop release after Consumed; inherited process evidence; and independent action-bound storage generation.
6. Implement executor/receiver head/freshness checks, campaign-global `EAD`, and the sole grant CAS for genesis/calibration/serving/replacement, including C01 `FEN(genesis)`, before controller/checkers and split specimen/campaign evidence.
7. Implement production chaos-aimock in four ordered stages: first the exact k3s two-container topology with `shareProcessNamespace:false`, distinct Linux PID namespaces, pinned hostPath/emptyDir mounts, exact UIDs/GIDs with `supplementalGroups: []`, `supplementalGroupsPolicy: Strict`, `enableServiceLinks:false`, exact node name/UID/architecture binding, three per-container Localhost seccomp basenames with authenticated architecture-specific staged/runtime digests, an init image config with empty `Env`, manifest-forbidden init `env`/`envFrom`, exact `argc == 1`, untrusted OCI environment clearing without reads before mutation, init pre-mutation `no_new_privs`+TSYNC confinement, and dropped application capabilities, inherited-FD gate, challenge-bound ProcessActivation handshake, ancillary-data rejection, runner/host-witness binding, and process-isolation scaffolding with no Store mutation; then the native Store and complete v3 schema family, runner-owned rollback-safe volume-enrollment ledger, new-sidecar-only supersession order, P0 preparation-before-commit, exact abandonment nonce reservations, immutable Armed-pointer response delivery, exhaustive replay/repair and acyclic recovery seal, and receiver signing atomically; then the native cutover that clean-deletes/rejects production v2 parsers and fixtures, removes production TypeScript Store writer/recovery/resign/repair code from the runtime build, and leaves only protocol client/pure types with the Store PVC mounted only in the sidecar; finally enable the Bun listener/provider client against the sidecar with no coexistence path. Production and conformance seccomp profiles are separate, with permissive syscalls used only for the positive-control isolation proof. The native Store/receipt, complete lifecycle wrappers/artifacts, action/control/P0-T3, episode/death/C12/abort, provider/delivery, runner/Bun transport, exact recovery-nested-schema, cap/numeric/clock, strict dispatch, two-layer corpus, and topology changes require their registered targeted `SUBCONSCIOUS` gates before any family parser/corpus is accepted, source cutover occurs, or listener admission is enabled. No production authority claim is allowed before topology, exact-byte recovery, per-operation activation/freshness, compromise, restart-quiescence, external mismatch negatives, and adversarial conformance.
8. Run the platform and behavior spikes below. Only after provenance, calibration, one complete single-universe scenario, and all negative admission conformance pass does the chart scale to the two-universe soak baseline.

### 19.2 Acceptance criteria

1. Golden/mutation tests prove approved GitHub run/artifact -> non-null API SHA-256 -> exact archive -> deterministic extraction -> transitively bound members, then campaign/marker with CA/SPKI -> release/OCI/policy/artifacts/chart/values -> layers. Manifest mutation changes archive digest; extracted hash is not called an independent root.
2. Release tests reject wrong workflow blob/event/ref/approval/attempt/artifact ownership, PR/fork/rerun, null digest, archive ambiguity/bombs, stale cache, caller values, recursive/mutable/dirty source, path/probe/build/runtime/pause/host-witness mismatch, and incomplete identity.
3. Campaign tests prove SSH-host-key inventory plus machine/boot/Node join, direct host measurement, and the full revocation barrier: freeze -> prior-head enumeration/external reconciliation -> delivery revocation -> old-worker death/no-continuation -> generation/revocation -> runner head fsync/broadcast -> new receiver incarnations/acks. They prove short monotonic expiry, stale replay rejection, old frames never thaw, C11 stack-plus-workload cgroup freeze and C12 complete-pod freeze with host-witness outside, and kill/quarantine on cut/watcher/stream gaps. Network tests prove namespace-wide ingress and egress default-deny selects every harness Pod; every exact role/profile/class allowed row works; every forbidden complement fails; observed Services, EndpointSlices, listeners, policies, DNS/API/provider endpoints, and host firewall equal the compiled hash-bound graph; target-pod control listeners are absent; deterministic C15N has no free-provider edge; and C16 has no alternate provider, rendezvous, relay, proxy, or federation edge.
4. Lifecycle tests prove exact bootstrap/calibration/serving tuples and order; credentialless executor Pod attestation and epoch admission before a single-use credential-unseal lease, held receive boundary, atomic lease consumption, in-memory TokenRequest/key unseal, and passing `EAD`; current-root/head-gated credential refresh; final root/freshness lease; full grant CAS through Consumed; then single-use spawn lease, pre-user-code ptrace exec stop, `/proc/exe` verification, lease consumption, and child release. They reject paused/expired/stale spawn, stale Prepared duplicates, executable drift, pre-attestation executor authority, and credential replay while preserving declared noexec C09 storage generations. Executor/receivers independently enforce phase/head/freshness.
5. Evidence tests prove per-specimen scenario-close records retain exact relevant freshness leases, spawn leases, receiver-generation/quiescence barriers, runner-signed volume-enrollment heads, sidecar-signed Store replay/head receipts, independent host-witness head attestations, supersession/revocation/death/lock-release evidence, authority and Store head vectors, complete observed recovery-plan/intent/completion/inventory `StoreAppendReceipt`s, required-fsync proofs, canonical completion/item-vector digests, final post-inventory audit receipt, recovery seal plus subsequent readiness receipt, handler closures/boundaries, abandoned/rejected nonce indexes, exact `resultBytesBase64` duplicate/result bytes with matching `resultSha256`/status, and only GC intent without specimen hash. Detached campaign provenance contains executor epoch, credential-unseal leases/attestation, passing `EAD`, full freshness/spawn/quiescence, extraction, CA/signer, head/revocation, final witness, GC, quarantine/cleanup/zero-residual records. Every specimen index consumes the same passing `EAD` result digest plus its relevant compiled network allowlist/forbidden complement, observed reachable graph, and connectivity results. Both indexes exclude themselves; final campaign manifest covers campaign ledger/specimens but not itself; upload verification precedes marker clear; crash resume is idempotent.
6. Blacksmith k3s proves every platform primitive listed in section 16.2, including namespace-wide default-deny behavior, exact pod-selector/ipBlock/DNS/API/host lanes, cgroup-v2/nftables denial of implicit node-originated Pod access, stateful response semantics, injection cuts, exact Lease-acquisition/executor-term fencing with no in-campaign executor replacement, thread-group-complete subc-core ptrace coverage, non-leader-worker replacement capture, transparent non-target passthrough, and verified disarm before recovery.
7. A local single-universe C03 component spike uses only the structurally separate `local-posix-c03-only` loopback binary/type/schema and proves the mid-turn module `SIGKILL` mechanics, durability barrier, progress-impossible injection cut, final target-local Held/Active/no-completion revalidation, activation while publishers remain stopped, verified resume, honest settlement, in-band heal, original-client recovery, and a symbolic-slot/closed-source durable specimen with exact witness cardinality. It cannot prove or satisfy campaign admission and is never promotable. A production k3s single-universe gate separately proves the same flow through campaign admission, the enrolled native authority sidecar and receiver, mTLS, signed controls, direct freshness, executor term/fence, exact T1/T2/T3 records, and signed receiver attestations. A focused C10 spike separately proves trace bootstrap convergence, every automatic generation guard, and trace disarm; platform conformance independently proves the mandatory host-root pre-user-code startup exec-stop gate on every profile.
8. A pod-kill spike proves held-response/cut/death/root evidence, complete target-pod freeze while host-witness remains outside, prior-head worker quiescence, fresh epoch admission/head, explicit ReleaseAuthorized/Prepared/Delivered/Consumed, and current single-use spawn-lease exec release before replacement spawn. A valid signed abort uses one proof-bearing terminal append; invalid abort is rejected; death after `AbortAuthorized` but before that append becomes only `Abandoned{CrashRecoveredBeforeAbortTerminal}`; every crash window preserves the section 5.5 terminal/cause contract and no redelivery.
9. An AFT FD spike uses host-witness-signed CRI/runtime soft/hard limits, admitted first-container identity, `FEN(genesis)` through Consumed and single-use child exec release, daemon raise log, and real multi-root load.
10. A storage spike proves mount-namespace entry, action-bound storage generation, noexec, real `ENOSPC`/delay, target isolation, executable admission continuity, cleanup, and evidence separation.
11. A controller-restart suite interrupts deterministic Kubernetes creates/deletes, executor acquisition advancement, receiver-journal actions, every generation-grant state, injection guards, C12 barriers, repeated subactions, and every success/failure-cleanup state. It releases paused old holders after a newer acquisition heals, proves identity-safe adoption/deletion or `QuarantineProven` without reinjection, and forces each missing quarantine group plus snapshot/evidence/finalization failure to its declared campaign or scenario terminal. A separate executor-failure suite proves there is no replacement/replay path: exit, force deletion, API ambiguity, lock loss, or a second-Pod attempt stops the campaign, writes the external host marker, and blocks admission until runner reset/scan.
12. Compromise or identity drift of stackd/subc-core, privileged agent, host-witness, executor key, runner host-control channel, or runtime evidence invalidates the campaign; no in-cluster hint can restore trust. Scenario-specific checker semantics remain unchanged except the explicit C01 `FEN(genesis)` addition and the section 5.5 chaos-aimock terminal, authority, transaction, and recovery contracts; campaign-global `EAD` is mandatory for every scenario and its result digest is joined into every specimen. No-retry semantics remain unchanged.
13. Calibration tests prove only manifest-declared supervisor threshold/budget/reset-window actions run in the separately stored admitted universe, teardown reaches zero residuals before scenario enablement, and drift blocks all scenarios. C01 separately proves low-limit intent, host-witness CRI/runtime/root attestation, epoch admission, full grant through Consumed, and only then non-retroactive product boot.
14. Chaos-aimock acceptance generates and executes the complete legal/illegal protocol table for seven Bun operations plus runner event frames and proves all of these cuts:
    - Topology/protocol: exactly two application containers plus terminating `authority-run-init`; rendered `shareProcessNamespace:false`; separate Bun/sidecar PID namespaces; exact `65531:65531` and `65532:65532`; `supplementalGroups: []`; `supplementalGroupsPolicy: Strict`; `enableServiceLinks:false`; exact node name/UID/architecture binding with runtime verification; distinct fixed Bun, authority, and init Localhost seccomp basenames with authenticated architecture-specific staged and runtime-loaded digests; initial OCI exec allowed; the reviewed init image config has empty `Env`, the admitted manifest omits `env` and `envFrom`, `argc == 1` admits no caller arguments, and varied unavoidable OCI runtime-environment bytes are cleared without reads before mutation and yield identical behavior; init immediately installs `no_new_privs` plus a TSYNC second filter before its compiled CHOWN-only mutation, denying later exec/network/mount/ptrace/keyring; dropped application capabilities; sidecar-only marker, runner socket, Store, and lock; emptyDir-only Bun socket; inherited-FD and ancillary-data rejection; bounded canonical framing; per-operation activation/freshness; and no generic cryptographic or append oracle.
    - Direct isolation on real x86_64 and aarch64: Bun attempts `/proc/<sidecar-host-pid>/root`, every `/proc/<pid>/fd/*`, maps/memory, signal/kill, ptrace, and both `process_vm_*`; UID/group/node/architecture/seccomp-digest drift is rejected from rendered manifests or runtime checks; every sidecar attempt fails while the same-UID dumpable positive control succeeds only under the permissive conformance profile.
    - Authority/API boundary and dispatch: production exposes only methods on private opaque `AuthorityContext`, constructed from compiled paths/policy, the sidecar-opened fixed marker, independently verified streamed public bytes, lock+replayed heads, signed enrollment/activation, and native clock. Public or caller-constructible keyring/signer/clock/path/verdict/brand/`Validated*` authority is absent. Supplied-key functions are named only `verify...AgainstSuppliedKeys`, return only `CryptographicallyVerifiedAgainstSuppliedKeys`, and are offline/parity-only; Bun transports opaque bytes. Operation/frame-type dispatch selects one exact parser; correctly signed v2 and unknown types fail by absence before key generation, Store open/mutation, or socket bind, with no fallback, blacklist, or substring authority path.
    - Caps/numerics/clock: each exhaustive cap-registry row accepts the exact inclusive boundary and rejects `+1` in TypeScript and Rust; unclassified schemas have no default. Positive-only and reserved-zero fields, canonical decimal u64 strings, safe integers, and overflow are tested exactly. Every signed interval satisfies `notBefore < expiresAt`; boot-ID-bound native `CLOCK_BOOTTIME` enforces `notBefore <= now < expiresAt` at context construction, every operation, after expensive verification, and immediately before signing, and equality at expiry rejects.
    - Lifecycle family: exhaustive mutation/cap/signature/preimage tests cover bootstrap/record kind-payloadEncoding-envelope-inner-schema/tag/signer allowlists; exact enrollment, activation, freshness, volume head, replay receipt/attestation, supersession, revocation, no-prior, recovery-seal, and readiness fields; every process/marker/EAD/PVC/root/storage/head/lock/QuiescenceEvidence/empty-root join; artifact-specific crash atomicity; genesis/supersession exclusivity; irreversible revocation; runner no-Store proof; readiness receipt before bind; and compile/API absence for enrollment-only or partial family.
    - Action/episode/provider/transport families: exhaustive generated tables cover all action variants, signed control roles, control/bundle/witness/freshness fields, reducer facts, P0-T3 wrappers, rejection/abandonment enums, all state/cause/evidence arms, HandlerEntered plan-only identity and post-fsync materialized handler identity, death/replacement/boundary cardinality, ingress body/reference/matcher/Held/delivery/flush evidence, nine runner event kinds, seven Bun request/response success/error unions, request-ID/aggregate/close behavior, and offline supplied-key no-conversion.
    - Native journal and transactions/nonces: the exact deterministic domain-separated `chaos.native-store-frame/v3` has no append-time clock/nondeterminism or own receipt; `frameDigest` is over exact framed bytes including newline and remains external. Opaque `StoreAppendReceipt` exists only after write-all+fsync+same-descriptor exact reread+stable metadata and replay reconstructs it. T0, P0, P0-abandoned, T1, recipe-materialized T2/T3, acknowledgment, and duplicate cuts prove exact payload/replay equality without P0 future preview; actual P0/T1 receipts are consumed only by T2 intent and T2 only by T3 intent, and T3 only by indexes; rejected/abandoned current receipts are external. P0 itself reserves no nonce; durable abandonment stores authenticated nonce plus exact request bytes/digest, returns the exact abandonment for same bytes, conflicts on different bytes, and requires a newly signed fresh nonce to retry.
    - Arm pointer: the exact accepted ArmLatch T0 canonical bytes and completed `ArmT0PublicationReceipt` are stored; `armCommandBundleSha256` is their hash and equals `commandBundleSha256` at Arm. Under lock, Release, Abort, C12, duplicate, provider, delivery, replay, and evidence paths reopen through the preopened safe directory descriptor, verify receipt file identity/metadata, and recompute digest, byte length, status, and content type. No caller Arm digest/pointer is accepted; every mutation/symlink/missing/receipt-drift case fails before transition or return.
    - Abort/episode closure source and API: mutation tests exhaust the complete `NoHandlerArmed` zero-attempt/null identity, Armed lineage, no-intervening-Matched/HandlerEntered proof, Arm/response/current-authority joins, and the complete `ExactHandlerAttempt` matched/entered/process/provider/Arm/authority alternative; both equal the outer AbortAuthorized receipt. The pure reducer exports no `CompleteAuthorizedAbortFact`; death, EOF, generic handler/client closure, or sidecar shutdown after `AbortAuthorized` cannot produce `Aborted`. Sidecar death before terminal becomes only `Abandoned{CrashRecoveredBeforeAbortTerminal}`; client death/closure uses its honest `Abandoned` cause. Only one complete proof-bearing `Aborted` payload append+fsync yields `Aborted`, then closes the handler. Every terminal precedes live-handler close, every attempt receives exact closure/death proof, and one `EpisodeBoundary` follows all closures.
    - Death and C12 replacement: exhaustive mutation covers every typed `ClientDeathAttested`, `ClientDeathEnvelopeSigned`, `AimockDeathProof`, and `ClientReplacementEligibility` field; missing/extra/null/type/tag/schema/volume/repeated-join drift; attempt-0 null and attempt-1/2 non-null matrices; death signer, key, SPKI, payload digest, signature, and preimage; replacement SingleSignerEnvelope encoding/signature/preimage; and wrong unsigned/CanonicalPayload encoding before parse/effect. Replacement cross-joins exact attempt-1 death, prior Held or ReleaseAuthorized payload/receipt, Arm T0 and four response fields, provider, freshness, admission, volume, executor term, and phase admission. Only ReleaseAuthorized permits delivery; neither artifact reserves a nonce or ordinal.
    - Recovery and registered nested-schema gate: orphan temp, unreferenced T0, P0/P0-abandoned/T1/T2/T3, Armed/Held/ReleaseAuthorized, AbortAuthorized, DeliveryStarted, handler/boundary, ingress/reference, nonce, historical-artifact, prerequisite, audit plan/intent/effect/completion/inventory, seal, and readiness crash windows. Tests instantiate and mutate every exact section 5.5.5.1 scalar, role/name grammar, staged prepared/applied/committed identity, dependent payload recipe/expectation, planned/resolved dependency, bounded-valid/invalid temporary arm, 17 target/disposition/operation arm, Applied/NoOp/effect/fsync arm, verify-only supersession-component/EAD prerequisite, inventory item, source head, summary, and completion entry; assert `additionalProperties:false`, exact nullability/equality/order/no-duplicate rules, and reject paths/defaults/generic objects/authority mint. All four outer recovery schemas are sidecar-appended+fsynced in `aimock-audit.v3.jsonl` under lock; the plan uses its complete external receipt, every payload excludes its own receipt, producer Applied completion precedes each resolved consumer intent, no plan/encoded field contains a future receipt shape or dependent wrapper bytes, intents precede effects, verify-only completes NoOp, real effects complete Applied, all fsync items share one operation/activation with sequence starting at one, and Store receipts prove journal fsync while filesystem completion cross-joins its exact vector, inventories bind prior prefixes without including themselves, and the seal binds only completed prior receipts, genesis-capable episode/command heads, and non-null final audit receipt. Corrupt, incomplete, reordered, cyclic, partial, or schema-inexact recovery refuses both listeners; native parser/corpus/cutover acceptance remains blocked until this targeted gate passes.
    - Crash-table totality: tests explicitly cover one-sided ingress body/reference prefixes with planned bidirectional retain-or-quarantine reconciliation and no seal until exact; durable/incomplete `CommandRejected` burns with exact same-byte rejection replay, different-byte conflict, and no acceptance; durable/incomplete `CommandPreparationAbandoned` reservations with exact abandonment replay, different-byte conflict, and fresh-nonce retry; closure-without-boundary plus premature/duplicate boundaries with exactly one legal post-closure boundary; and seal-without-readiness plus readiness-without-exact-observed-seal-receipt, with no seal rewrite and listeners closed on mismatch.
    - Rollback/replacement: runner-signed monotonic `chaos.aimock-volume-enrollment-head/v1` outside the PVC and exact no-prior `everEnrolled:false` join. After enrollment, only the locked sidecar replays Store and signs the exact head receipt; host-witness independently attests volume/head identity; runner verifies those bytes and never opens/reads/replays/repairs/writes Store before fsyncing `everEnrolled:true`. A crash requires replacement supersession/lock/full replay first; wipe/pre-enrollment-restore/older-snapshot inputs quarantine.
    - Real corpus/evidence/corruption: production first appends through the Rust encoder/journal to real files/descriptors, verifies every actual outer/embedded kernel identity and metadata field, type/special/mode/link/sparse/allocation rule, pre/post/reopen `fstat`, fsync, exact reread, close/reopen, and full replay, and rejects every identity/metadata/nonidentity mutation before projection. Only verified output enters the non-convertible test-only normalized namespace, whose bijective nonce/ordinal/source-effect-aware semantic roles derive from canonical key bytes, apply the exhaustive field-enumerated normalized type roster to all identity/metadata-bearing occurrences, remove timestamps/blocks/allocation/directory metadata/native evidence, preserve global append order, recompute every affected payload/frame/head/preview/receipt, and remain traversal-permutation invariant; aliasing, omission, wildcard metadata, persistent host metadata, or normalized-to-production conversion fails; deterministic fixture private keys remain test-only inputs with no production loader/type path. Fabricated `position()`/`journalBase()` coordinates are banned, and TS/Rust parity is never the only trust-root test. Tests execute real P0/T1/T2/T3 appends, every nested recovery shape, crash at every cut, mutate each receipt, isolate caller keys, use distinct Arm/Release/Abort bundles, run full C12 attempts, abort crashes, cap/numeric/native-clock boundaries, and pre-side-effect v2/unknown dispatch rejection. Evidence retains exact signed volume/replay-head/host-attestation/supersession/enrollment/activation bytes, authority and Store receipts, every recovery audit payload and observed receipt, fsync proof, canonical completion/inventory digests, post-inventory final audit receipt, death/replacement/handler/boundary summaries, recovery seal plus subsequent readiness receipt, terminal proof, exact response/verifier bytes, and independent mismatch mutations. Bun arbitrary network writes remain non-authoritative; binary/API/configuration inspection proves no TypeScript Store writer/recovery/resign/repair path and only the sidecar Store mount.
15. Replacement conformance proves close admission -> revoke activation/freshness -> reconcile prior actions -> externally prove old Bun/sidecar death and `receiver.lock` release -> new pre-lock handshake -> new sidecar acquires lock -> new sidecar fully replays old authority and Store -> new sidecar verifies signed supersession and append+fsyncs `ReceiverSuperseded` -> new enrollment -> locked sidecar signed Store replay/head receipt -> independent host-witness head attestation -> runner byte-only verification with no Store access -> fsynced runner volume-head acknowledgment -> new activation -> recovery seal -> readiness referencing the observed seal receipt -> new listener. Genesis explicitly skips supersession. The dead old sidecar and runner perform no Store write, workers never overlap, in-process reconnect is forbidden, local C03 remains structurally separate, and no new trust root is introduced.

### 19.3 Chaos-aimock closure map

These normative checks close the chaos-aimock design without reopening or weakening unrelated approved contracts:

| Contract check | Required closure in this design |
| --- | --- |
| Four terminals and one delivery discriminator | The migration map is total into exactly `Delivered`, `Aborted`, `Abandoned`, or `DeliveryAmbiguous`, each with a legal cause. The `DeliveryStarted` append+fsync remains the single operational disposition discriminator and precedes every delivery side effect. |
| One-frame abort durability | `AbortAuthorized` is authority, not success. Successful completion is one `Aborted` terminal episode frame whose embedded `completeAuthorizedAbortProof` binds the exact prior `AbortAuthorized` receipt, signed action/control/witness/freshness digests, all authority digests, handler/attempt identity, and cause. That terminal is fsynced before handler close; no `CompleteAuthorizedAbort` frame/fact/schema exists. Death before the terminal is `Abandoned{CrashRecoveredBeforeAbortTerminal}` with death/closure proof, never false success. |
| Native deterministic journal and receipts | Exact `chaos.native-store-frame/v3` chain/domain/framing has no append-time clock, nondeterministic envelope field, or own receipt; `frameDigest` remains outside. Opaque `StoreAppendReceipt` is created only after write-all, fsync, exact same-descriptor reread, and metadata stability, is never serialized into its frame, and is reconstructed by replay. P0 stores exact T1 payload bytes without a future preview; actual P0/T1 receipts flow only to T2, T2 only to T3, and T3 only to indexes; rejected/abandoned/recovery current receipts remain external, while readiness alone binds the prior seal receipt. |
| Production v3 term/fence authority | Production uses `chaos.signed-control-envelope/v3`, `action-identity/v3`, and `receiver-attestation/v3`, challenge-bound enrollment/activation, direct freshness, executor term/fence, exact request digest, and prior-receipt/state CAS under `receiver.lock`. Accepted nonce/ordinal comes only from T1; rejected nonce burns come from audit. |
| Authority API and strict dispatch | Production authority exists only as methods on private opaque `AuthorityContext` constructed from fixed policy/paths/marker, independently verified streamed public bytes, locked replay, signed enrollment/activation, and native clock. Supplied-key APIs are offline/parity-only `verify...AgainstSuppliedKeys -> CryptographicallyVerifiedAgainstSuppliedKeys`; Bun passes opaque bytes. One closed operation/frame-type mapping selects one exact parser; unknown/v2 fails by absence before key/Store/socket side effects, with no generic fallback, blacklist, or substring scan. |
| Exact lifecycle family | Bootstrap and authority-record unions have closed kind/payloadEncoding/envelope/inner-schema/tag/signer allowlists; all twelve explicitly named lifecycle wrappers/artifacts plus enrollment/readiness have exact ordered fields, signer/preimage, prior receipt/head, process/marker/EAD/volume/root/storage joins, nested lock/empty/replay/supersession proofs, and artifact-specific atomicity. Genesis and supersession are exclusive, revocation irreversible, runner never accesses Store, and only post-fsync readiness permits bind. |
| Exact action/episode/provider/transport wire | Every action/control variant, command reducer/wrapper, state/cause/proof, handler/death/boundary, provider body/reference/matcher/delivery/flush, runner event, and seven Bun request/response/error schema is closed with exact cap/order/null/cross-joins. Unknown/mismatched dispatch and request-ID/framing faults close before effects; supplied-key types remain offline-only. |
| Durable command and abandonment layout | P0 through T3 retain the acyclic exact-T1-payload design without future preview, complete exact physical receipts with the closed receipt-consumption graph, exact result bytes, and no resigning/reserialization. P0 itself reserves no nonce/ordinal/state/effect. If exact T1 cannot be recovered, `CommandPreparationAbandoned` durably stores authenticated nonce plus exact request bytes/digest as unaccepted-but-conflict-reserved: same bytes return the exact abandonment, different bytes conflict, and retry requires a newly signed fresh nonce. |
| Immutable Arm pointer | The Store retains the accepted ArmLatch T0 exact canonical bytes and completed `ArmT0PublicationReceipt`; `armCommandBundleSha256` is exactly `H` of those bytes and equals `commandBundleSha256` at Arm. The sidecar computes it, then safely reopens through a preopened descriptor, verifies receipt identity/metadata, and recomputes pointer/response identity before every Release, Abort, provider, delivery, replay, evidence, C12, or duplicate path; no caller pointer or drift is accepted. |
| Rollback-safe genesis | Runner-owned signed `chaos.aimock-volume-enrollment-head/v1` state under the fixed host campaign root is outside the PVC and monotonically binds PVC UID/handle, volume generation, `everEnrolled`, highest authority/Store heads, provisioning, marker/admission, sequence, and prior digest. No-prior requires the exact current `everEnrolled:false` head. After enrollment, the locked sidecar signs the exact Store replay/head receipt and host-witness independently attests volume/head identity; runner verifies those bytes only, never opens/reads/replays/repairs/writes Store, and then fsyncs `everEnrolled:true`. Crash replacement must supersede, lock, and fully replay first; wipe/rollback/older snapshots quarantine. |
| New-sidecar supersession ownership | Signed `chaos.aimock-receiver-supersession/v1` binds old enrollment/activation/revocation/head, Bun/sidecar death, lock release, new challenge/campaign, and volume generation. External proof precedes the new pre-lock handshake; then only the new sidecar acquires lock, fully replays, verifies the envelope, and appends/fsyncs `ReceiverSuperseded` before enrollment/activation. Genesis skips it; dead old sidecar and runner never write Store. |
| Exact recovery nested schema and acyclic seal | Every section 5.5.5.1 nested object is closed, tagged, path-free, exactly typed/null-checked, and corpus-mutated; operation parameters equal the plan and cannot add identity, bytes, name, disposition, or authority. Every recovery payload and recursively decoded field excludes its own/current or any future receipt, preview, digest, head, position, or receipt shape. Under `receiver.lock`, sidecar-owned `chaos.aimock-recovery-plan/v1`, `chaos.aimock-repair-intent/v1`, `chaos.aimock-repair-completion/v1`, and four `chaos.aimock-recovery-inventory/v1` records append+fsync in `aimock-audit.v3.jsonl` before the authority seal. The plan is identified only by its complete externally returned receipt; intent precedes effect; completion follows every required fsync; inventories summarize pre-inventory prefixes and never themselves. `chaos.aimock-safe-prefix-recovery-completed/v1` binds that plan identity, canonical ordered completion vector digest/count, each inventory receipt, the final audit receipt after all records, genesis-capable final episode/command head bindings, prerequisites, summaries, and zero pending repairs; only later readiness binds the seal receipt. |
| Recovery crash-table totality | Explicit rows require bidirectional exact ingress body/reference reconciliation with retain-or-quarantine and no premature seal; exact `CommandRejected` nonce-burn replay/conflict without acceptance; exact `CommandPreparationAbandoned` reservation replay/conflict/fresh-nonce behavior; exactly one `EpisodeBoundary` only after all closure/death proofs with premature/duplicate boundaries corrupt; and no seal rewrite when readiness is absent, with readiness accepted only against the exact observed seal receipt and listeners closed otherwise. |
| Death, C12 replacement, and abort source closure | Exact tagged `ClientDeathAttested` CanonicalPayload embeds the separately host-witness-signed death envelope and cross-joins volume enrollment with every authority/death/proof field; attempt 0 has the exact null matrix and attempts 1/2 the exact non-null matrix. `ClientReplacementEligibility` is the complete typed inner payload wrapped only by the standard host-witness `SingleSignerEnvelope`, binding attempt-1 death, Held/ReleaseAuthorized prior cut, Arm/response/provider/freshness/admission/volume/executor joins, with wrong/unsigned/CanonicalPayload encoding rejected before parse/effect. Neither reserves nonce/ordinal or contains its own receipt. The pure reducer has no `CompleteAuthorizedAbortFact`; death or generic closure cannot yield `Aborted`, and only one proof-bearing terminal fsync does so before handler close. |
| Caps, numerics, and native clock | The exhaustive inclusive cap registry has exact and `+1` TS/Rust tests with no unclassified fallback. Positive and reserved-zero rules, canonical decimal u64, safe integer, and overflow checks are exact. Every signed interval has `notBefore < expiresAt`; private native boot-ID-bound `CLOCK_BOOTTIME` checks `notBefore <= now < expiresAt` at construction, every operation, after expensive verification, and immediately before signing; expiry equality rejects. |
| Real production corpus | Production Rust first verifies the complete actual real-file chain, actual outer/embedded tuples, fsync/reread/pre-post-reopen `fstat`, bytes/digests/frames/heads/previews/receipts, and all mutations. A separate non-convertible test-only projection assigns bijective canonical semantic-role slots, applies every enumerated normalized test-only type, recomputes transitively, and proves traversal determinism and alias rejection. It covers every lifecycle/action/control/P0-T3/episode/handler/provider/delivery/runner/Bun/recovery type and every crash/mutation/death/C12/abort/cap/clock/dispatch cut. Fabricated positions are banned; parity-only vectors cannot be the sole trust-root test. |
| Evidence and checker closure | Evidence retains exact volume/replay-head/host-attestation/supersession/enrollment/activation bytes, old/final receipts, every recovery audit payload/receipt/fsync proof, completion and item-vector digests, post-inventory audit receipt, recovery seal/readiness receipt, nonce indexes, handler closures/deaths, boundaries, terminal proofs, P0-T3 receipts and result/response bytes. `SET`, `BYT`, and `FEN` consume these joins and reject false abort, pointer drift, rollback, wrong writer/order, partial repair, or missing boundary. |
| Native authority isolation | The Rust sidecar alone owns keys and every Store mutation. Rendered topology pins `shareProcessNamespace:false`, separate PID namespaces, exact UIDs/GIDs, `supplementalGroups: []`, `supplementalGroupsPolicy: Strict`, `enableServiceLinks:false`, exact runtime-verified node name/UID/architecture, three fixed per-container Localhost basenames with authenticated architecture-specific staged/runtime digests, and an init image config with empty `Env`, manifest-forbidden `env`/`envFrom`, and `argc == 1`. Initial OCI exec is followed by init's pre-mutation environment clearing without reads, `no_new_privs`+TSYNC second filter, and CHOWN-only operation. Conformance varies unavoidable runtime-environment bytes and proves identical behavior/no environment read. Both architectures fail Bun `/proc/<sidecar-host-pid>/root`, every `/proc/<pid>/fd/*`, signal/kill, ptrace, and `process_vm_*` attempts while retaining the same-UID dumpable positive control under only the permissive conformance profile. Production has no TypeScript Store writer/recovery/resign/repair path. |
| Structural non-promotability | Local and production entry points, API types, binaries, record formats, paths, and configuration schemas are disjoint. Symbol, schema, configuration, and receipt-type mutation tests enforce the boundary; local C03 legacy records never enter production evidence. |

The closure map is satisfied only when all rows pass without a deferred authority issue. Unintegrated candidates `f75f6f3` and `a052d6d09a7dd861f37f67267fa4572004efdd7d` are invalid against these final tables; no partial parser or corpus can be accepted, and no source cutover or listener admission proceeds, until every named lifecycle/action/transaction/episode/provider/transport/recovery/corpus gate receives targeted `SUBCONSCIOUS` approval. The production receiver is v3-only at native cutover: v2 production parsers and fixtures are deleted or reject before any mutation, while local C03 legacy records remain outside the production schema and evidence path.

## 20. Platform references

The Kubernetes and Chaos Mesh decisions above are grounded in their current official contracts:

- Kubernetes default-deny and additive ingress/egress NetworkPolicy semantics: <https://kubernetes.io/docs/concepts/services-networking/network-policies/>
- Chaos Mesh production Helm installation and k3s containerd configuration: <https://chaos-mesh.org/docs/production-installation-using-helm/>
- PodChaos actions and zero-grace pod kill: <https://chaos-mesh.org/docs/simulate-pod-chaos-on-kubernetes/>
- StressChaos CPU and memory pressure: <https://chaos-mesh.org/docs/simulate-heavy-stress-on-kubernetes/>
- NetworkChaos pod and peer scope: <https://chaos-mesh.org/docs/simulate-network-chaos-on-kubernetes/>
- IOChaos mount and path requirements: <https://chaos-mesh.org/docs/simulate-io-chaos-on-kubernetes/>
- Chaos experiment selectors: <https://chaos-mesh.org/docs/define-chaos-experiment-scope/>
- StatefulSet identity and `volumeClaimTemplates`: <https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/>
- Pod termination and signal ordering: <https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/>
- Shared process namespace behavior: <https://kubernetes.io/docs/tasks/configure-pod-container/share-process-namespace/>
- Mount propagation behavior: <https://kubernetes.io/docs/concepts/storage/volumes/#mount-propagation>
- Forced StatefulSet pod deletion risks: <https://kubernetes.io/docs/tasks/run-application/force-delete-stateful-set-pod/>
- Container capabilities and security contexts: <https://kubernetes.io/docs/tasks/configure-pod-container/security-context/>
- Kubernetes resource metrics pipeline: <https://kubernetes.io/docs/tasks/debug/debug-cluster/resource-metrics-pipeline/>
- Helm chart structure and values: <https://helm.sh/docs/chart_template_guide/getting_started/>

Official documentation does not guarantee Blacksmith Chaos Mesh privileged-DaemonSet compatibility, ptrace policy, direct `nsenter` mount behavior, loop/device-mapper targets, or product store behavior under delayed block I/O. Those remain explicit empirical gates in section 19 rather than assumed platform facts.
