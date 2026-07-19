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

The chaos-aimock Pod's host and container bindings are independently admitted. In the host namespace, the runner socket peer and host-witness enrollment bind runner PID/start/executable, machine/boot/Node identity, host cgroup, campaign, and admission head. In the Bun and sidecar namespaces, the sidecar accepts only a host-witness-signed `ProcessActivation` plus a fresh connection challenge; that activation binds campaign, boot ID, Pod UID, container start, host PID/start, executable digest, receiver incarnation, and current freshness/head. `SO_PEERCRED` contributes only connection-local UID/GID, and its PID may be unmapped or zero; it is never identity or authority. No hostPath, state PVC, receiver lock, or runner socket is visible to Bun. Replacement follows the persisted revocation/quiescence barrier before a new pair is admitted.
`host-witness` is deliberately not a DaemonSet or Kubernetes service account. On SSH-controlled nodes the runner matches the presented host key to runner-owned inventory; local host control matches its inventory-bound machine identity directly. In both cases it reads root-owned machine ID/boot ID and matches them plus containerd's Kubernetes Node UID to the selected Node before enrollment. It then takes the exact binary from the authenticated release bundle, verifies the policy-declared hash, installs it at root-owned `/usr/local/libexec/cortexkit-chaos/host-witness`, and launches it through authenticated SSH or local root host control. That verified host identity, host-control channel, and root access to the local containerd socket are trust anchors. The runner provisions a fresh per-campaign signing key and mTLS certificate and records a runner-authenticated enrollment binding campaign and release raw-byte digests, SSH inventory identity, machine ID, Node UID, boot ID, binary hash, process PID/start time, key fingerprint, and monotonically increasing validity epoch. `host-witness` directly queries containerd, opens container rootfs files and host `/proc`/cgroups itself, hashes bytes, observes CRI identities and death, owns process/cgroup freeze cuts, and signs the raw observations. In-cluster agents may supply target hints or activation evidence but cannot sign provenance, CRI identity, death, or admission facts.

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

The effect-executor validates the token with TokenReview and persists the request. The sole normative grant graph is `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed`. In `AwaitingIncarnationAttestation`, host-witness resolves the exact CRI container, init PID/start time, cgroup, and canonical container ID, reads the nonce/public key through that container root, and signs the binding. Pod `resourceVersion` and container `startedAt` are supplemental only. The executor independently reads the phase-specific immutable admissions and current admission head before entering `AwaitingSpawnRelease`; controller state is insufficient.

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
| `command-bundles/sha256/<digest>.json` | immutable content-addressed canonical command bundle |
| `ingress-bodies/<ordinal>-<digest>.bin` | immutable raw provider ingress body |

The production episode machine has these complete legal forward transitions. All unlisted state/input pairs are illegal and are durably rejected without changing the episode position.

| Current state | Verified input or durable fact | Next state | Required durable cut |
| --- | --- | --- | --- |
| no episode | signed `ArmLatch` | `Armed` | exact matcher bytes plus the accepted immutable T0 arm bundle's exact canonical bytes, post-fsync publication receipt, `armCommandBundleSha256`, `responseScriptSha256`, byteLength, status, and content type are durable before acknowledgement |
| `Armed` | first exact ingress match | `Held` | atomically lock immutable provider request identity, copy `armCommandBundleSha256` and the four response identity fields, and create handler attempt 1 |
| `Held` | signed `ReleaseLatch` | `ReleaseAuthorized` | release authority is durable; the exact arm bundle and response identity remain immutable and unconsumed |
| `ReleaseAuthorized` | live held handler, or the one permitted C12 exact-digest replacement | `DeliveryStarted` | load bytes only from the immutable arm bundle, copy the exact response identity, and append/fsync immediately before every possible delivery side effect |
| `DeliveryStarted` | successful response finish and flush | `Delivered` | terminal `ResponseFlushed` record is durable |
| `DeliveryStarted` | any post-start uncertainty | `DeliveryAmbiguous` | terminal cause is durable before the handler is closed |
| `Armed`, `Held`, or `ReleaseAuthorized` | valid current signed `AbortLatch` | `AbortAuthorized` | verified envelope and authority are durable before acknowledgement |
| `AbortAuthorized` | verified exact proof-bearing abort terminalization | `Aborted` | append and fsync one terminal episode frame whose required embedded `completeAuthorizedAbortProof` binds the exact authorized cut; then and only then close any live handler |
| `AbortAuthorized` | recovery proves the authorizing sidecar died before that terminal append | `Abandoned` | append and fsync `Abandoned{CrashRecoveredBeforeAbortTerminal}` with exact old-sidecar death proof and handler identity, then close/prove each handler before `EpisodeBoundary`; never synthesize abort success |
| `Armed`, `Held`, or `ReleaseAuthorized` | conclusive pre-delivery operational closure | `Abandoned` | required pre-delivery cause and proof are durable before any live handler is closed |
| `Held` or `ReleaseAuthorized` | enrolled C12 old-client death proof | same episode state | close only handler attempt 1; do not consume the script or terminalize the episode |
| any episode state | exact duplicate of a previously accepted command | same state | return the originally persisted exact `resultBytesBase64` bytes and exact receiver attestation without executing, parsing, or reserializing |

The single `Aborted` terminal payload has `additionalProperties:false` and requires `completeAuthorizedAbortProof`. That embedded object contains the complete exact `AbortAuthorized` prior episode `StoreAppendReceipt`, the accepted abort command's `actionIdentitySha256`, `actionEnvelopeSha256`, `controlRequestSha256`, `witnessEnvelopeSha256`, and `freshnessLeaseEnvelopeSha256`, all four authority digests (`receiverEnrollmentDigest`, `processActivationDigest`, `signingFreshnessLeaseDigest`, and `signingAdmissionHeadDigest`), the exact handler/attempt identity, and `completionCause:"SignedAbortBeforeDelivery"`. Handler identity is a closed union: `NoHandlerArmed` binds the episode and Armed lineage when no handler ever existed; `ExactHandlerAttempt` binds handler ID, attempt ordinal, provider-request identity, and `HandlerEntered` receipt. Replay recomputes every digest and requires the reconstructed immediately prior episode receipt to equal the embedded `AbortAuthorized` receipt. There is no separate `CompleteAuthorizedAbort` frame, fact, schema, append, or fsync. The pure reducer API has no `CompleteAuthorizedAbortFact` type or branch. Death, EOF, socket close, generic handler closure, `CloseClient`, or sidecar shutdown after `AbortAuthorized` cannot return or imply `Aborted`: sidecar death before the terminal yields only `Abandoned{CrashRecoveredBeforeAbortTerminal}`, while client death or handler closure before the terminal yields the honest applicable `Abandoned` cause. Only validation of the complete proof-bearing `Aborted` payload against the exact `AbortAuthorized` prior receipt, followed by append+fsync of that one payload, advances durable state to `Aborted`; only then may the sidecar close the live handler.

`Matched` and `HandlerEntered` are immutable attempt facts, not episode states. The first exact match performs one atomic `Armed -> Held` transition with request identity and attempt ordinal. C03, C06, and C10 use one 1-based episode per PID generation. Enrolled host-witness death proof for the bound PID and start time before `DeliveryStarted` closes the handler and terminalizes that episode as `Abandoned{ClientLostBeforeDelivery}` before the next episode can arm. C03, C06, and C10 require this enrolled proof; C12 uses it only to close the old attempt. A TCP reset, HTTP close, socket EOF, controller claim, or timeout alone authorizes no transition.

Every provider ingress first durably spools its raw body and appends its audit fact, then performs matching or rejection. The ingress record contains monotonic ingress ordinal and episode-stream position, method, raw target, policy-selected normalized headers, body path, size, digest, provider-request-identity digest, and matcher outcome. An unmatched ordinary request is rejected without creating an episode; any protocol error bytes are fixed receiver error output, not a response script and never enter delivery evidence. An action-like request with no matching armed episode is rejected without creating a synthetic episode. Once `Held` locks an identity, drift in body, target, headers, or identity digest is rejected without an episode transition.

C12 preserves the locked request identity and unconsumed script across old-attempt death. Only after a fresh signed `ReleaseLatch` compare-and-sets the exact `Held` receipt to `ReleaseAuthorized` and the sidecar verifies the signed `chaos.aimock-client-replacement-eligibility/v1` chain may one exact-digest replacement establish handler attempt 2 and append its dedicated `DeliveryStarted` fact before any response byte. Conformance observes the intermediate `Held` episode and rejects stale-prior-receipt, stale-freshness, duplicate-different-bytes, and pre-release replacement attempts. Every other replacement or digest is rejected without transition. Death after `DeliveryStarted` is `DeliveryAmbiguous{ClientLostAfterDeliveryStarted}` and never permits replacement delivery. A chaos-aimock crash while this episode is `Held`, or after `ReleaseAuthorized` but before `DeliveryStarted`, follows recovery to `Abandoned{CrashRecoveredBeforeDelivery}` with no replacement delivery.

All state facts for an episode use the episode stream. The internal order is ingress body and audit, match, atomic `Armed -> Held`, handler facts, C12 same-state advance when attempt 1 dies, replacement attempt 2 and `DeliveryStarted`, terminal fact, exact closure/death proof for every handler attempt, and then one `EpisodeBoundary`. A terminal frame is durable before a live handler is closed, while `EpisodeBoundary` is legal only after all live and dead attempts have exact closure/death proofs. No alternate stream may establish state, and no delivery byte may precede the dedicated branded `DeliveryStarted` append and fsync.

#### 5.5.3 Production native authority sidecar, topology, protocol, and transaction discipline

Production uses a minimal Rust `chaos-aimock-authority` authority/Store sidecar. It is not in-process Bun FFI, a preload, a generic signer, or a full Rust HTTP listener. In-process key secrecy fails because Bun and the signer share the same compromise, restart, debugging, memory, and file-descriptor namespace. The Rust sidecar owns the receiver key and Store; Bun is an untrusted bounded protocol client, provider-data listener, and delivery observer.

The production `chaos-aimock` Pod has exactly two application containers: the production Bun listener and the Rust authority/Store sidecar, plus one terminating root init container used only to prepare the shared socket directory. Kubernetes leaves their Linux PID namespaces distinct. A fixed `emptyDir` named `authority-run` is mounted at `/run/cortexkit/chaos-aimock` in both containers and exposes only the sidecar-owned `/run/cortexkit/chaos-aimock/authority.sock`; the emptyDir Unix socket remains the sole Bun/sidecar data channel. The sidecar container alone mounts the state PVC at `/var/lib/cortexkit/chaos-aimock`; Bun has no state-PVC mount and cannot open Store files or `receiver.lock`. The Pod pins `shareProcessNamespace: false`, `securityContext.supplementalGroups: []`, `securityContext.supplementalGroupsPolicy: Strict`, and `enableServiceLinks: false`; the admitted manifest also pins the exact Kubernetes node name, Node UID, and node architecture, and the sidecar verifies all three against host-witness/containerd runtime observations before activation; the sidecar pins exactly `runAsNonRoot: true`, `runAsUser: 65532`, `runAsGroup: 65532`; Bun pins exactly `runAsNonRoot: true`, `runAsUser: 65531`, `runAsGroup: 65531`; neither UID is root and the UIDs and primary groups are not shared. Both containers set `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, and `capabilities.drop: [ALL]`. Bun uses the reviewed `seccompProfile.type: Localhost` basename `cortexkit-chaos-aimock-bun.json`; the authority sidecar uses the distinct reviewed Localhost basename `cortexkit-chaos-aimock-authority.json`, explicitly including no `SYS_PTRACE`, `SYS_ADMIN`, `DAC_READ_SEARCH`, `DAC_OVERRIDE`, `CHOWN`, or `FOWNER`. The sidecar also sets `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`. The two production application profiles are independently deny-by-default and deny ptrace and `process_vm_*`. For each admitted architecture, the runner stages policy-reviewed architecture-specific profile bytes under those fixed basenames before Pod creation, authenticates their SHA-256 digests in admission, and host-witness verifies the runtime-loaded profile digests and architecture; a basename without exact staged-byte and runtime-conformance digest equality is not admission. Conformance uses only the separately named `cortexkit-chaos-aimock-conformance-permissive.json` profile for the syscall-level positive control described below and never for production admission. The socket directory is sidecar-owned `0750` with owner `65532:65531`, and the socket is sidecar-created `0660` with owner `65532:65531`; Bun can connect but cannot create, replace, or enumerate any other writable sidecar path. The host runner listens on the fixed host socket `/run/cortexkit-chaos/runner-authority.sock` with `SOCK_STREAM`. A fixed read-only hostPath mount exposes that socket at the identical path only inside the authority container; Bun does not mount it. The sidecar opens exactly that fixed path after hardening, never accepts a caller path, and a new sidecar process starts a new session rather than reconnecting in-process.

At process entry, before key generation, marker access, authority reads, or Store replay, the sidecar enumerates `/proc/self/fd` and allows only reviewed diagnostics `0`, `1`, and `2`, each verified against the fixed logging policy. Any other inherited regular file, memfd, socket, pipe, directory, or unknown descriptor is a hard activation failure: the sidecar closes it, emits no authority decision, and does not bind either socket. The sidecar opens the runner socket, marker, Store, lock, authority journal, and every later file itself with `CLOEXEC` (and `O_NOFOLLOW` where a path is used). The conformance launcher injects a secret memfd and a socketpair before exec; the proof requires rejection before key generation, enrollment, Store/marker read, `AuthorityReady`, or Bun-socket bind, with no secret bytes or inherited descriptor retained.

The host-side and container-side handshakes are separate but join the same existing trust roots. Before any key generation or authority-journal read, the sidecar performs the inherited-FD gate defined below and then the host runner presents a versioned pre-lock session hello over `/run/cortexkit-chaos/runner-authority.sock`. The host runner observes its own host PID/start/executable; the hello binds that observation together with host machine ID, boot ID, Node UID, host-witness enrollment, campaign, admission head, and a fresh connection challenge. The host-witness-signed binding proves the runner's host cgroup and selected host; no socket peer PID claim replaces it. Bun connects only after `AuthorityReady`, echoes the fresh challenge, and presents the exact host-witness-signed `ProcessActivation` bytes plus its digest. The host runner/host-witness observes Bun's host PID/start rather than relying on its namespace PID, and that activation binds campaign, boot ID, Pod UID, container start, receiver incarnation, host PID/start, executable digest, and current freshness/head. The sidecar verifies the full signed chain, challenge, campaign, boot ID, Pod UID, container start, host PID/start, executable digest, and freshness before accepting the Bun session. `SO_PEERCRED` is checked only for connection-local UID/GID; its PID can be unmapped or zero and is never authority. Neither handshake carries a path, FD, keyring object, private key, boolean verdict, or new root.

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

There are no caller-selected paths, keyrings, signers, clocks, configuration inputs, or authority verdicts. At exec, the inherited-FD gate runs before key generation, marker reads, Store reads, or authority replay; fixed non-secret diagnostics may use only the reviewed standard descriptors. The sidecar never receives a secret through arguments, environment, files, or Bun-owned descriptors. Socket ownership and mode are fixed by reviewed policy. Connection-local UID/GID checks are only a local access check; signed activation and host-witness/runner records bind the code identity and host. No peer credential is a trusted-code root.

The runner streams the exact public signed `campaign.json` and admission chain, exact campaign public-key records, host-witness enrollment chain, current signed freshness/admission-head records, current signed volume-enrollment head, and challenge/activation/supersession responses over the fixed host socket. The sidecar independently opens the fixed read-only File hostPath marker with `O_NOFOLLOW`, verifies fixed owner/mode/inode and received byte digests/SPKI hashes against it, and verifies full signature and transitive release joins against the received bytes and compiled/reviewed policy. The streamed bytes never substitute for the mounted marker. Raw field caps are: canonical control request 1 MiB, command bundle 10 MiB, each action/control, witness, freshness, and prepared-attestation envelope and each embedded death envelope/proof/freshness field 192 KiB, response script 4 MiB, and provider/request body 4 MiB. With worst-case base64 expansion, the 10 MiB bundle contributes at most 13.334 MiB, the 1 MiB control request at most 1.334 MiB, the four command-path 192 KiB fields at most 1 MiB, and fixed canonical metadata/framing at most 256 KiB: the total is below the 16 MiB command-frame cap. A 4 MiB script or body plus at most 2 MiB of bounded encoding/metadata fits at or below the inclusive 6 MiB provider/delivery-frame cap. The bootstrap framing is `chaos.aimock-authority-bootstrap/v1`: its 64-bit big-endian length prefix declares the complete canonical frame, whose fixed schema/version, type, sequence, byte length, and payload digest are checked before processing. Each encoded bootstrap frame is at most 1 MiB and one bootstrap epoch is at most 16 MiB; exact frame bytes and sequence order are retained. Stream fragmentation and coalescing are transport details handled only by the framing state machine. The runner-owned campaign journal path is never a sidecar input path. The channel supplies bytes, never a path, keyring object, boolean verdict, private key, or new root.

The cryptographic API boundary is structural. TypeScript and any Rust API that accepts caller-supplied public keys are offline/parity utilities only: every such function is named `verify...AgainstSuppliedKeys` and can return only the non-authoritative type `CryptographicallyVerifiedAgainstSuppliedKeys`. That result is unusable by production Store mutation, readiness, receiver signing, transition, or evidence-promotion APIs and is not convertible to an authority token or `Validated*` value. Bun sends bounded opaque bytes and receives bounded opaque results; it never supplies a parsed authority object, keyring, signer, clock, path, or verdict.

Production Rust exposes authority operations only as methods on an opaque private `AuthorityContext`. Neither the context nor any member keyring, signer, clock, path, boolean verdict, token brand, or `Validated*` authority value is public or caller-constructible. The sole private constructor uses compiled fixed paths and policy, opens the fixed marker itself inside the sidecar, independently verifies the exact streamed public bytes, acquires `receiver.lock` and replays the Store heads, verifies signed enrollment and activation, and reads the native live clock. It rechecks all context predicates at every operation and again immediately before signing. No offline/parity result can enter this constructor or any method receiver.

Production dispatch is a closed mapping from each operation or runner-frame type to exactly one expected schema constant and one exact parser. The compiled dispatcher has no generic versioned-document route, fallback parser, blacklist, substring test, or caller-selected schema. Its startup self-check proves the complete closed mapping contains only the schemas listed below before key generation, Store open or mutation, or either socket bind; an unknown or v2 entry fails by absence. After bind, an unrecognized type or a recognized type carrying any other schema is rejected by the same absence before operation-specific parsing or side effects.

The following cap registry is exhaustive. Every limit is inclusive over the exact decoded or encoded bytes named; `limit + 1` is rejected before allocation, parsing, signature verification, or mutation.

| Schema/frame class | Exact inclusive maximum |
| --- | --- |
| exact artifact bytes for each action/control signature envelope, witness envelope, and freshness envelope, plus decoded exact artifact bytes in each prepared receiver-attestation, death-envelope, death-proof, or death-freshness embedded field | 192 KiB independently |
| canonical `chaos.aimock-control-request/v3` bytes | 1 MiB |
| canonical `chaos.aimock-command-bundle/v3` bytes | 10 MiB |
| each native P0, T1, T2, T3, `CommandRejected`, or `CommandPreparationAbandoned` transaction frame | 16 MiB |
| each `chaos.aimock-authority-bootstrap/v1`, `chaos.aimock-authority-record/v1`, `chaos.aimock-receiver-enrollment/v1`, `chaos.aimock-process-activation/v1`, `chaos.aimock-freshness-head/v1`, `chaos.aimock-volume-enrollment-head/v1`, `chaos.aimock-store-replay-head-receipt/v1`, `chaos.aimock-store-replay-head-attestation/v1`, `chaos.aimock-receiver-supersession/v1`, `chaos.aimock-revocation/v1`, `chaos.aimock-no-prior-enrollment/v1`, `chaos.aimock-client-death-attested/v1`, `chaos.aimock-client-replacement-eligibility/v1`, `chaos.aimock-recovery-plan/v1`, `chaos.aimock-repair-intent/v1`, `chaos.aimock-repair-completion/v1`, `chaos.aimock-recovery-inventory/v1`, `chaos.aimock-safe-prefix-recovery-completed/v1`, or `chaos.aimock-authority-readiness/v1` frame | 1 MiB |
| each provider-ingress or delivery request/response frame | 6 MiB, with each raw provider body or response script independently limited to 4 MiB |
| aggregate payload buffered per authenticated connection across both directions | 16 MiB, plus only the current 8-byte length prefix |

The smaller exact `Inspect`, duplicate, completion, and close limits in the operation table remain mandatory. One bootstrap epoch remains 16 MiB inclusive. There is no default 16 MiB cap or other fallback for an unclassified schema: absence from this registry is rejection. TypeScript parity and production Rust share a generated limit corpus with exact-boundary acceptance and `+1` rejection for every table row, but only Rust enforces production authority.

All authority numeric forms are closed. Episode, accepted or prospective ordinal, host PID, executor term, witness epoch, root generation, volume generation, concrete storage generation, and every attempt-specific ordinal are strictly positive. Zero is reserved only for explicitly typed genesis positions, a nullable generation represented as `null`, counters whose schema explicitly starts at zero, and pre-handler attempt `0`; no other numeric field acquires a zero exception. Decimal-u64 strings are ASCII `0` or `[1-9][0-9]*` as permitted by the field's zero rule and reject a negative sign, `+` prefix, leading zero, non-digit, or value above `18446744073709551615`. JSON safe-integer fields reject fractions, negative values where unsigned, and values outside `[-9007199254740991,9007199254740991]` before coercion.

Every signed interval requires `notBefore < expiresAt`. Production validity is bound to the signed boot ID and native `CLOCK_BOOTTIME`, with `notBefore <= now < expiresAt`; equality at expiry rejects. The private `AuthorityContext` reads and checks that clock during construction, at every operation, immediately before signing, and again after expensive hashing, signature, replay, or file verification before any mutation or response release. A TypeScript value, caller value, wall clock, or offline parity verdict can never authorize or extend validity.

Receiver key generation occurs only inside the sidecar. The authority stream uses `ReceiverEnrollment` with schema `chaos.aimock-receiver-enrollment/v1`, `ProcessActivation` with schema `chaos.aimock-process-activation/v1`, signed supersession evidence with schema `chaos.aimock-receiver-supersession/v1`, the recovery seal `chaos.aimock-safe-prefix-recovery-completed/v1`, and outer supersession/revocation/lifecycle facts under `chaos.aimock-authority-record/v1`. Each authority payload contains exact canonical record bytes, any already-completed prior receipt it must bind, `volumeGeneration`, and the exact current `volumeEnrollmentHeadDigest`; it never contains the position, `frameDigest`, or resulting head of the native frame that carries it. The native Store returns those current-frame values only in the post-fsync `StoreAppendReceipt` defined below. Enrollment binds campaign, scenario, universe, executable and storage generations, PVC UID, volume handle/generation, signed volume-enrollment head digest, receiver identity/incarnation, enrollment identity, key ID, SPKI/digest, challenge, sidecar executable digest, validity/revocation, and runner admission head. Activation binds that enrollment and same non-regressing volume-ledger cut to the exact host-witness observation of host PID/start, boot ID, executable digest, Pod UID/container start, Bun namespace/container identity, and live freshness. Activation validity uses boot-ID-bound native `CLOCK_BOOTTIME` with signed `notBefore` and exclusive `expiresAt`: `notBefore <= CLOCK_BOOTTIME < expiresAt` under the same boot ID. Wall-clock and TypeScript timestamps are non-authoritative. The sidecar rechecks UID/GID access, the exact challenge response, signed activation, boot ID, Pod UID/container start, host PID/start, executable digest, current non-regressing volume generation/head, and freshness at connect, every operation, immediately before signing, and throughout the session.

`ReceiverEnrollment` is a signed envelope, not an unsigned authority-frame claim. Its exact canonical payload is `C({schemaVersion:"chaos.aimock-receiver-enrollment/v1", campaignId, scenarioId, universe, receiverRole:"authority-sidecar", receiverId, receiverIncarnation, enrollmentId, receiverKeyId, receiverSpkiSha256, receiverPublicKeySpkiBase64, challengeBase64, sidecarExecutableSha256, hostPid, hostStart, podUid, containerStart, bootId, rootGeneration, storageGeneration, pvcUid, volumeHandle, volumeGeneration, volumeEnrollmentHeadDigest, admissionHeadDigest, hostWitnessEnrollmentDigest, campaignEnrollmentDigest, notBefore, expiresAt})`; all IDs are bounded UTF-8 identities, digests are lowercase SHA-256, the challenge is exactly 32 decoded bytes, and numeric times/generations use the declared canonical integer forms. The host-witness signature preimage is exactly `UTF8("cortexkit-chaos-receiver-enrollment/v1") || 0x00 || U32BE(len(payloadBytes)) || payloadBytes`, where `payloadBytes` is the exact canonical payload bytes. The envelope contains `signerRole:"host-witness"`, `signerKeyId`, `signerSpkiSha256`, `payloadBase64`, and `signatureBase64`; the signer key must be the currently enrolled host-witness key under the existing campaign enrollment, its SPKI must equal `signerSpkiSha256`, and the campaign/boot/Node/admission-head joins must match the runner and active marker. The sidecar verifies the Ed25519 signature, signer role/key/SPKI, campaign enrollment, challenge, public-key digest, and every payload join before accepting it. `receiverEnrollmentDigest` is `H(exact signed ReceiverEnrollment envelope bytes)`, and the authority journal stores those exact envelope bytes plus that digest; a journal frame hash is only the outer frame identity. `ProcessActivation` repeats `receiverEnrollmentDigest`, `enrollmentId`, receiver key ID/SPKI, challenge, campaign, boot ID, Pod UID/container start, host PID/start, executable digest, `pvcUid`, `volumeHandle`, `volumeGeneration`, `volumeEnrollmentHeadDigest`, and freshness, so activation cannot be joined to a different enrollment, key, or volume-ledger cut.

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
| `ClientDeathAttested` | `chaos.aimock-client-death-attested/v1` | 1 MiB; each envelope/proof/freshness byte field at most 192 KiB | No command nonce, ordinal, P0, or control acceptance. Under `receiver.lock`, verify the complete closed outer wire identity, its exact death-envelope/proof/freshness bytes and digests, every cross-join, current authority, exact prior receipt, attempt receipts, and event idempotency, then apply the exact reducer death fact. |
| `ClientReplacementEligibility` | `chaos.aimock-client-replacement-eligibility/v1` | 1 MiB; each embedded death envelope/proof/freshness field at most 192 KiB | C12 attempt 2 only. Under `receiver.lock`, verify the host-witness signature and complete attempt-1 death, replacement-process, Arm T0, provider, prior-state, freshness, admission, campaign, and receiver chain. It is not a control command and reserves no nonce or ordinal. |

`ClientDeathAttested` is an `additionalProperties:false` outer object with this complete required field set: `schemaVersion:"chaos.aimock-client-death-attested/v1"`, `eventId`, `campaignId`, `scenarioId`, `universe`, positive `episode`, `actionId`, `expectedPriorState`, complete `expectedPriorStoreReceipt`, `attempt`, positive `clientHostPid`, canonical positive decimal-u64 `clientHostStart`, `receiverEnrollmentDigest`, `processActivationDigest`, `admissionHeadDigest`, `deathEnvelopeBytesBase64`, `deathEnvelopeSha256`, `aimockDeathProofBytesBase64`, `aimockDeathProofSha256`, `freshnessLeaseEnvelopeBytesBase64`, and `freshnessLeaseEnvelopeSha256`. Every field is required. The three `*BytesBase64` fields contain the exact received bytes with canonical base64; their digest fields recompute over those decoded bytes, with the two `*EnvelopeSha256` fields hashing the exact signed envelope bytes. `expectedPriorStoreReceipt` is the complete already-observed receipt, never a receipt for the outer object's own append.

The outer object, signed death envelope, proof payload, prior receipt, and freshness-envelope bytes cross-join every repeated value exactly; no parser may normalize, reconstruct, or substitute a semantically equivalent value. This includes every repeated campaign/scenario/universe, event, episode, action, attempt, expected prior state/receipt identity, client host PID/start, receiver enrollment, process activation, admission head, and envelope digest. The signed death envelope is independently signed host-witness evidence: it carries the repeated observation joins but does not contain the proof bytes or proof digest, so the proof's required `deathEnvelopeSha256` is an acyclic exact-byte binding rather than a hash fixed point.

The `AimockDeathProof` artifact is an `additionalProperties:false` object containing exactly `proofPayload` and `proofDigest`. Its `additionalProperties:false` `proofPayload` binds `actionId`, positive `episode`, exact `expectedPriorStoreReceipt` and `expectedPriorState`, `proofId`, `enrollmentId`, `witnessRef`, `outcome:"conclusive-death"`, `boundClientRef`, stable `clientBindingId`, `handlerRef`, `clientRef`, `processRef`, `clientIncarnationRef`, `handlerIncarnationRef`, `lockedProviderIdentityDigest`, `attempt`, `handlerEnteredReceipt`, `currentAttemptReceipt`, positive `clientHostPid`, canonical positive decimal-u64 `clientHostStart`, `receiverEnrollmentDigest`, `processActivationDigest`, `admissionHeadDigest`, `deathEnvelopeSha256`, and `freshnessLeaseEnvelopeSha256`. `proofDigest` equals `H(UTF8("cortexkit-chaos-aimock-death-proof/v1") || 0x00 || U32BE(len(C(proofPayload))) || C(proofPayload))`; the outer object's exact proof bytes and digest must equal this artifact byte-for-byte and digest-for-digest.

The attempt fields are a closed state-dependent union. Attempt `0` is legal only at `Armed` before any handler; `handlerRef`, `processRef`, `handlerIncarnationRef`, `lockedProviderIdentityDigest`, `handlerEnteredReceipt`, and `currentAttemptReceipt` are null, while `clientRef = boundClientRef`, `clientIncarnationRef` identifies that enrolled bound client, and its positive `clientHostPid` and canonical positive `clientHostStart` are required. Attempts `1` and `2` require every handler/client/process reference, both incarnation references, locked provider identity digest, `handlerEnteredReceipt`, and `currentAttemptReceipt` to be exact and non-null; `processRef` must identify the exact observed client process with the same positive host PID/start joined by the death envelope, activation, and proof. Any nullability, state, receipt, identity, host-process, or ordinal mismatch is a schema failure, not reducer discretion.

An exact death duplicate with the same complete outer object, event, prior receipt, envelope, proof, and freshness bytes is a no-op; any field, byte, digest, or prior-receipt difference conflicts. The pure reducer accepts only `ClientDeathObserved{proof:AimockDeathProof}` after native verification. For ordinary C03/C06/C10, a conclusive pre-delivery proof closes the exact attempt if present and terminalizes `Abandoned{ClientLostBeforeDelivery}`. For C12, an exact attempt-1 proof closes only attempt 1 and preserves `Held` or `ReleaseAuthorized`; death after `DeliveryStarted` terminalizes `DeliveryAmbiguous{ClientLostAfterDeliveryStarted}`. The event never reserves a command nonce or ordinal and cannot invoke P0/T1/T2/T3.

The C12 attempt-2 artifact is an `additionalProperties:false` signed `chaos.aimock-client-replacement-eligibility/v1` payload. It binds the new enrolled client ref, process ref/PID/start identity, client incarnation ref, stable client binding ID, and enrollment digest; the exact closed attempt-1 death envelope, `AimockDeathProof` bytes/digest, and death-frame receipt; the exact prior `Held` or `ReleaseAuthorized` payload and Store receipt (`BeginDelivery` requires `ReleaseAuthorized`); the original accepted Arm T0 canonical bytes digest and its fsync publication receipt; all four response-script identity fields; the locked provider identity digest; `attempt:2`; and exact episode, action, campaign, receiver enrollment/incarnation, freshness lease, admission head, executor term, and phase-admission joins. The host witness signs `UTF8("cortexkit-chaos-aimock-client-replacement-eligibility/v1") || 0x00 || U32BE(len(C(payload))) || C(payload)` after directly observing the new process identity. Under `receiver.lock`, the sidecar verifies the full chain, current receipt, and reopened Arm T0 bytes before emitting the typed `ClientReplacementEligible` reducer fact. This artifact is not a control command, performs no release or delivery by itself, and reserves no nonce or ordinal.

| Operation | Request / response schemas | Max request / response / body | Preconditions and durable effects | Response |
| --- | --- | --- | --- | --- |
| `Inspect` | `chaos.aimock-inspect-request/v1` / `chaos.aimock-inspect-response/v1` | 64 KiB / 256 KiB / 0 | Read-only current state, authority, activation, and freshness inspection; no mutation. | Bounded inspection for the authenticated receiver/campaign only. |
| `LookupDuplicate` | `chaos.aimock-lookup-duplicate/v1` / `chaos.aimock-lookup-duplicate-response/v1` | 128 KiB / 1 MiB / 0 | Call-time activation/freshness and exact nonce/ordinal/request joins; no mutation. | Exact stored `resultBytesBase64` bytes, `resultSha256`/status, and exact v3 attestation, copied without parsing, reserialization, or resigning. |
| `AcceptControlCommand` | `chaos.aimock-accept-control-command/v1` / `chaos.aimock-accept-control-command-response/v1` | 16 MiB / 16 MiB / 1 MiB | Arm/Release/Abort signed raw components; validates authority, freshness, prior state, then executes P0 through T3 below. Command frames have the 16 MiB cap to carry the reviewed 1 MiB request body and 10 MiB command bundle plus bounded canonical/base64 overhead. | Exact stored `resultBytesBase64` bytes and v3 attestation, exact persisted preparation-abandonment result bytes, or durable rejection. |
| `ProviderIngress` | `chaos.aimock-provider-ingress/v1` / `chaos.aimock-provider-ingress-response/v1` | 6 MiB / 6 MiB / 4 MiB | Bounded request metadata/body; sidecar spools ingress and applies matching, `HandlerEntered`, and `Held` facts under the lock. | Exact admitted script identity or bounded rejection/hold result. |
| `BeginDelivery` | `chaos.aimock-begin-delivery/v1` / `chaos.aimock-begin-delivery-response/v1` | 6 MiB / 6 MiB / 4 MiB | Requires the exact Held/ReleaseAuthorized/replacement cut; sidecar appends and fsyncs `DeliveryStarted` before returning approved script bytes. | Approved exact script bytes only after the delivery watermark. |
| `CompleteDelivery` | `chaos.aimock-complete-delivery/v1` / `chaos.aimock-complete-delivery-response/v1` | 256 KiB / 64 KiB / 0 | Listener reports exact response digest/status plus independent received-byte evidence digest from the client-side Broca WAL/observer; the observation is non-authoritative but must join the approved script and `DeliveryStarted` watermark before the sidecar appends the legal terminal fact. | Exact terminal result or durable ambiguity/rejection. |
| `CloseClient` | `chaos.aimock-close-client/v1` / `chaos.aimock-close-client-response/v1` | 64 KiB / 64 KiB / 0 | Closes this connection only; no state mutation and never an abort. | Close acknowledgement. |

The accepted Arm T0 command bundle is the sole source of response-script bytes. `ArmT0PublicationReceipt` is an opaque native content receipt created only after write-all to the content-addressed temporary file, file fsync, exact same-descriptor reread, stable file identity/length/mode/link metadata, atomic no-replace publication, parent-directory fsync, safe-descriptor reopen, and exact byte equality; it binds file identity, parent-directory identity, canonical byte length, `commandBundleSha256`, and completion of both fsync cuts. The Store retains the exact canonical T0 bytes and this completed receipt, and the accepted Arm T1 payload binds the complete prior receipt without embedding the receipt into the T0 file itself. Normatively, `armCommandBundleSha256 = H(exact canonical chaos.aimock-command-bundle/v3 bytes of the episode's accepted ArmLatch T0 bundle)`. Its immutable descriptor is required and exact: `responseScriptSha256` is `H(raw response-script bytes)`, `responseScriptByteLength` is the decoded byte count as canonical decimal u64, `responseStatus` is the integer HTTP status in `100..599`, and `responseContentType` is the canonical ASCII media type (lowercase type/subtype, bounded parameters, no obs-fold or duplicate parameter). At `ArmLatch`, under `receiver.lock`, the sidecar opens `command-bundles/sha256/<commandBundleSha256>.json` relative to a preopened fixed directory with `openat2` resolution constraints and `O_NOFOLLOW`, requires the file identity to equal `ArmT0PublicationReceipt`, rereads exact canonical bytes, recomputes their digest and descriptor, and requires `commandBundleSha256 = armCommandBundleSha256` before T1. The pointer is computed by the sidecar and is absent from caller-controlled request fields.

Under `receiver.lock`, at every ReleaseLatch, AbortLatch, provider ingress, delivery operation, replay, evidence read, C12 replacement, and exact-duplicate lookup, the sidecar loads the prior `Armed` pointer and `ArmT0PublicationReceipt`, reopens that exact immutable T0 through the preopened safe directory descriptor with identity and metadata equality, and recomputes `armCommandBundleSha256` and all four response identity fields from its exact bytes and requires equality with every persisted copy before any transition, return, or proof. A missing, mutable, noncanonical, symlinked, wrong-digest, or descriptor-drifted bundle is corruption and closes admission. No later command, caller, duplicate, or replacement may supply, introduce, or modify the pointer or script identity.

`BeginDelivery` accepts only episode/attempt and connection binding fields. It has no caller script, script digest, byte length, status, or content-type field. Under `receiver.lock`, the sidecar follows the prior `Armed` pointer and publication receipt, safely reopens the immutable T0 arm bundle through the preopened directory descriptor, verifies exact file identity/metadata, and recomputes its canonical digest and descriptor, appends and fsyncs `DeliveryStarted` with the exact arm pointer and descriptor only after all persisted copies agree, and only then returns those bytes. `CompleteDelivery` cannot override identity: it reports observed status/digest and independent Broca received-byte evidence, and the sidecar accepts a terminal only when those observations join the persisted descriptor and watermark. C12 replacement uses the same arm bundle and descriptor; a same-nonce duplicate returns the stored identity/result without a new delivery, while a different script/digest is rejected before transition.

`AcceptControlCommand` with signed `AbortLatch` follows the same P0-T3 contract into `AbortAuthorized`. While delivery has not started, under `receiver.lock` the sidecar reopens and verifies the prior Armed T0 bundle, then appends and fsyncs exactly one terminal `Aborted` episode frame with the required embedded `completeAuthorizedAbortProof`; only after that single terminal fsync may it close a live handler and later append `EpisodeBoundary` before T4 response release. A stale abort after `DeliveryStarted` is rejected or yields the existing ambiguous disposition. `CloseClient`, runner shutdown, process shutdown, or an unterminalized `AbortAuthorized` can never authorize or imply successful abort completion; recovery of the latter uses `Abandoned{CrashRecoveredBeforeAbortTerminal}`.

Every mutating operation is composite and reducer-constrained. There is no generic `ApplyEvent`, `Sign`, `Hash`, or `Append`; Bun cannot ask the sidecar to perform a cryptographic primitive or arbitrary journal mutation. The sidecar withholds any signed or approved script until `DeliveryStarted` is durable. A compromised Bun can still write arbitrary network bytes through its HTTP listener; this split listener cannot physically prevent those bytes. Such bytes lack the sidecar receipt, approved-script digest, terminal joins, and exact evidence required for campaign promotion and therefore fail evidence/campaign admission. The listener must also return independent client-side received-byte evidence, such as a Broca WAL/observer digest, joined to the sidecar's `DeliveryStarted` record, approved script digest, exact response digest/status, and reported completion. `CompleteDelivery` alone is a non-authoritative observation and can never prove delivery or promotion. If physical prevention becomes a threat requirement, the HTTP listener must move into Rust.

The production wire is a clean v3 cutover. The current strict v2 command and receiver-attestation schemas do not contain the four new authority digests or the response-script/T1 joins, so v2 is not extended in place. The exact accepted-command schemas are `chaos.aimock-command-record/v3` and `chaos.aimock-receiver-attestation/v3`; no production parser, fixture, journal reader, or configuration accepts a v2 command or receiver-attestation document after native cutover. The local C03 vocabulary is a separate local schema and may retain legacy names only inside its isolated local binary.

##### 5.5.3.1 v3 canonical bytes, digests, and signatures

`C(x)` means RFC 8785 JSON Canonicalization Scheme over an object with no duplicate keys, no BOM, no insignificant whitespace, only finite JSON numbers within the declared safe-integer bounds, and UTF-8 output. A parser rejects a noncanonical encoding rather than normalizing it. `H(b)` means lowercase hexadecimal SHA-256 of the exact bytes `b`. Base64 is RFC 4648 standard alphabet with required padding and no whitespace; a digest of a base64 field is over the decoded bytes unless the field explicitly says `*EnvelopeSha256`, in which case it is over the exact signed envelope bytes. Every schema-declared decimal u64 field is a canonical ASCII decimal string.

The exact digest meanings are fixed: `actionIdentitySha256 = H(C(action-identity payload))`; `actionEnvelopeSha256 = H(exact signed action envelope bytes)`; `controlRequestSha256 = H(C(exact v3 control request))`; `witnessEnvelopeSha256 = H(exact signed host-witness envelope bytes)`; `freshnessLeaseEnvelopeSha256 = H(exact signed freshness-lease envelope bytes)`; `commandBundleSha256 = H(exact C(chaos.aimock-command-bundle/v3) bytes)`; `armCommandBundleSha256 = H(exact canonical chaos.aimock-command-bundle/v3 bytes of the episode's accepted ArmLatch T0 bundle)` and equals `commandBundleSha256` for ArmLatch; `receiverEnrollmentDigest = H(exact signed ReceiverEnrollment envelope bytes)`; `processActivationDigest = H(exact signed ProcessActivation bytes)`; `signingFreshnessLeaseDigest = H(exact signed lease bytes used at the signing cut)`; and `signingAdmissionHeadDigest = H(exact signed admission-head bytes used at the signing cut)`. These are independent values even when two source objects happen to contain the same semantic fields.

Exact duplicate results are persisted, not reconstructed. In each `CommandPrepared`, `CommandCommitted`, and `AttestationStored` wrapper, `resultBytesBase64` is required, bounded to 1 MiB decoded bytes, and contains the exact canonical response/result bytes that the operation would return; `resultSha256 = H(decoded resultBytesBase64)`, and `resultStatus` is copied alongside it. The sidecar verifies the digest before each wrapper append, copies the exact base64 bytes through T2/T3, and returns the decoded bytes without parsing, reserializing, or rebuilding them. The inner command record and signed receiver attestation carry only `resultStatus` and `resultSha256`; raw result bytes are forbidden there and their digest points to the wrapper's exact bytes.

The command-record bytes are exactly `C(commandRecordWithoutSignature)`. Its digest is `commandRecordSha256 = H(commandRecordBytes)`. The command record contains no `commandRecordSha256`, `receiverAttestationSha256`, an actual T1 receipt, T2 receipt, T3 receipt, signature, wall-clock timestamp, response-script bytes, `resultBytesBase64`, raw result bytes, private key, or caller-selected path. Thus computing its digest has no self-reference. The v3 receiver-attestation signature preimage is exactly:

```text
UTF8("cortexkit-chaos-receiver-attestation/v3") || 0x00 ||
U32BE(len(signingKeyId)) || UTF8(signingKeyId) ||
U32BE(len(commandRecordSha256)) || ASCII(commandRecordSha256) ||
U32BE(len(attestationPayloadBytes)) || attestationPayloadBytes
```

`attestationPayloadBytes` is `C(receiverAttestationPayload)` with the signature fields excluded; it contains only the unbranded prospective T1 receipt preview, never an actual T1 receipt. The v3 document carries `signingKeyId` and the Ed25519 `signatureBase64`; it carries no digest of itself. The signed action/control/witness/freshness envelopes use their own versioned domain-separated preimages and are hashed as received; the sidecar never signs a caller-provided digest. The native Store frame is acyclic and deterministic. Let `P` be the exact canonical payload bytes supplied before append, `J = UTF8(journalId)`, `S = U64BE(sequence)`, and `D` be the 32 decoded bytes of `previousHeadDigest` (all zero only for an explicit genesis head). Compute `payloadSha256 = H(P)` and `headDigest = H(UTF8("cortexkit-chaos-native-store-head/v3") || 0x00 || U32BE(len(J)) || J || S || D || U64BE(len(P)) || P)`. The complete frame object is exactly `C({version:"chaos.native-store-frame/v3",journalId,sequence:<canonical-decimal-u64>,previousHeadDigest,payloadBase64:<RFC4648(P)>,payloadSha256,headDigest})`; the exact framed bytes are that canonical object followed by the single byte `0x0a`. `sequence` is the prior sequence plus one and is strictly positive; only the typed empty-journal genesis position uses sequence and offsets zero with the all-zero previous head. No append-time wall clock, random value, file identity, offset, receipt, or other nondeterministic field exists in this envelope. For fixed `P`, `journalId`, `sequence`, and `previousHeadDigest`, the encoder is pure and returns byte-identical output; `receiver.lock` fixes those inputs and the prospective offsets. The in-frame `headDigest` is only this precomputable chain checksum and is not a persistence receipt. `frameDigest = H(exact framed bytes including 0x0a)` is outside the frame.

The opaque native `StoreAppendReceipt` exists only after write-all, file `fsync`, exact range reread from the same descriptor, byte equality, and stable pre/post-reread `fstat` metadata. Its complete fields are `journalId`, `fileIdentity` (exact device and inode), `sequence`, `startOffset`, `endOffset`, `framedLength`, `previousHeadDigest`, `payloadSha256`, `frameDigest`, and `headDigest`; offsets and lengths are canonical u64 values and end is exclusive. It is never serialized into the frame or payload it identifies. Replay reads exact framed bytes from an already verified stable descriptor, validates canonical base64/payload/digests/chain/offsets, and deterministically reconstructs the same receipt. Under `receiver.lock`, the same encoder can preview exact prospective framed bytes and predicted receipt fields from the current stable descriptor and journal head, but that preview is unbranded and is not evidence of persistence. Bun and TypeScript never encode production frames; offline parity recomputes bytes and receipts without authority.

##### 5.5.3.2 Required v3 command record

`chaos.aimock-command-record/v3` is an object with `additionalProperties: false`. Its complete required field set is:

```text
schemaVersion = "chaos.aimock-command-record/v3"
commandBundleSha256, armCommandBundleSha256, armT0PublicationReceipt
responseScriptSha256, responseScriptByteLength, responseStatus, responseContentType
campaignId, scenarioId, universe, phaseAdmissionSha256
actionId, actionIdentitySha256, actionEnvelopeSha256, controlRequestSha256
providerRequestIdentitySha256 (sha256 or null)
witnessEnvelopeSha256, freshnessLeaseEnvelopeSha256
receiverEnrollmentDigest, processActivationDigest
signingFreshnessLeaseDigest, signingAdmissionHeadDigest
executorTerm, leaseAcquisitionId, leaseAcquisitionTokenSha256
witnessValidityEpoch, rootGeneration, storageGeneration (u64 or null)
preparationId
nonce, operation, episode, prospectiveAcceptedOrdinal
priorJournal, prospectiveCommittedT1
resultingState, resultStatus, resultSha256, terminalCause (enum or null)
```

`nonce` is 32 decoded bytes represented as 64 lowercase hex characters; `operation` is exactly `ArmLatch`, `ReleaseLatch`, or `AbortLatch`; `episode` and `prospectiveAcceptedOrdinal` are positive safe integers; `resultStatus` is exactly `Accepted` for a newly committed T1; and `resultSha256` hashes the exact decoded `resultBytesBase64` bytes persisted by the wrappers. Rejected and duplicate requests return their persisted result or audit fact and never instantiate a command record. `priorJournal` is the complete already-observed receipt for the prior `aimock-episodes.v3.jsonl` frame plus its episode state. `prospectiveCommittedT1` is the unbranded preview value produced under `receiver.lock` by the native encoder; it has the same journal/file-identity, sequence, decimal start/end offsets, framed length, previous-head, payload, frame, and resulting-head digest fields as a receipt but is not a `StoreAppendReceipt` and proves no append. T1 must physically realize it byte-for-byte before the preview can be treated as fulfilled. `terminalCause` is null except for a command whose resulting state is terminal and uses the closed cause enum in section 5.5.1. No field is optional; nullable fields must be present as JSON `null`.

##### 5.5.3.3 `CommandApplied/v3` T1 frame

`CommandApplied/v3` is the T1 episode payload, with `additionalProperties: false`. Its payload bytes are exactly `C(payload)` and the native encoder deterministically frames them as specified above; the post-fsync `StoreAppendReceipt` is external and is not a field in this payload. It is independently fixed before P0 and contains exactly: `kind:"CommandApplied"`, `schemaVersion:"chaos.aimock-command-applied/v3"`, `campaignId`, `scenarioId`, `universe`, `phaseAdmissionSha256`, `actionId`, `commandBundleSha256`, `armCommandBundleSha256`, complete prior `armT0PublicationReceipt`, `actionIdentitySha256`, `actionEnvelopeSha256`, `controlRequestSha256`, `providerRequestIdentitySha256` (sha256 or null), `witnessEnvelopeSha256`, `freshnessLeaseEnvelopeSha256`, `receiverEnrollmentDigest`, `processActivationDigest`, `signingFreshnessLeaseDigest`, `signingAdmissionHeadDigest`, `preparationId`, `nonce`, `operation`, `episode`, `prospectiveAcceptedOrdinal`, `priorJournal`, all four immutable response identity fields, `resultingState`, and `reducerFact`. `preparationId` is generated by the sidecar as exactly 32 random bytes before P0, represented as 64 lowercase hex characters, and is unique for the receiver incarnation. Every digest in this T1 payload hashes an independently received artifact whose canonical bytes exclude P0 receipts, prepared artifact hashes, and actual T1 receipts.

`reducerFact` is the closed canonical fact for the selected `ArmLatch`, `ReleaseLatch`, or `AbortLatch` transition and contains no journal coordinates or derived artifact digests. T1 explicitly forbids `commandRecordBase64`, `commandRecordSha256`, `receiverAttestationBase64`, `receiverAttestationSha256`, a P0 receipt, `prospectiveCommittedT1`, an actual T1 receipt, `sequence`, `startOffset`, `endOffset`, `framedLength`, `payloadSha256`, `frameDigest`, `headDigest`, or any T2/T3 receipt, any field whose hash or signature preimage includes a prospective/actual T1 position, raw result bytes, a private key, or a caller path. T1 therefore contains no P0 bytes or prepared hashes and cannot participate in a hash fixed-point. P0 predicts the T1 physical position and frame digest from these independently fixed bytes, stores that prediction in `CommandPrepared`, and then appends the exact T1 bytes.

##### 5.5.3.4 Required v3 receiver attestation

`chaos.aimock-receiver-attestation/v3` is also `additionalProperties: false`. Its complete required field set is every command-record field above, with `schemaVersion` set to the attestation constant instead of the command-record constant, copied byte-for-byte, plus these additional fields:

```text
receiverId, receiverIncarnation, receiverRole
receiverKeyId, receiverSpkiSha256
commandRecordSha256
signingKeyId, signatureBase64
```

The attestation adds no command choice or script bytes. It copies `preparationId` from the command record and its inherited `prospectiveCommittedT1` is the only T1 preview it carries; T2 and T3 later establish and cross-join the actual T1 receipt. `H(commandRecordBytes)` must equal `commandRecordSha256`. `receiverRole` is exactly `authority-sidecar`; `receiverKeyId` and `receiverSpkiSha256` are the enrolled sidecar key identity; `signingKeyId` must equal `receiverKeyId`; and `signatureBase64` is the only signature field. The attestation forbids command-record bytes, response-script bytes, `resultBytesBase64`, raw result bytes, an actual T1 receipt, a T2/T3 receipt, private material, caller paths, wall-clock freshness, and any field not listed above.

##### 5.5.3.5 v3 wrappers and cross-joins

The four command wrappers and rejected-command audit record are closed payloads, not frame-plus-receipt objects. Each has only its listed payload fields; `journalId`, `fileIdentity`, `sequence`, `startOffset`, `endOffset`, `framedLength`, `previousHeadDigest`, `payloadSha256`, `frameDigest`, and `headDigest` for the wrapper's own append exist only in the external native `StoreAppendReceipt` and replay index. In the table, `all response-script identity fields` expands exactly to `responseScriptSha256`, `responseScriptByteLength`, `responseStatus`, and `responseContentType`; `all four authority digests` expands exactly to `receiverEnrollmentDigest`, `processActivationDigest`, `signingFreshnessLeaseDigest`, and `signingAdmissionHeadDigest`; and `exact authenticated control bytes/digest` expands exactly to the raw canonical bytes plus digest pairs for `actionIdentity`, `actionEnvelope`, `controlRequest`, `witnessEnvelope`, and `freshnessLeaseEnvelope`. The table's `result status/digest` is exactly `resultStatus` plus `resultSha256`. No shorthand denotes an unlisted or optional field. `preparationId` is an independent preparation identity and is computed without the P0 receipt or any component of it. Their complete payload fields are:

| Wrapper | Required schema and fields | Forbidden or non-authoritative fields |
| --- | --- | --- |
| `CommandPrepared` | `schemaVersion=chaos.aimock-command-prepared/v1`; `preparationId`; exact authenticated control bytes/digest; `commandBundleSha256`; `armCommandBundleSha256`; complete prior `armT0PublicationReceipt`; all response-script identity fields; `priorJournal`; `prospectiveCommittedT1`; `commandRecordBase64`; `commandRecordSha256`; `receiverAttestationBase64`; `receiverAttestationSha256`; all four authority digests; nonce; prospective accepted ordinal; episode; operation; `resultBytesBase64`; `resultSha256`; `resultStatus` | accepted state, accepted ordinal reservation, actual T1 receipt, T2/T3 receipts, effect, a second result encoding, acknowledgement, its own `StoreAppendReceipt`, or any current P0 frame base/position/digest field |
| `CommandPreparationAbandoned` | `schemaVersion=chaos.aimock-command-preparation-abandoned/v1`; `preparationId`; `commandBundleSha256`; `commandRecordSha256`; `receiverAttestationSha256`; `priorJournal`; `prospectiveCommittedT1`; authenticated `nonce`; exact `acceptControlCommandRequestBytesBase64`; `acceptControlCommandRequestSha256 = H(decoded exact request bytes)`; exact `abandonmentResultBytesBase64`; `abandonmentResultSha256 = H(decoded exact abandonment result bytes)`; `abandonmentResultStatus:"PreparationAbandoned"`; episode; operation; abandonment reason from the closed enum; observed current receiver enrollment/activation/freshness/head digests | its own `StoreAppendReceipt` or current frame base/position/digest field; accepted ordinal; resulting episode transition; actual T1; T2/T3; signature reissue; successful response bytes; or effect |
| `CommandRejected` | `schemaVersion=chaos.aimock-command-rejected/v3`; authenticated `nonce`; exact `acceptControlCommandRequestBytesBase64` and digest or immutable rejected-bundle bytes and digest; exact rejection result bytes/digest/status; prior episode receipt/state; operation; episode; observed receiver enrollment/activation/freshness/admission digests | its own `StoreAppendReceipt` or current frame base/position/digest field; accepted ordinal; resulting transition; P0/T1/T2/T3; signature reissue; or effect |
| `CommandCommitted` | `schemaVersion=chaos.aimock-command-committed/v3`; `preparationId`; complete actual `preparationReceipt`; `commandBundleSha256`; `armCommandBundleSha256`; complete prior `armT0PublicationReceipt`; all response-script identity fields; `priorJournal`; `prospectiveCommittedT1`; complete actual `committedT1Receipt`; exact `commandRecordBase64` and `commandRecordSha256`; exact `receiverAttestationBase64` and `receiverAttestationSha256`; all four authority digests; nonce; accepted ordinal; episode; operation; `resultBytesBase64`; `resultSha256`; `resultStatus` | its own `StoreAppendReceipt` or current T2 frame base/position/digest field; a new command record; a new signature; script bytes; a second result encoding; T3 receipt; or a field differing from P0/T1 |
| `AttestationStored` | `schemaVersion=chaos.aimock-attestation-stored/v3`; `preparationId`; complete actual `preparationReceipt`; `commandBundleSha256`; `armCommandBundleSha256`; complete prior `armT0PublicationReceipt`; all response-script identity fields; complete actual `committedT1Receipt`; complete actual `commandCommittedT2Receipt`; exact `commandRecordSha256`; exact `receiverAttestationBase64` and `receiverAttestationSha256`; all four authority digests; nonce; accepted ordinal; episode; operation; `resultBytesBase64`; `resultSha256`; `resultStatus` | its own `StoreAppendReceipt` or current T3 frame base/position/digest field; script bytes; caller script/digest; a second result encoding; a new signature; a different T1/T2 join; or any authority decision |

P0 writes `CommandPrepared` only after parsing and independently verifying all authenticated bytes. It contains the prospective T1 receipt preview and exact canonical record/attestation bytes but by itself reserves no accepted ordinal, nonce, state, or effect. The P0 content does not contain a `preparationReceipt` or any copy of its own receipt; only the post-fsync native append output establishes that receipt after the frame is written. T1 is the only acceptance frame: its `CommandApplied/v3` payload contains only the independently fixed fields listed above, and its exact bytes must equal the P0-predicted T1 bytes. T1 contains neither prepared artifact nor P0 reference. T2 and T3 carry the complete actual `preparationReceipt` returned after P0 and the complete actual `committedT1Receipt`; T3 additionally carries the complete actual `commandCommittedT2Receipt`. They copy those post-fsync values exactly, and no one serializes its own current receipt. Neither the P0 receipt nor any prepared artifact hash is present in T1. `CommandPrepared` has no self-receipt or T1/T2/T3 self-reference, the command record has no P0/T2/T3 reference, the attestation signature has no T2/T3 reference, and no payload or wrapper hashes or serializes its own receipt. A mismatch in any byte, digest, position, authority digest, nonce, ordinal, response identity, or result is corruption and refuses admission. If recovery cannot legally complete T1, the fsynced `CommandPreparationAbandoned` remains non-accepting but conflict-reserves its authenticated nonce against its exact stored request bytes: the same nonce plus identical bytes returns the exact persisted `abandonmentResultBytesBase64` without reconstruction, the same nonce plus different bytes conflicts, and retry requires a newly signed fresh nonce.

All accepted-control mutations use one receiver-locked sequence with no interleaving:

| Cut | Required durable fact |
| --- | --- |
| T0 | Publish the exact canonical v3 command bundle at the fixed content-addressed name through the preopened safe directory descriptor; write all, fsync, same-descriptor reread, verify stable metadata and exact bytes, atomically publish no-replace, fsync the parent entry, safely reopen, and retain the exact bytes plus `ArmT0PublicationReceipt`. T0 is not acceptance and reserves no accepted nonce/ordinal/state. |
| P0 / Prepare | Validate the signed action/control/witness/freshness inputs, marker joins, exact prior state, and arm-script descriptor; use the native encoder under `receiver.lock` to preview exact prospective T1 framed bytes and all predicted receipt fields; construct the exact v3 command record, v3 receiver attestation, and bounded exact `resultBytesBase64`/`resultSha256`/`resultStatus`. Append and fsync `CommandPrepared` in `aimock-commands.v3.jsonl`. Its payload binds only the prospective T1 preview; its actual P0 receipt is the external append output, returns no response, performs no effect, and is consumed only by T2. |
| T1 | Append and fsync the exact independently fixed `CommandApplied/v3` payload through the same native encoder in `aimock-episodes.v3.jsonl`; require its actual post-fsync receipt and framed bytes to equal the P0 preview in every field. T1 contains no command-record/attestation bytes, P0/prepared hash, or own receipt. This is the first accepted ordinal/state mutation; its actual receipt is consumed only by T2. |
| T2 | Append and fsync `CommandCommitted` with schema `chaos.aimock-command-committed/v3`, copying `resultBytesBase64`, `resultSha256`, and `resultStatus` exactly and cross-joining the actual P0 and T1 receipts, exact T1 bytes, exact v3 command record/attestation bytes, every authority digest, and every response-script identity field. T2 contains no own receipt; its actual post-fsync receipt is consumed only by T3. |
| T3 | Re-verify P0, T1, T2, v3 command record, v3 attestation, enrollment, activation, freshness, head, immutable arm bundle, and `H(decoded resultBytesBase64) = resultSha256`; append and fsync `AttestationStored` with schema `chaos.aimock-attestation-stored/v3` by copying the actual T2 receipt, exact prepared result bytes, and all cross-joins. T3 contains no own receipt; its actual post-fsync receipt is consumed only by duplicate, evidence, and readiness indexes. |
| T4 | Release `receiver.lock`, then return the already stored exact `resultBytesBase64` bytes and exact v3 attestation without parsing or reserialization. |

The receipt-consumption graph is closed: the prospective T1 preview is payload data in P0; the actual P0 and actual T1 receipts appear first in T2; the actual T2 receipt appears first in T3; and the actual T3 receipt appears only in replay-built duplicate, evidence, and readiness indexes. `CommandRejected` and `CommandPreparationAbandoned` payloads likewise contain no receipt for their own current frame: their external post-fsync append outputs populate the rejection/abandonment indexes during replay. Operational episode payloads, authority lifecycle payloads, recovery plan/intent/completion/inventory payloads, and the recovery seal follow the same rule. A recovery seal may bind completed prior receipts; only a subsequent readiness payload may bind the seal's post-fsync receipt.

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
| `ClientDeathAttested`, `AimockDeathProof`, and `chaos.aimock-client-replacement-eligibility/v1` | exact closed outer death identity; mutation of every required outer field, exact bytes, digest, and cross-join; attempt-0 positive bound-client host PID/start with null handler/process/attempt receipts; exact non-null attempt-1/2 process identities and receipts; host-witness signature and new-process observation; exact attempt-1 death and Arm T0 receipt/script/provider bindings; Held-or-ReleaseAuthorized rule; and no command nonce/ordinal reservation |
| `chaos.aimock-command-record/v3` | exact field-set/forbidden-field validation, RFC 8785 byte equality, all digest recomputation, prospective T1 binding, `preparationId`, no self-reference, response-script identity joins, and mutation of every authority digest |
| `chaos.aimock-receiver-attestation/v3` | exact copied command fields, prospective T1 binding, `commandRecordSha256` recomputation, Ed25519 preimage/domain test without an actual-T1 hash, signing-key/SPKI join, T2/T3 actual=prospective cross-join, no T2/T3 self-reference, and mutation of every authority digest |
| `CommandPrepared/v1` and `CommandPreparationAbandoned/v1` | P0 itself reserves nothing; exact prepared bytes, no own receipt field, and no actual T1 receipt; durable abandonment preserves the authenticated nonce, exact request bytes/digest, and exact abandonment result bytes/digest as unaccepted-but-conflict-reserved, returns those persisted result bytes only for same bytes, conflicts on different bytes, requires a newly signed fresh nonce to retry, and never gains an accepted ordinal/state/effect |
| `CommandApplied/v3` | independently-fixed T1 field set, `preparationId` uniqueness, absence of prepared artifacts/P0/actual-T1 hashes, and exact P0-predicted bytes/receipt |
| `CommandCommitted/v3` and `AttestationStored/v3` | exact P0/T1/T2/T3 byte/prior-receipt cross-joins and closed receipt-consumption order, exact `resultBytesBase64`/`resultSha256`/status copies, response-script identity, copied v3 attestation, and no reserialization/resigning |
| v2 production inputs | canonical-looking and correctly signed v2 bundles/records/wrappers from the generated negative corpus are rejected before Store mutation, journal mutation, key generation, or socket bind; no v2 fixture is linked or shipped in the production runtime |
| local C03 legacy inputs | accepted only by the local-posix-c03-only binary/schema and never deserialized, linked, configured, or promoted by production |
| `chaos.aimock-volume-enrollment-head/v1` plus `chaos.aimock-no-prior-enrollment/v1` | exact runner signature/sequence/prior digest, marker/admission/provisioning/PVC/generation/head joins, post-enrollment `everEnrolled:true` acknowledgment, and wipe/rollback/snapshot no-re-genesis negatives |
| `chaos.aimock-store-replay-head-receipt/v1` plus `chaos.aimock-store-replay-head-attestation/v1` | exact sidecar and independent host-witness signatures, lock/PVC/mount/generation/enrollment/head/root joins, crash replacement replay order, and proof that runner receives bytes only and never opens, reads, replays, repairs, or writes Store |
| `chaos.aimock-receiver-supersession/v1` | exact old enrollment/activation/revocation/head, Bun/sidecar death, lock release, new challenge/campaign/volume joins; new-sidecar-only append after lock and full replay; genesis omission |
| `chaos.aimock-recovery-plan/v1` | exact pre-recovery heads/roots, full ordered intent list, closed repair-kind/target/disposition unions, unique IDs, externally returned observed receipt, and rejection of any `planDigest`, own receipt, omitted/extra/reordered repair, or self-reference |
| `chaos.aimock-repair-intent/v1` plus `chaos.aimock-repair-completion/v1` | exact complete plan/repair/intent receipts, precondition and operation-parameter joins, intent fsync before effect, completion only after every required fsync, exact Applied/NoOp union, and rejection of duplicate/unplanned/out-of-order artifacts |
| `chaos.aimock-recovery-inventory/v1` | exactly one record per closed category, canonical item sort, count/bytes/vector digest, source-prefix heads, observed audit receipt, no own/later-inventory inclusion, and final audit receipt only after all four records |
| `chaos.aimock-safe-prefix-recovery-completed/v1` | exact closed field set, prior authority receipt, final episodes/commands/audit receipts, observed plan identity, canonical ordered completion vector digest/count, four complete inventory receipts, authority prerequisites, summaries, zero pending repairs, no self-receipt, and subsequent-readiness receipt binding |
| v3 death/replacement/terminal/handler/boundary payloads | exact closed `ClientDeathAttested` outer bytes/digests/cross-joins and `AimockDeathProof` attempt union; signed C12 replacement-eligibility chain; one proof-bearing `Aborted` append; crash-before-terminal abandonment; all-handler closure/death proofs; terminal-before-close; and exactly one post-closure `EpisodeBoundary`; no separate authorized-abort completion schema and no pure-reducer `CompleteAuthorizedAbortFact` |

The normative fixture corpus is generated by the production Rust encoder and journal against real files and open descriptors. It writes through the production append path, performs write-all and `fsync`, rereads from the exact descriptor, closes and reopens for replay, and exports the exact payload bytes, exact framed bytes, and reconstructed `StoreAppendReceipt`s. Fabricated `position()`, `journalBase()`, hand-authored offsets, or synthetic frame/head digests are forbidden. The corpus executes real P0/T1/T2/T3 appends and crashes at every cut; mutates every receipt field; mutates every `ClientDeathAttested` outer field, byte field, digest, and repeated cross-join; isolates caller-supplied-key parity from private `AuthorityContext` methods; uses distinct accepted Arm, Release, and Abort bundles; runs the complete C12 attempt-0/attempt-1 death/replacement-attempt-2 sequence; proves abort crash semantics; exercises every cap, numeric, and native-clock boundary; and presents correctly signed v2 and unknown dispatch values before any key, Store, or socket side effect. TypeScript/Rust offline parity vectors remain useful but are non-authoritative and can never be the only trust-root test.

A P0 crash before T1 is handled before any new admission. Replay completes the exact T1 only when the same receiver incarnation and process activation remain live, strict freshness remains valid, and the exact prior receipt/state and immutable arm bundle still match. Otherwise it appends `CommandPreparationAbandoned`, preserves the authenticated nonce plus exact `AcceptControlCommand` request bytes/digest and exact abandonment result bytes/digest as non-authorizing evidence, and leaves ordinal, state, and effects unaccepted. The abandonment conflict-reserves that nonce: same nonce/same bytes returns the exact persisted abandonment result bytes without reconstruction, same nonce/different bytes conflicts, and retry requires a newly signed fresh nonce. An old prepared signature can never authorize a different T1; a new incarnation never signs or uses old preparation. A T1 without its exact prior `CommandPrepared` is corruption. A valid P0 makes T1 repairable to T2/T3 with no signing. Accepted duplicates are based only on exact T1/T2/T3 v3 records and return the copied `resultBytesBase64` plus exact attestation; preparation or abandonment is not a successful duplicate and abandonment never creates an accepted nonce.

An authenticated rejected command never creates T1. Under `receiver.lock`, the sidecar appends and fsyncs an exact `CommandRejected` audit record with schema `chaos.aimock-command-rejected/v3` in `aimock-audit.v3.jsonl`, binding the authenticated raw bytes or immutable rejected bundle. It burns that nonce, changes no episode position, advances no accepted ordinal, and performs no effect. An exact duplicate returns the persisted rejection result bytes and attestation exactly as stored; different bytes conflict. Malformed or unauthenticated input reserves nothing.

The acyclic command chain is authority enrollment/activation/freshness -> independently fixed T1 inputs -> P0 `CommandPrepared` holding exact v3 command record/attestation that bind the prospective T1 receipt preview -> exact T1 `CommandApplied/v3` append -> T2 observed P0/T1 joins -> T3 exact copy; a recovery abandonment terminates at a separate exact-request nonce reservation and cannot re-enter this acceptance chain. T1 never references P0, prepared hashes, or its own prospective/actual receipt. P0, T1, T2, and T3 contain no command or internal-fact interleaving. Replay and evidence cross-join authority-journal receipts, the actual P0/T1/T2/T3 receipts, exact `resultBytesBase64`/`resultSha256`/status bytes, ingress, immutable arm bundle, delivery, and terminal facts before admission.

#### 5.5.4 Structural local and production separation

The C03 bare-process spike uses a separate loopback-only entry point, API type, binary, record format, path layout, and configuration schema, permanently tagged `local-posix-c03-only`. The planned names are `LocalPosixC03Control`, `chaos-aimock-c03-local`, and `chaos-aimock-c03-local.config/v1`. Local C03 shares only a pure authority-neutral reducer and an unconditional fsync primitive. It has no production command bundles, campaign keys, receiver attestations, native authority sidecar, or receipt-promotion path. The shipped TypeScript `DurableJournal` is not the native Store frame authority unless it is replaced with this exact deterministic v3 encoder and all authority-boundary constraints; its current format injects append-time `at` and returns physical receipts only after fsync, so neither its frames nor caller-fabricated positions are production evidence.

The production API types do not union with, deserialize, convert from, or expose the local direct type. The production binary does not link the local server implementation, and its configuration schema cannot reference or instantiate it. Conversely, the local binary cannot load production campaign keys or emit a production receiver attestation. Build-symbol, binary-surface, schema-negative, configuration mutation, and receipt-type tests enforce the boundary. A scope tag is evidence of the boundary, not the boundary itself, and no local run is promotable to k3s evidence. The production sidecar and the local C03 binary therefore remain distinct trust and mutation surfaces while preserving every existing approved trust root.

#### 5.5.5 Recovery, replacement, and corruption handling

The runner owns a monotonic ledger at the fixed host-campaign-root path `/var/lib/cortexkit-chaos/campaigns/<campaign>/volume-enrollment-heads.jsonl`, outside every PVC. Each exact runner-signed `chaos.aimock-volume-enrollment-head/v1` payload has `additionalProperties:false` and requires `campaignId`, `pvcUid`, `volumeHandle`, monotonic `volumeGeneration`, `everEnrolled`, complete highest `authorityHead` and Store-head vector, `provisioningRecordDigest`, `activeMarkerDigest`, `admissionHeadDigest`, monotonic `sequence`, and `priorDigest`. The Store-head vector covers episodes, commands, audit, immutable bundles, ingress bodies, handler closures, and episode boundaries. The signature uses `UTF8("cortexkit-chaos-volume-enrollment-head/v1") || 0x00 || U32BE(len(payloadBytes)) || payloadBytes`; the runner appends and fsyncs the exact envelope and parent directory before sending it. A head must join the current active marker and admission head, the same provisioned PVC UID plus volume handle, a generation no lower than the prior entry (any increment is exactly one and binds the new provisioning digest), the prior signed digest, and heads no lower than either the prior ledger entry or the verified sidecar replay receipt plus host-witness head attestation. The runner never opens Store; neither sidecar nor Bun can write this host ledger.

A bare local `NoPriorEnrollment` claim is never genesis authority. The exact dual-signed proof is `chaos.aimock-no-prior-enrollment/v1`. Its canonical payload is `C({schemaVersion:"chaos.aimock-no-prior-enrollment/v1", campaignId, receiverId, receiverIncarnation, pvcUid, volumeHandle, volumeGeneration, volumeEnrollmentHeadDigest, volumeEnrollmentHeadSequence, everEnrolled:false, storeRootDevice, storeRootInode, storeMountIdentity, receiverLockDevice, receiverLockInode, heldLockProof, emptyInventoryDigest, emptyDirectoryDigest, emptyJournalInventoryDigest, bootId, admissionHeadDigest, freshnessLeaseDigest, provisioningRecordDigest})`. `volumeEnrollmentHeadDigest` must hash the exact current runner-signed ledger envelope for that PVC identity; that head must say `everEnrolled:false`, match the exact current generation and provisioning digest, and contain zero authority/Store heads. `heldLockProof` records the exact successful exclusive lock acquisition; the inventory fields cover every entry and byte in the fixed Store root, authority root, journal directory, and evidence root after full replay. The host-witness and runner each sign the exact payload with domain-separated preimages `UTF8("cortexkit-chaos-no-prior-enrollment/v1") || 0x00 || U32BE(len(payloadBytes)) || payloadBytes`, using their current campaign roles. No proof is valid before the new sidecar owns `receiver.lock`, verifies both signatures and all joins through its own open FDs, and completes the exact empty replay.

Once any `ReceiverEnrollment` frame is fsynced, readiness cannot rely on the earlier `everEnrolled:false` head. While still holding `receiver.lock`, the currently host-witness-enrolled sidecar replays the Store and signs an exact `additionalProperties:false` `chaos.aimock-store-replay-head-receipt/v1` payload containing `schemaVersion`, `campaignId`, `pvcUid`, `volumeHandle`, `volumeGeneration`, `volumeEnrollmentHeadDigest`, `receiverEnrollmentDigest`, the complete observed enrollment authority `StoreAppendReceipt`, held-lock proof, complete authority/episodes/commands/audit heads, immutable-bundle/ingress-body/handler-closure/episode-boundary inventory roots, and `replayCompleted:true`. Its receiver-key signature preimage is `UTF8("cortexkit-chaos-aimock-store-replay-head-receipt/v1") || 0x00 || U32BE(len(payloadBytes)) || payloadBytes`. Host-witness independently opens the host volume identity surfaces and signs an `additionalProperties:false` `chaos.aimock-store-replay-head-attestation/v1` payload containing exactly `schemaVersion`, `storeReplayHeadReceiptDigest`, `pvcUid`, `volumeHandle`, `storeMountIdentity`, `volumeGeneration`, and the same authority/Store head and inventory-root vector; its preimage is `UTF8("cortexkit-chaos-aimock-store-replay-head-attestation/v1") || 0x00 || U32BE(len(payloadBytes)) || payloadBytes`. The runner receives only those exact signed bytes, verifies both signatures and every external-ledger/marker/admission join, and never opens, reads, replays, repairs, or writes Store. It then appends and fsyncs the next external signed volume head with `everEnrolled:true` and heads at least as high as the verified receipt, and returns its exact bytes. On a crash, the replacement sidecar must first complete supersession, acquire `receiver.lock`, and fully replay old authority and Store before producing this receipt; the runner still performs no Store operation. The sidecar persists a sidecar-owned authority acknowledgment of the new volume-head digest before `ProcessActivation`, recovery completion, or readiness. A wiped PVC, a restored pre-enrollment snapshot, or any snapshot whose generation or authority/Store heads are below a current ledger entry with `everEnrolled:true` can never use `NoPriorEnrollment`, re-genesis, or lower a head: it closes admission and quarantines the volume. Every authority frame, `ReceiverEnrollment`, `ProcessActivation`, recovery seal, and evidence record binds the applicable `volumeGeneration` and exact `volumeEnrollmentHeadDigest`.

For replacement, the runner and host-witness produce exact signed `chaos.aimock-receiver-supersession/v1` bytes. Its closed payload binds campaign, `pvcUid`, `volumeHandle`, `volumeGeneration`, `volumeEnrollmentHeadDigest`, old receiver-enrollment and process-activation digests, old activation/freshness revocation and final authority/admission heads, exact old Bun and sidecar host PID/start death-proof digests, exact `receiver.lock` release proof, and the new sidecar's connection challenge. The external proofs are established before the new pre-lock handshake; the runner and host-witness sign and send the exact supersession envelope in that handshake, binding its fresh challenge, but it authorizes no Store write until the new sidecar's post-replay verification.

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
schemaVersion = "chaos.aimock-recovery-plan/v1"
planId
campaignId, pvcUid, volumeHandle, volumeGeneration, volumeEnrollmentHeadDigest
newReceiverEnrollmentDigest, newProcessActivationDigest
preRecoveryAuthorityHead, preRecoveryEpisodesHead, preRecoveryCommandsHead, preRecoveryAuditHead
preRecoveryImmutableBundleInventoryRoot, preRecoveryIngressBodyInventoryRoot
preRecoveryHandlerClosureInventoryRoot, preRecoveryEpisodeBoundaryInventoryRoot
orderedIntents
```

`planId` is a sidecar-generated 32-byte random value encoded as 64 lowercase hexadecimal characters. `orderedIntents` is the canonical full repair list; every element has exactly `repairId`, `kind`, `targetIdentity`, `expectedPriorReceipt`, `expectedHead`, `expectedBytesSha256`, and `intendedLegalDisposition`. `expectedPriorReceipt` is a complete already-observed `StoreAppendReceipt` when the repair targets a journal frame, and `expectedHead` is the exact expected pre-effect head; `expectedBytesSha256` hashes the exact expected target bytes; inapplicable expected fields remain present as JSON `null`. `repairId` is unique within the plan and the array order is execution order. The closed `kind` enum is `ReconcileOrphanTemporary`, `RetainUnreferencedT0`, `CompletePreparedT1`, `AbandonPreparedCommand`, `RepairCommandCommittedT2`, `RepairAttestationStoredT3`, `TerminalizePreDeliveryEpisode`, `TerminalizeAuthorizedAbortCrash`, `TerminalizeDeliveryAmbiguous`, `CloseHandlerAttempt`, `AppendEpisodeBoundary`, `ReconcileIngressBody`, `ReconcileIngressAuditReference`, `ReconcileRejectedNonceBurn`, `ReconcileAbandonedNonceReservation`, `ReconcileIncompleteRecoveryArtifact`, or `ReconcileAuthorityPrerequisite`. `targetIdentity` and `intendedLegalDisposition` use the kind-specific closed unions and bind every path-free journal/content identity needed to make one legal decision. The plan contains no `planDigest`, own receipt, completion, or effect field. Its external Store-observed `recoveryPlanReceipt` is the sole plan identity used by later artifacts and the seal.

`chaos.aimock-repair-intent/v1` has exactly `schemaVersion`, `planId`, complete prior `recoveryPlanReceipt`, `repairId`, `kind`, `targetIdentity`, `expectedPriorReceipt`, `expectedHead`, `expectedBytesSha256`, `intendedLegalDisposition`, and kind-specific closed `operationParameters`; it contains no receipt for its own append. Every identity, precondition, and disposition field must equal the indexed plan element; `operationParameters` is the unique kind-specific closed expansion of those planned values and grants no new target or disposition. The sidecar appends and fsyncs this audit frame before the filesystem or journal effect; a second intent for the same `(planId, repairId)` is corruption rather than a retry.

`chaos.aimock-repair-completion/v1` has exactly `schemaVersion`, `planId`, complete prior `recoveryPlanReceipt`, `repairId`, complete prior `repairIntentReceipt`, and `result`; it contains no receipt for its own append. `result` is a closed union. `Applied` requires the exact complete prior effect `resultingReceipt`, `resultingDisposition`, and canonical required-fsync receipt vector; `NoOp` requires the exact observed prior target receipt/digest/head, intended disposition, and a closed proof reason `AlreadyAtExactDisposition` or `ContentAddressedTargetAlreadyDurable`. The sidecar appends and fsyncs completion only after every journal/file/directory fsync required by the intent has succeeded. A completion without its exact intent, before an effect fsync, with a mismatched disposition, or with an unplanned repair ID is corruption.

`chaos.aimock-recovery-inventory/v1` has exactly `schemaVersion`, `planId`, complete prior `recoveryPlanReceipt`, `category`, `items`, `itemCount`, `totalByteLength`, `itemVectorDigest`, and `sourceJournalPrefixHeads`; it contains no receipt for its own append. `category` is exactly `ImmutableBundles`, `IngressBodies`, `HandlerClosures`, or `EpisodeBoundaries`, with one record of each category. `items` is the complete canonical vector sorted by exact item-identity bytes; each closed item contains identity, byte length, content/frame digest, source receipt if applicable, and legal disposition. Duplicate identities or an item/count/length mismatch are corruption. `sourceJournalPrefixHeads` binds every authority/episodes/commands/audit prefix used to derive that category. An inventory payload summarizes only source prefixes and items that exist before its own append; it contains no receipt for its own append and no earlier inventory may include a later inventory. Its complete externally returned `observedRecordReceipt` is a mandatory seal input, never a payload self-field. `finalAuditReceipt` is observed only after all four inventory records are durable, so no inventory includes itself and the seal remains acyclic.

For each recovery payload, let `P = C(payload)` and use `H(UTF8(domain) || 0x00 || U32BE(len(P)) || P)`, where `domain` is respectively `cortexkit-chaos-aimock-recovery-plan/v1`, `cortexkit-chaos-aimock-repair-intent/v1`, `cortexkit-chaos-aimock-repair-completion/v1`, or `cortexkit-chaos-aimock-recovery-inventory/v1`; this payload digest is recomputed for evidence but is not a self-field. Journal `frameDigest` and head chaining remain exactly section 5.5.3.1. `itemVectorDigest = H(UTF8("cortexkit-chaos-aimock-recovery-inventory-items/v1") || 0x00 || U32BE(len(C(items))) || C(items))`. The seal's ordered completion vector consists, in plan order, of exact `{repairId, repairIntentReceipt, repairCompletionReceipt, resultingDisposition}` objects; its digest is `H(UTF8("cortexkit-chaos-aimock-repair-completion-vector/v1") || 0x00 || U32BE(len(C(vector))) || C(vector))`.

`chaos.aimock-safe-prefix-recovery-completed/v1` is the sole recovery-completion seal. The new sidecar owns it and appends it to `aimock-authority.v1.jsonl` under `receiver.lock` only after the complete recovery audit sequence. Its closed required field set is:

```text
schemaVersion = "chaos.aimock-safe-prefix-recovery-completed/v1"
campaignId, pvcUid, volumeHandle, volumeGeneration, volumeEnrollmentHeadDigest
oldReceiverEnrollmentDigest, oldProcessActivationDigest (nullable only at genesis)
newReceiverEnrollmentDigest, newProcessActivationDigest
priorAuthorityReceipt
finalEpisodesReceipt, finalCommandsReceipt, finalAuditReceipt
recoveryPlanReceipt
orderedRepairCompletionVectorDigest, orderedRepairCompletionCount
immutableBundlesInventoryReceipt
ingressBodiesInventoryReceipt
handlerClosuresInventoryReceipt
episodeBoundariesInventoryReceipt
authorityPrerequisiteVector
terminalSummary, handlerSummary, episodeBoundarySummary
pendingRepairCount = 0, noPendingRepairs = true
```

`priorAuthorityReceipt` is the complete prior authority `StoreAppendReceipt` immediately before the seal's own append. `finalEpisodesReceipt`, `finalCommandsReceipt`, and `finalAuditReceipt` require journal IDs `aimock-episodes.v3.jsonl`, `aimock-commands.v3.jsonl`, and `aimock-audit.v3.jsonl`, respectively; `finalAuditReceipt` is the Store-observed receipt after every plan, intent, completion, and inventory frame. Each final journal vector is a complete already-observed prior `StoreAppendReceipt`, containing journal ID, file identity, sequence, canonical decimal start/end offsets, framed length, previous-head, payload, frame, and resulting-head digests. `recoveryPlanReceipt` must completely identify the one plan frame. The ordered completion count must equal the plan intent count and its digest must recompute from every exact intent/completion receipt in plan order. Each complete inventory receipt must identify the sole matching category record and its source-prefix/item-vector digest must verify. `authorityPrerequisiteVector` contains complete prior receipts for the applicable signed volume-head acknowledgment, no-prior proof or `ReceiverSuperseded`, old revocation/death/lock-release evidence, new enrollment, activation, current freshness/admission head, and every repaired authority prerequisite. The summaries enumerate every episode terminal/cause, every handler attempt and closure/death proof, and every `EpisodeBoundary`. The seal contains no field for its own receipt or resulting authority head; only a subsequent lifecycle-readiness frame may reference the Store-observed seal receipt.

The subsequent `chaos.aimock-authority-readiness/v1` payload has `additionalProperties:false` and contains exactly `schemaVersion`, campaign/PVC/volume identity and generation, current receiver enrollment and process-activation digests, current freshness/admission/volume-head digests, complete prior `recoverySealReceipt`, and `ready:true`. It contains no receipt or resulting head for its own append. Under `receiver.lock`, the sidecar replays and compares every field to live `AuthorityContext`, appends/fsyncs readiness through the native encoder, obtains its external receipt, and only then may bind `authority.sock`; mismatch or expiry leaves both listeners closed.

Before constructing the plan, recovery derives the complete canonical intent list from replayed bytes. It then executes exactly the plan/intent/effect/completion/inventory order above and recomputes all final vectors before the seal. The exhaustive work is:

- Reconcile every orphan temporary name by validating its bytes and intended content-addressed destination, atomically retaining or quarantining it, and fsyncing the file and parent directory. Every unreferenced immutable T0 bundle is retained byte-for-byte with an exact `UnreferencedT0Retained` disposition; recovery never deletes or silently adopts it.
- Classify every T0/P0/P0-abandoned/T1/T2/T3 prefix. P0 may complete the exact T1 only under the same live incarnation/activation/freshness and exact prior cut; otherwise recovery writes the nonce-reserving exact-request `CommandPreparationAbandoned`. A durable abandonment remains unaccepted and is replayed with same-bytes return/different-bytes conflict. T1 repairs exact T2/T3, T2 repairs exact T3, and T3 is copied unchanged; no repair signs, reserializes, changes an effect, or invents acceptance.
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
| recovery seal prior authority receipt, final episodes/commands/audit receipts, plan identity, ordered completion vector digest/count, inventory receipt, prerequisite, terminal/handler/boundary summary, or pending-repair flag | refuse readiness and both listeners |
| recovery seal carrying its own receipt or any component of that receipt, final audit receipt before all recovery audit records, readiness omitting the observed seal receipt, or a seal before a repair/closure/boundary/fsync completes | reject as cyclic, premature, or incomplete |
| mutated/missing Armed bundle, symlink, caller-supplied arm pointer, or response identity drift at Arm/Release/Abort/provider/delivery/replay/evidence/C12/duplicate | corruption; no transition, return, or readiness |
| `Aborted` without the complete embedded proof, with a wrong `AbortAuthorized` prior receipt/handler, or preceded by a separate abort-completion frame | reject the terminal and refuse readiness |
| abandoned preparation same nonce/different bytes, same bytes with rebuilt abandonment, or retry using the abandoned nonce | conflict or exact stored abandonment only; no accepted ordinal/state/effect |
| missing/duplicate/premature `EpisodeBoundary`, unresolved handler, orphan temp, ingress/audit mismatch, missing rejection burn, or partial repair | omit recovery seal and keep admission closed |

For every negative, the harness proves the exact allowed prefix, zero unauthorized authority/Store/audit bytes, no `AuthorityReady`, no `authority.sock` or public listener, and retained corruption evidence. It also covers both stream sockets, framing/ancillary-data cases, hostile peers, runner loss, every crash row above, restart revocation/quiescence, exact result bytes, and arbitrary Bun network writes that remain non-authoritative without sidecar receipt/script/terminal joins.

## 6. Container image and binary provenance

The authenticated external campaign runner is the intended provenance and admission trust root. The in-cluster controller cannot choose or attest the image, manifests, paths, probes, source/build claims, or campaign admission. The design adds no Sigstore or OIDC dependency and claims no independent attestation of the runner: runner admission signatures delegate its decision to RBAC-less receivers. Ordered supporting trust is reviewed policy/recipe and protected workflow; authenticated GitHub API run/artifact identity and exact-archive digest; release builder until immutable OCI digest emission; the authenticated runner and runner-owned host state; registry content addressing; authenticated SSH/local root host control and containerd socket; enrolled host-witness; and runner-provisioned executor key and campaign CA. Campaign YAML, local manifests, mutable refs, Pod status, image-local attestations, agents, and controller are untrusted provenance inputs.

The runtime image contains only measured artifacts, runtime libraries, pinned model assets, the chaos harness, `/opt/cortexkit/source-lock.json`, and `/opt/cortexkit/artifacts.json`. It does not contain source checkouts or any claim about its own final digest. Build credentials use exact-checkout credentials or BuildKit secrets and never enter an image layer. Until CRI conformance proves OCI index and platform resolution, release and admission permit only one `linux/amd64` manifest, never a multi-platform index.

### 6.1 Acyclic artifact chain

Below the authenticated GitHub run/artifact root, the baked/release/runtime chain has seven typed artifacts with distinct producers and authority:

1. `chaos/runtime-image.v1.yaml` is reviewed repository policy and is never generated. It names the harness repository but does not contain the commit that contains itself. It fixes the exact release-workflow path and reviewed workflow-blob SHA-256; dependency repositories at full Git SHAs; source, output, runtime, host-witness, and fixed archive-member paths; probe argv/timeouts; build recipe/profile/target/toolchains; pinned base image and AFT asset; host-witness bundle hash; three fixed chaos-aimock per-container Localhost seccomp basenames with reviewed x86_64/aarch64 staged-byte hashes; model digests; exact allowlisted values variants and hashes; and exact pause-image repository, `linux/amd64` manifest/config digests with tags/indexes forbidden.
2. `/opt/cortexkit/source-lock.json` is generated from measured clean checkouts and baked into the image. The protected workflow checks out the harness at `github.sha`, verifies the actual harness HEAD/tree, and records those measured values plus `runtimeImagePolicySha256`; the policy never recursively predicts that commit. The lock also records every dependency HEAD/tree for `subconscious`, `commons`, `broca`, `magic-context`, `synapse`, and `subc-federation`, the exact AFT tag commit plus asset ID, URL, and hash, model origins and hashes, recipe hash, and measured toolchain versions.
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

A deterministic AFT threshold variant reproduces the shipped daemon mechanism with one ordered, same-incarnation causal chain. The evidence template predeclares symbolic AFT-incarnation and spawn-nonce slots, which bind once to the observed PID/start time and nonce. The checker requires `failure_threshold` consecutive transport-probe misses for that exact process, then public `Unresponsive`, then the shipped structured `health-triggered module restart` record naming the same module/incarnation, followed by exact old-PID death and one replacement. It rejects any crash/waitpid respawn, agent signal, reported `Failing`/`Degraded` state, PID change before threshold, or missing causal restart record. No restart may occur before the threshold. If AFT later advertises and proves an insulated runner, it moves to the no-false-kill target set and another production module must serve as the non-insulated control.

A delivered `degraded` report under `on_degraded: report` must not restart the module. No content assertion is made against a free provider during saturation.

### 10.3 Crash loops

C03 is an indexed repeated action. Before every `SIGKILL`, chaos-aimock arms a unique 1-based episode through the production signed path, the identical stable send reaches a durable `Held` provider request, and the same Broca actor reports `session.status=Active` with synced WAL start. Those target-local records plus absent run/provider completion cross `DUR`. The section 8.2 process cut then stops the exact target, subc-core publisher, and workload driver, revalidates `Held`/Active/no-completion from final authoritative offsets, and persists `InjectionGuardProven`. The agent sends the fatal signal only after that commit; enrolled host-witness proves exact death. That proof, never socket close alone, authorizes chaos-aimock to fsync `Abandoned{ClientLostBeforeDelivery}` before closing the handler. The agent then resumes the surviving publishers, settles the operation, waits for a replacement PID to reach `Running`, and opens the next separately armed episode. It repeats until the configured budget is exhausted.

Activation proof includes every subaction ID, target PID/start time, agent signal transcript, replacement PID, and observed automatic respawn. The public terminal state must be `Failed`, not an infinite sequence. Public `Failed` plus the causal agent transcript is the escalation oracle; the shipped crash-budget path emits no structured exhaustion event, so this row does not require one and no checker depends on the internal, non-public exit report.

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

The public supervisor response does not expose `last_exit`. Activation therefore requires an agent-signed ptrace transcript bound to action ID, PID/start time, and executable hash, recording attach, register/syscall setup, `PTRACE_O_TRACEEXIT`, and zero exit-event status, plus the public transition to `Stopped`; host-witness independently proves the exact PID/starttime dead. The daemon must remain alive, and `ck module restart` must return the module to `Running`. A command-channel-closed error is the direct regression failure. Failure to perform and causally attest the ptrace primitive fails preflight; it is never substituted with a signal.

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

After coverage, every fork, vfork, clone, exec, exit, and signal-delivery stop is journaled. Newly created TIDs remain stopped until the agent verifies their identity/options. Non-target children and signals are passed through immediately and unchanged; only a matching Broca replacement is held at `PTRACE_EVENT_EXEC` before module code runs. The agent fsyncs `HeldAtExec` before acknowledging it, so a Tokio supervisor future spawning from any traced worker TID cannot hide a PID epoch. The controller arms the next chaos-aimock episode, then continues that exact PID/start-time/executable-hash generation. On controller restart the still-live agent returns the journaled held event by action ID; agent restart, tracer loss, uncovered TID, or unclassified event fails the scenario rather than continuing an unobserved generation.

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

Before checker compilation, the controller verifies exact campaign and phase admission. Post-baseline scenarios also require their serving epoch; C01 instead predeclares a genesis-epoch slot that binds after its low-limit container is measured and before grant authorization. Authenticated GitHub/release evidence, host-witness enrollment plus `runtime-image-attestations.jsonl`/`runtime-artifact-reports.jsonl`, and executor public-key binding establish the admitted container epoch and its fixed executable set. Later PID/starttime/exe/spawn observations are evidence within that epoch, not per-process admission. Controller-selected paths/probes, Pod status, image-local claims, and agent hints cannot establish provenance. Every control request and evidence binding carries campaign/release/policy, CA/admission-signer SPKI, phase admission, current admission head/root/storage generation, witness validity, and executor-key digests. Missing, expired, revoked, replaced, stale, or mismatched state blocks the machine before a fault can arm.

Before baseline, or before C01's `BootInjectionRequested`, scenario compilation persists and fsyncs immutable `expected-evidence.json`. It contains deterministic action/subaction IDs, an authoritative-source registry, and symbolic witness slots. Each slot declares its checker and assertion IDs, exact nonzero witness cardinality, record kinds, resolver predicate, source interval, and required/forbidden predicate. Future values such as replacement PID/start time, pod/CRI UID, fencing generation, or probe sequence are symbols, never guessed physical identities. An asynchronous predicate occupies one exact witness slot whose witness may reference a complete variable-length record sequence; exact cardinality applies to required witness objects, not to every background record in that source.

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
- native-journal conformance through the production Rust encoder on real files/descriptors: exact domain-separated deterministic v3 frame bytes with no `at` or receipt self-field; write-all/fsync/same-descriptor-reread/metadata-stability receipt creation; replay reconstruction; prospective T1 preview equality; actual P0/T1 receipts consumed only by T2, T2 only by T3, and T3 only by indexes; external receipts for rejected/abandoned/recovery frames; real crash cuts and receipt mutation; no fabricated `position()`/`journalBase()` data;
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
- Immutable source candidate `f75f6f3` is unintegrated and invalid against this corrected v3 native-journal, receipt, authority, death/replacement, abort, cap, clock, dispatch, corpus, and topology contract. It cannot be used for source cutover or listener admission.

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

1. The approved full-suite contracts remain closed. Sections 5.5.1 through 5.5.5 define the chaos-aimock terminal, topology, authority, storage, protocol, transaction, recovery, and separation contracts. The named versioned schemas are normative design contracts; their source schema files remain future implementation artifacts. No chaos-aimock production implementation, production schema change, or cloud credential request precedes the validation gates below; unrelated approved contracts are not weakened or reopened. Source candidate `f75f6f3` remains invalid and no source cutover proceeds until the corrected targeted Store/authority/death/abort/cap/dispatch/topology corpus receives `SUBCONSCIOUS` approval.
2. Implement reviewed policy with workflow blob digest, full-SHA dependencies, allowlisted values, deterministic archive schema, fixed runtime/pause/host/product paths, nonrecursive source joins, and negative fixtures.
3. Implement attempt-one approved-environment release and API verification of repo/workflow blob/event/ref/approval/artifact, exact archive hashing, ambiguity-free extraction, member mutation tests, cache validation, and local-authority rejection.
4. Implement SSH-inventory/machine/boot/Node identity enrollment, CA/SPKI campaign binding, host-witness root/storage generations, atomic revocation and old-worker quiescence cuts, direct control-plane freshness streams plus host-witness target-pod ingress, phase admissions, closed role/profile/class network compiler with namespace-wide ingress/egress default-deny and forbidden-complement probes, detached GC/final manifest, crash-resume, and quarantine.
5. Implement no-network probes; credentialless host-attested executor epoch followed by single-use credential-unseal lease, held receive, in-memory bound-token/key unseal, and passing `EAD`; explicit executor readiness and controller term; phase-exact calibration before enablement; final root/freshness leases and mandatory single-use ptrace exec-stop release after Consumed; inherited process evidence; and independent action-bound storage generation.
6. Implement executor/receiver head/freshness checks, campaign-global `EAD`, and the sole grant CAS for genesis/calibration/serving/replacement, including C01 `FEN(genesis)`, before controller/checkers and split specimen/campaign evidence.
7. Implement production chaos-aimock in four ordered stages: first the exact k3s two-container topology with `shareProcessNamespace:false`, distinct Linux PID namespaces, pinned hostPath/emptyDir mounts, exact UIDs/GIDs with `supplementalGroups: []`, `supplementalGroupsPolicy: Strict`, `enableServiceLinks:false`, exact node name/UID/architecture binding, three per-container Localhost seccomp basenames with authenticated architecture-specific staged/runtime digests, an init image config with empty `Env`, manifest-forbidden init `env`/`envFrom`, exact `argc == 1`, untrusted OCI environment clearing without reads before mutation, init pre-mutation `no_new_privs`+TSYNC confinement, and dropped application capabilities, inherited-FD gate, challenge-bound ProcessActivation handshake, ancillary-data rejection, runner/host-witness binding, and process-isolation scaffolding with no Store mutation; then the native Store and complete v3 schema family, runner-owned rollback-safe volume-enrollment ledger, new-sidecar-only supersession order, P0 preparation-before-commit, exact abandonment nonce reservations, immutable Armed-pointer response delivery, exhaustive replay/repair and acyclic recovery seal, and receiver signing atomically; then the native cutover that clean-deletes/rejects production v2 parsers and fixtures, removes production TypeScript Store writer/recovery/resign/repair code from the runtime build, and leaves only protocol client/pure types with the Store PVC mounted only in the sidecar; finally enable the Bun listener/provider client against the sidecar with no coexistence path. Production and conformance seccomp profiles are separate, with permissive syscalls used only for the positive-control isolation proof. The native frame/P0/T1/T2/T3/receipt, authority-boundary, death/C12, abort, cap/numeric/clock, strict-dispatch, real-corpus, and topology changes require targeted `SUBCONSCIOUS` approval before source cutover or listener admission. No production authority claim is allowed before topology, exact-byte recovery, per-operation activation/freshness, compromise, restart-quiescence, external mismatch negatives, and adversarial conformance.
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
    - Native journal and transactions/nonces: the exact deterministic domain-separated `chaos.native-store-frame/v3` has no append-time clock/nondeterminism or own receipt; `frameDigest` is over exact framed bytes including newline and remains external. Opaque `StoreAppendReceipt` exists only after write-all+fsync+same-descriptor exact reread+stable metadata and replay reconstructs it. T0, P0, P0-abandoned, T1, T2, T3, acknowledgment, and duplicate cuts prove native preview equality; actual P0 and T1 receipts are consumed only by T2, T2 only by T3, and T3 only by indexes; rejected/abandoned current receipts are external. P0 itself reserves no nonce; durable abandonment stores authenticated nonce plus exact request bytes/digest, returns the exact abandonment for same bytes, conflicts on different bytes, and requires a newly signed fresh nonce to retry.
    - Arm pointer: the exact accepted ArmLatch T0 canonical bytes and completed `ArmT0PublicationReceipt` are stored; `armCommandBundleSha256` is their hash and equals `commandBundleSha256` at Arm. Under lock, Release, Abort, C12, duplicate, provider, delivery, replay, and evidence paths reopen through the preopened safe directory descriptor, verify receipt file identity/metadata, and recompute digest, byte length, status, and content type. No caller Arm digest/pointer is accepted; every mutation/symlink/missing/receipt-drift case fails before transition or return.
    - Abort/episode closure source and API: the pure reducer exports no `CompleteAuthorizedAbortFact`; death, EOF, generic handler/client closure, or sidecar shutdown after `AbortAuthorized` cannot produce `Aborted`. Sidecar death before terminal becomes only `Abandoned{CrashRecoveredBeforeAbortTerminal}`; client death/closure uses its honest `Abandoned` cause. Only one complete proof-bearing `Aborted` payload append+fsync yields `Aborted`, then closes the handler. Every terminal precedes live-handler close, every attempt receives exact closure/death proof, and one `EpisodeBoundary` follows all closures.
    - Death and C12 replacement: mutation tests cover every closed `ClientDeathAttested` outer field, including schema/event/campaign/scenario/universe, positive episode, action, expected prior state and complete Store receipt, attempt, positive client host PID/canonical start, receiver enrollment, process activation, admission head, and exact death-envelope/proof/freshness bytes plus digests; they prove all repeated values cross-join exactly. `AimockDeathProof` tests cover proof ID/digest, enrollment, witness, conclusive outcome, bound/stable client identity, handler/client/process refs, both incarnation refs, locked provider identity, client host PID/start, receiver enrollment, process activation, admission head, death/freshness envelope digests, and the closed attempt-0 versus attempt-1/2 union: attempt 0 retains positive bound-client host PID/start while handler/process/attempt receipts are null, while attempts 1/2 require exact non-null process identity and receipts. The full C12 attempt sequence requires exact attempt-1 death and signed `chaos.aimock-client-replacement-eligibility/v1` binding the new process/incarnation/binding, prior Held or ReleaseAuthorized receipt, accepted Arm T0 receipt/digest and four response fields, provider, episode/action/campaign/receiver/freshness/admission, and `attempt:2`; only ReleaseAuthorized permits delivery, and the artifact reserves no nonce/ordinal.
    - Recovery: orphan temp, unreferenced T0, P0/P0-abandoned/T1/T2/T3, Armed/Held/ReleaseAuthorized, AbortAuthorized, DeliveryStarted, handler/boundary, audit recovery-plan/intent/effect/completion/inventory, seal, and readiness crash windows. All four closed recovery schemas are sidecar-appended+fsynced in `aimock-audit.v3.jsonl` under lock; the plan uses its complete externally returned receipt rather than a self-digest, every recovery payload excludes its own receipt, intents precede effects, completions follow all fsyncs, inventories bind pre-inventory prefixes without including themselves, and the seal binds completed prior receipts, canonical completion vector, four inventory receipts, and post-inventory final audit receipt; only subsequent readiness binds the seal receipt. Corrupt, incomplete, reordered, cyclic, or partial recovery refuses both listeners.
    - Crash-table totality: tests explicitly cover one-sided ingress body/reference prefixes with planned bidirectional retain-or-quarantine reconciliation and no seal until exact; durable/incomplete `CommandRejected` burns with exact same-byte rejection replay, different-byte conflict, and no acceptance; durable/incomplete `CommandPreparationAbandoned` reservations with exact abandonment replay, different-byte conflict, and fresh-nonce retry; closure-without-boundary plus premature/duplicate boundaries with exactly one legal post-closure boundary; and seal-without-readiness plus readiness-without-exact-observed-seal-receipt, with no seal rewrite and listeners closed on mismatch.
    - Rollback/replacement: runner-signed monotonic `chaos.aimock-volume-enrollment-head/v1` outside the PVC and exact no-prior `everEnrolled:false` join. After enrollment, only the locked sidecar replays Store and signs the exact head receipt; host-witness independently attests volume/head identity; runner verifies those bytes and never opens/reads/replays/repairs/writes Store before fsyncing `everEnrolled:true`. A crash requires replacement supersession/lock/full replay first; wipe/pre-enrollment-restore/older-snapshot inputs quarantine.
    - Real corpus/evidence/corruption: fixtures append through the production Rust encoder/journal to real files/descriptors, fsync, exact-reread, close/reopen, replay, and export exact payload/framed bytes and receipts; fabricated `position()`/`journalBase()` coordinates are banned, and TS/Rust parity is never the only trust-root test. Tests execute real P0/T1/T2/T3 appends, crash at every cut, mutate each receipt, isolate caller keys, use distinct Arm/Release/Abort bundles, run full C12 attempts, abort crashes, cap/numeric/native-clock boundaries, and pre-side-effect v2/unknown dispatch rejection. Evidence retains exact signed volume/replay-head/host-attestation/supersession/enrollment/activation bytes, authority and Store receipts, every recovery audit payload and observed receipt, fsync proof, canonical completion/inventory digests, post-inventory final audit receipt, death/replacement/handler/boundary summaries, recovery seal plus subsequent readiness receipt, terminal proof, exact response/verifier bytes, and independent mismatch mutations. Bun arbitrary network writes remain non-authoritative; binary/API/configuration inspection proves no TypeScript Store writer/recovery/resign/repair path and only the sidecar Store mount.
15. Replacement conformance proves close admission -> revoke activation/freshness -> reconcile prior actions -> externally prove old Bun/sidecar death and `receiver.lock` release -> new pre-lock handshake -> new sidecar acquires lock -> new sidecar fully replays old authority and Store -> new sidecar verifies signed supersession and append+fsyncs `ReceiverSuperseded` -> new enrollment -> locked sidecar signed Store replay/head receipt -> independent host-witness head attestation -> runner byte-only verification with no Store access -> fsynced runner volume-head acknowledgment -> new activation -> recovery seal -> readiness referencing the observed seal receipt -> new listener. Genesis explicitly skips supersession. The dead old sidecar and runner perform no Store write, workers never overlap, in-process reconnect is forbidden, local C03 remains structurally separate, and no new trust root is introduced.

### 19.3 Chaos-aimock closure map

These normative checks close the chaos-aimock design without reopening or weakening unrelated approved contracts:

| Contract check | Required closure in this design |
| --- | --- |
| Four terminals and one delivery discriminator | The migration map is total into exactly `Delivered`, `Aborted`, `Abandoned`, or `DeliveryAmbiguous`, each with a legal cause. The `DeliveryStarted` append+fsync remains the single operational disposition discriminator and precedes every delivery side effect. |
| One-frame abort durability | `AbortAuthorized` is authority, not success. Successful completion is one `Aborted` terminal episode frame whose embedded `completeAuthorizedAbortProof` binds the exact prior `AbortAuthorized` receipt, signed action/control/witness/freshness digests, all authority digests, handler/attempt identity, and cause. That terminal is fsynced before handler close; no `CompleteAuthorizedAbort` frame/fact/schema exists. Death before the terminal is `Abandoned{CrashRecoveredBeforeAbortTerminal}` with death/closure proof, never false success. |
| Native deterministic journal and receipts | Exact `chaos.native-store-frame/v3` chain/domain/framing has no append-time clock, nondeterministic envelope field, or own receipt; `frameDigest` remains outside. Opaque `StoreAppendReceipt` is created only after write-all, fsync, exact same-descriptor reread, and metadata stability, is never serialized into its frame, and is reconstructed by replay. P0 previews T1 through that encoder; actual P0/T1 receipts flow only to T2, T2 only to T3, and T3 only to indexes; rejected/abandoned/recovery current receipts remain external, while readiness alone binds the prior seal receipt. |
| Production v3 term/fence authority | Production uses `chaos.signed-control-envelope/v3`, `action-identity/v3`, and `receiver-attestation/v3`, challenge-bound enrollment/activation, direct freshness, executor term/fence, exact request digest, and prior-receipt/state CAS under `receiver.lock`. Accepted nonce/ordinal comes only from T1; rejected nonce burns come from audit. |
| Authority API and strict dispatch | Production authority exists only as methods on private opaque `AuthorityContext` constructed from fixed policy/paths/marker, independently verified streamed public bytes, locked replay, signed enrollment/activation, and native clock. Supplied-key APIs are offline/parity-only `verify...AgainstSuppliedKeys -> CryptographicallyVerifiedAgainstSuppliedKeys`; Bun passes opaque bytes. One closed operation/frame-type mapping selects one exact parser; unknown/v2 fails by absence before key/Store/socket side effects, with no generic fallback, blacklist, or substring scan. |
| Durable command and abandonment layout | P0 through T4 retain the acyclic prospective-T1 design, complete exact physical receipts with the closed receipt-consumption graph, exact result bytes, and no resigning/reserialization. P0 itself reserves no nonce/ordinal/state/effect. If exact T1 cannot be recovered, `CommandPreparationAbandoned` durably stores authenticated nonce plus exact request bytes/digest as unaccepted-but-conflict-reserved: same bytes return the exact abandonment, different bytes conflict, and retry requires a newly signed fresh nonce. |
| Immutable Arm pointer | The Store retains the accepted ArmLatch T0 exact canonical bytes and completed `ArmT0PublicationReceipt`; `armCommandBundleSha256` is exactly `H` of those bytes and equals `commandBundleSha256` at Arm. The sidecar computes it, then safely reopens through a preopened descriptor, verifies receipt identity/metadata, and recomputes pointer/response identity before every Release, Abort, provider, delivery, replay, evidence, C12, or duplicate path; no caller pointer or drift is accepted. |
| Rollback-safe genesis | Runner-owned signed `chaos.aimock-volume-enrollment-head/v1` state under the fixed host campaign root is outside the PVC and monotonically binds PVC UID/handle, volume generation, `everEnrolled`, highest authority/Store heads, provisioning, marker/admission, sequence, and prior digest. No-prior requires the exact current `everEnrolled:false` head. After enrollment, the locked sidecar signs the exact Store replay/head receipt and host-witness independently attests volume/head identity; runner verifies those bytes only, never opens/reads/replays/repairs/writes Store, and then fsyncs `everEnrolled:true`. Crash replacement must supersede, lock, and fully replay first; wipe/rollback/older snapshots quarantine. |
| New-sidecar supersession ownership | Signed `chaos.aimock-receiver-supersession/v1` binds old enrollment/activation/revocation/head, Bun/sidecar death, lock release, new challenge/campaign, and volume generation. External proof precedes the new pre-lock handshake; then only the new sidecar acquires lock, fully replays, verifies the envelope, and appends/fsyncs `ReceiverSuperseded` before enrollment/activation. Genesis skips it; dead old sidecar and runner never write Store. |
| Acyclic exhaustive recovery seal | Every recovery payload excludes its own current receipt. Under `receiver.lock`, sidecar-owned `chaos.aimock-recovery-plan/v1`, `chaos.aimock-repair-intent/v1`, `chaos.aimock-repair-completion/v1`, and four `chaos.aimock-recovery-inventory/v1` records append+fsync in `aimock-audit.v3.jsonl` before the authority seal. The plan is identified only by its complete externally returned receipt; intent precedes effect; completion follows every required fsync; inventories summarize pre-inventory prefixes and never themselves. `chaos.aimock-safe-prefix-recovery-completed/v1` binds that plan identity, canonical ordered completion vector digest/count, each inventory receipt, the final audit receipt after all records, final episode/command receipts, prerequisites, summaries, and zero pending repairs; only later readiness binds the seal receipt. |
| Recovery crash-table totality | Explicit rows require bidirectional exact ingress body/reference reconciliation with retain-or-quarantine and no premature seal; exact `CommandRejected` nonce-burn replay/conflict without acceptance; exact `CommandPreparationAbandoned` reservation replay/conflict/fresh-nonce behavior; exactly one `EpisodeBoundary` only after all closure/death proofs with premature/duplicate boundaries corrupt; and no seal rewrite when readiness is absent, with readiness accepted only against the exact observed seal receipt and listeners closed otherwise. |
| Death, C12 replacement, and abort source closure | Closed `ClientDeathAttested` is an exact outer wire identity with required event/campaign/universe/episode/action/prior-state-and-receipt/attempt/client-host/receiver-enrollment/process-activation/admission-head/death-envelope/proof/freshness fields and exact byte/digest cross-joins. `AimockDeathProof` binds every action/episode/prior/proof/enrollment/witness/client/handler/process/incarnation/provider field, client host PID/start, receiver enrollment, process activation, admission head, and death/freshness digests; attempt 0 requires positive bound-client host identity with null handler/process/attempt receipts, while attempts 1/2 require non-null exact process identity and receipts. Signed `chaos.aimock-client-replacement-eligibility/v1` binds the observed new process, exact attempt-1 death, prior Held/ReleaseAuthorized receipt, accepted Arm T0 receipt/script, provider, receiver/freshness/admission, and attempt 2 without nonce/ordinal authority. The pure reducer has no `CompleteAuthorizedAbortFact`; death or generic closure cannot yield `Aborted`, and only one proof-bearing terminal fsync does so before handler close. |
| Caps, numerics, and native clock | The exhaustive inclusive cap registry has exact and `+1` TS/Rust tests with no unclassified fallback. Positive and reserved-zero rules, canonical decimal u64, safe integer, and overflow checks are exact. Every signed interval has `notBefore < expiresAt`; private native boot-ID-bound `CLOCK_BOOTTIME` checks `notBefore <= now < expiresAt` at construction, every operation, after expensive verification, and immediately before signing; expiry equality rejects. |
| Real production corpus | Production Rust appends to real files/descriptors, fsyncs, rereads, reopens, replays, and exports exact bytes/receipts for real P0/T1/T2/T3 and every crash/mutation/death/C12/abort/cap/clock/dispatch cut. Fabricated positions are banned; parity-only TS/Rust vectors cannot be the sole trust-root test. |
| Evidence and checker closure | Evidence retains exact volume/replay-head/host-attestation/supersession/enrollment/activation bytes, old/final receipts, every recovery audit payload/receipt/fsync proof, completion and item-vector digests, post-inventory audit receipt, recovery seal/readiness receipt, nonce indexes, handler closures/deaths, boundaries, terminal proofs, P0-T3 receipts and result/response bytes. `SET`, `BYT`, and `FEN` consume these joins and reject false abort, pointer drift, rollback, wrong writer/order, partial repair, or missing boundary. |
| Native authority isolation | The Rust sidecar alone owns keys and every Store mutation. Rendered topology pins `shareProcessNamespace:false`, separate PID namespaces, exact UIDs/GIDs, `supplementalGroups: []`, `supplementalGroupsPolicy: Strict`, `enableServiceLinks:false`, exact runtime-verified node name/UID/architecture, three fixed per-container Localhost basenames with authenticated architecture-specific staged/runtime digests, and an init image config with empty `Env`, manifest-forbidden `env`/`envFrom`, and `argc == 1`. Initial OCI exec is followed by init's pre-mutation environment clearing without reads, `no_new_privs`+TSYNC second filter, and CHOWN-only operation. Conformance varies unavoidable runtime-environment bytes and proves identical behavior/no environment read. Both architectures fail Bun `/proc/<sidecar-host-pid>/root`, every `/proc/<pid>/fd/*`, signal/kill, ptrace, and `process_vm_*` attempts while retaining the same-UID dumpable positive control under only the permissive conformance profile. Production has no TypeScript Store writer/recovery/resign/repair path. |
| Structural non-promotability | Local and production entry points, API types, binaries, record formats, paths, and configuration schemas are disjoint. Symbol, schema, configuration, and receipt-type mutation tests enforce the boundary; local C03 legacy records never enter production evidence. |

The closure map is satisfied only when all rows pass without a deferred authority issue. Unintegrated source candidate `f75f6f3` is invalid against these rows, and no source cutover proceeds before targeted `SUBCONSCIOUS` approval. The production receiver is v3-only at native cutover: v2 production parsers and fixtures are deleted or reject before any mutation, while local C03 legacy records remain outside the production schema and evidence path.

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
