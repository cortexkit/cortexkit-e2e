# CortexKit chaos suite design

Status: draft for SUBCONSCIOUS invariant and architecture gate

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
13. Container-epoch admission precedes every product spawn. Same-container module/worker replacements inherit that immutable epoch and receive evidence, not per-process admission; any container, mount, path, symlink, write, override, or undeclared-exec drift revokes the epoch.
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
4. `chaos-aimock`, a cluster service outside the stack pods for deterministic provider traffic and network-fault coverage. This is a planned harness extension, not the current stateless `src/aimock-*` wrappers. Its control journal has a dedicated PVC.
5. A headless service for stable stack pod discovery.
6. One state PVC and one evidence PVC per StatefulSet ordinal.
7. A controller PVC plus the runner-created host journal for executor terms, effects, fencing epochs, and post-pod-kill convergence state.
8. Separate namespaced RBAC identities and NetworkPolicy.
9. A pinned optional Chaos Mesh chart dependency for dedicated clusters. An existing cluster-wide installation can be selected instead.
10. Digest-named immutable campaign, calibration, scenario-enablement, and container-epoch admission ConfigMaps created only by the external runner. Every in-cluster service account is denied create, update, patch, and delete for those objects.

`host-witness` is deliberately not a DaemonSet or Kubernetes service account. On every owned node, the runner takes its exact binary from the authenticated release bundle, verifies the policy-declared hash, installs it at root-owned `/usr/local/libexec/cortexkit-chaos/host-witness`, and launches it through authenticated SSH or local root host control. That host-control channel and root access to the local containerd socket are trust anchors. The runner provisions a fresh per-campaign signing key and mTLS certificate and records a runner-authenticated enrollment binding campaign and release raw-byte digests, node UID and boot ID, binary hash, process PID/start time, key fingerprint, and monotonically increasing validity epoch. `host-witness` directly queries containerd, opens container rootfs files and host `/proc`/cgroups itself, hashes bytes, observes CRI identities and death, owns process/cgroup freeze cuts, and signs the raw observations. In-cluster agents may supply target hints or activation evidence but cannot sign provenance, CRI identity, death, or admission facts.

A host-witness key expires at campaign end and cannot cross a boot ID. Rotation first writes a runner-authenticated revocation for the old fingerprint and validity epoch, invalidates every admission derived from it, and blocks effects, grants, and scenarios. The runner then proves the old process dead, verifies and starts a replacement through host control with a new key/certificate and higher validity epoch, records a new enrollment, and repeats all affected container admissions. Unexplained process replacement, key drift, revocation, or loss of the SSH/local-control or containerd-socket trust anchor fails and quarantines the campaign; no in-cluster component can reenroll a witness. A node is campaign-eligible only when the runner has authenticated root host control and direct local containerd access; a managed service that cannot provide both is unsupported rather than downgraded to in-cluster witnessing.

```text
external runner -- authenticated SSH/local root control --> host-witness
external runner -- authenticated Kubernetes API ----------> immutable admissions
host-witness ---- local root opens ------------------------> containerd/rootfs/proc/cgroups
in-cluster agents -----------------------------------------> hints and activation evidence only
```

A StatefulSet is required because `stack-0` must remount the same state and evidence claims after pod replacement. Pod identity is the universe identity, while pod UID and container start time identify a particular machine epoch. A replacement stack may mount its PVC, but `stackd` may not spawn products until host-witness attests prior death and the stopped replacement root, the runner creates its exact container-epoch admission, and the effect-executor completes the release-authorized grant CAS.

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

`stackd` is test infrastructure, not a product module supervisor. It starts one daemon generation and records its PID, start time, and container epoch. In the storage profile it remains blocked while the agent prepares every faultable store inside the stack mount namespace; host-witness then measures the final mount table and root, and the runner admits that exact state. The agent's own attestation is only a hint. Any later mount change invalidates the epoch. Daemon restart scenarios kill and restart the entire `stack` container, so the runtime removes every old daemon/module process while the workload client survives. Module lifecycle inside a live admitted container remains exclusively owned by `subc-core`.

Before every daemon spawn, including first boot and stack-container restart, `stackd` obtains a generation grant from `https://effect-executor.<namespace>.svc`; it never accepts one from a controller replica. On container boot it generates one ephemeral signing key and boot nonce, writes the public key and nonce to `/run/chaos-stackd/incarnation.json` in that container's writable layer, and reuses them for every retry. The request carries campaign, universe, pod UID, container name, public key, nonce, and a projected audience-bound ServiceAccount token; `stackd` signs the request with the ephemeral key.

The effect-executor validates the token with TokenReview and persists the request. The sole normative grant graph is `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed`. In `AwaitingIncarnationAttestation`, host-witness resolves the exact CRI container, init PID/start time, cgroup, and canonical container ID, reads the nonce/public key through that container root, and signs the binding. Pod `resourceVersion` and container `startedAt` are supplemental only. The executor independently reads the exact immutable campaign and container-epoch admission objects before entering `AwaitingSpawnRelease`; controller state is insufficient.

Release authorization is a durable executor SQLite CAS requested by runner/controller policy and bound to the exact admitted container epoch, executor term, action, incarnation, and all prerequisites. Normal startup authorizes when admission, prior-death, storage, and policy predicates hold; C07 remains in `AwaitingSpawnRelease` until the squatter listener is proven. No signed grant exists before `ReleaseAuthorized`. A retry before authorization returns only the same non-deliverable pending record, so C07 retries cannot bypass the hold. The transition to `Prepared` atomically rechecks the release-authorization row, current executor acquisition and term, exact runner admission objects, exact host-witness incarnation, and prior-container death where required, then creates one signed grant. A duplicate at or after `Prepared` returns that exact stored grant only when every identity, term, admission digest, action, and prerequisite field matches; otherwise it fails closed.

Delivery records the exact grant before response. `stackd` verifies the runner-provisioned executor public-key fingerprint, its own key/nonce/pod UID, the embedded host-witness signature, and all admission fields, then fsyncs the grant digest and sends a signed consumed acknowledgement. Only after the executor durably records `Consumed` and acknowledges it may `stackd` spawn `subc-core`. An unconsumed grant is tombstoned only after host-witness proves that exact container dead. Stale, fake, mismatched, pre-authorized, phantom, or wrong-term grants fail closed.

Container-epoch admission is deliberately complete before product spawn, not a cooperative service or NetworkPolicy gate. Host-witness directly measures the stackd-only container root; `/opt` is read-only, all product executable paths are fixed below `/opt`, state/evidence mounts are `noexec`, configuration cannot override executable paths, and trusted `stackd`/`subc-core` launch only premeasured manifest entries. `stackd` does not spawn `subc-core` or any product until an immutable runner-created container-epoch admission exactly matches its CRI identity and the grant reaches `Consumed`; therefore the workload container has no product loopback endpoint before admission. Dedicated no-network probe containers may execute fixed `--version` probes, but serving stack containers do not spawn products for pre-admission measurement.

Module and worker replacements inside an unchanged admitted container inherit its container admission and may serve. Host-witness watches containerd task/mount changes and product spawn/exec observations and records `(PID, starttime, /proc/<pid>/exe hash, spawn nonce)` as evidence, not as per-PID admission. C10 still holds the replacement at exec for its checker. Any container identity change, writable or symlinked product path, executable-path override, mount-table change, or in-place exec to undeclared bytes causes a runner-authenticated epoch revocation, blocks the next control/effect/service action, and fails the campaign; it never requests per-process re-admission. The agent still targets `(PID, starttime, executable hash)` to prevent delayed actions from striking a reused PID.

### 5.3 Security profiles

Capabilities are fixed for a pod lifetime, so the chart uses separate StatefulSet profiles rather than a single over-privileged pool:

- `platform-real`: no in-pod agent and no shared PID namespace; may receive ephemeral free-provider credentials; runs PodChaos, StressChaos, and NetworkChaos.
- `process-deterministic`: enables `SYS_PTRACE`, `KILL`, and `SYS_RESOURCE` for the agent, uses chaos-aimock only, never mounts external provider credentials, and is the required pool for C07, C10, C11, and C12.
- `storage-deterministic`: runs the agent as privileged on the dedicated chaos cluster, with `SYS_ADMIN`, `MKNOD`, loop and device-mapper device access, and the profile-pinned seccomp policy. It uses chaos-aimock, disposable state, and never mounts external provider credentials. All mount operations execute after `nsenter` in the stack mount namespace, so the design does not depend on cross-container mount propagation; conformance must prove that assumption and record actual mount flags.

Profiles use the same image and scenario schema. The controller selects an eligible pool and never adds capabilities to a running pod.

### 5.4 Persistent paths

Inside the pod:

```text
/var/lib/cortexkit/                    # state PVC
/var/lib/cortexkit/evidence/           # separate evidence PVC
/var/lib/cortexkit/evidence/calibration/<campaign>/...    # disposable universe evidence
/var/lib/cortexkit/evidence/campaigns/<campaign>/<universe>/...
```

On the standing k3s host, the storage class roots persistent volumes below `~/.local/share/cortexkit/chaos/volumes/`. CI uploads evidence before cluster teardown. No required post-fault artifact lives only in a container writable layer; the ephemeral incarnation marker is signed by host-witness and persisted in the controller/evidence ledgers before a grant is prepared.

State and evidence use separate volumes. Disk-full and corruption faults can exhaust or damage the state volume without destroying the evidence needed to diagnose them.

### 5.5 Chaos-aimock control plane

The existing stateless aimock wrappers remain suitable for ordinary E2E tests, but C03, C06, C10, and C12 require a new first-party chaos service. Its authenticated control API is:

- `ArmLatch{campaign, universe, action_id, episode, request_matcher, response_script}` persists `Armed` before workload dispatch;
- matching provider arrival atomically persists an episode-level `Held` plus a handler attempt with request digest, ordinal, and receive offset before awaiting authorization;
- `ReleaseLatch{action_id, episode, witness_digest}` moves the episode from `Held` to `ReleaseAuthorized`; authorization never consumes the script or claims delivery;
- a matching live or replacement request may then persist one `DeliveryStarted` attempt, write the script once, and persist `Delivered` only after the HTTP write/flush reports success;
- any write error, process loss, or restart with durable `DeliveryStarted` but no `Delivered` atomically closes the episode as terminal `DeliveryAmbiguous`; that terminal always latches scenario failure and `SET` reconciles any target effect, while aimock never redelivers or claims which bytes arrived;
- idempotent `AbortLatch{action_id, episode, reason, witness_digest}` is legal from every nonterminal: `Armed`, `Held`, or `ReleaseAuthorized` move through `AbortAuthorized` to terminal `Aborted`, while `DeliveryStarted` moves to terminal `DeliveryAmbiguous` because delivery can no longer be disproven;
- terminal episode states are exactly `Delivered`, `Aborted`, `Abandoned`, and `DeliveryAmbiguous`; duplicate calls return the stored terminal, while digest mismatch or an illegal transition fails closed.

The request matcher uses an action-specific prompt nonce. The first matching arrival atomically locks its canonical provider-request digest; any later retry for that logical episode must match the locked digest. Handler attempts are separate from the episode state. For C03, C06, and C10, each PID generation has a separately armed episode and only one matching request may be held. After host-witness proves that PID/start-time died before release authorization, the service persists the handler attempt as `AbandonedByProcessDeath`, closes it without delivery, and fsyncs terminal episode state `Abandoned` before arming or reconciling the next episode. For C12, host-witness death proof marks only the old handler attempt `AbandonedByProcessDeath`; the episode remains nonterminal and `ReleaseAuthorized` retains the locked digest and unconsumed script. The replacement's exact-digest re-drive creates the sole `DeliveryStarted` attempt and receives that script, so no response is written toward the dead client.

Failure cleanup never closes a handler before a containment terminal is fsynced. For `Armed`, `Held`, or `ReleaseAuthorized`, the saga persists `AbortAuthorized`, closes the handler if present, then persists `Aborted`. For `DeliveryStarted`, it first persists `DeliveryAmbiguous`, then closes; `Delivered` and `Abandoned` are already terminal. The journal and response script are durable on the chaos-aimock PVC, but an open HTTP response is necessarily held by the live process. On startup, journal recovery converts every orphan `DeliveryStarted` to `DeliveryAmbiguous` before accepting traffic. Controller restart is supported because it does not disturb chaos-aimock. Chaos-aimock pod restart with any nonterminal episode is always a scenario failure; recovery makes the exact terminal observable. Conformance restarts the controller while Held, aborts from `Armed`, `Held`, and `ReleaseAuthorized`, crashes aimock before write, after `DeliveryStarted`, during write, after write success but before `Delivered`, and after `Delivered`; every window must reach exactly one containment terminal with no redelivery.

## 6. Container image and binary provenance

The authenticated external campaign runner is the provenance and admission authority. The in-cluster controller cannot choose or attest the image, manifests, paths, probes, source/build claims, or campaign admission. The design adds no Sigstore or OIDC dependency. Its ordered trust roots are reviewed harness/image policy and protected release workflow; authenticated GitHub API run/artifact identity and artifact digest; the release builder only until immutable OCI digest emission; GitHub's authenticated artifact service for exact release-bundle bytes; the authenticated external runner and runner-owned host state; registry content addressing and digest collision resistance; authenticated SSH or local root host control and the node's containerd socket; runner-installed and enrolled campaign-scoped host-witness processes; and the runner-provisioned executor generation key and campaign mTLS CA/certificates. Campaign YAML, local release-manifest files, mutable tags or default branches, Pod status image fields, image-local attestations, in-cluster agents, and the controller are untrusted provenance inputs.

The runtime image contains only measured artifacts, runtime libraries, pinned model assets, the chaos harness, `/opt/cortexkit/source-lock.json`, and `/opt/cortexkit/artifacts.json`. It does not contain source checkouts or any claim about its own final digest. Build credentials use exact-checkout credentials or BuildKit secrets and never enter an image layer. Until CRI conformance proves OCI index and platform resolution, release and admission permit only one `linux/amd64` manifest, never a multi-platform index.

### 6.1 Acyclic artifact chain

Below the authenticated GitHub run/artifact root, the baked/release/runtime chain has seven typed artifacts with distinct producers and authority:

1. `chaos/runtime-image.v1.yaml` is reviewed repository policy and is never generated. It names the harness repository but does not contain the commit that contains itself. It fixes dependency repositories at full Git SHAs; source, output, runtime, and host-witness paths; probe argv and timeouts; build recipe, profile, target, and toolchains; pinned base image; exact AFT release asset; host-witness release-bundle entry and hash; model digests; and exact pause-image repository, `linux/amd64` manifest digest, and config digest with tags and OCI indexes forbidden. Mutable refs cannot enter a release.
2. `/opt/cortexkit/source-lock.json` is generated from measured clean checkouts and baked into the image. The protected workflow checks out the harness at `github.sha`, verifies the actual harness HEAD/tree, and records those measured values plus `runtimeImagePolicySha256`; the policy never recursively predicts that commit. The lock also records every dependency HEAD/tree for `subconscious`, `commons`, `broca`, `magic-context`, `synapse`, and `subc-federation`, the exact AFT tag commit plus asset ID, URL, and hash, model origins and hashes, recipe hash, and measured toolchain versions.
3. `/opt/cortexkit/artifacts.json` is generated from staged bytes and baked into the image. It records `sourceLockSha256`, recipe hash, and platform, followed by canonically sorted discriminated entries for `source-built-binary`, `released-binary`, or `model`. All binary entries include fixed runtime path, hash, size, mode, source or release join, ELF validation, and fixed probe argv, timeout, and measured result. A source-built binary additionally includes command digest, profile, target, and compiler measured by the protected build. A released binary instead joins the exact release asset and target and does not invent source-build command, profile, or compiler fields. Models include fixed path, origin join, hash, size, and format validation and carry no fictitious build, compiler, ELF, or probe fields. The file contains no campaign ID, image digest, pause image, or post-push claim.
4. `release-manifest.json` is generated after image push and is never baked. It records `runtimeImagePolicySha256`; the final single-platform OCI manifest/config digests and repository; exact hashes of `source-lock.json` and `artifacts.json` extracted back from the image pulled by digest; exact pause-image repository, `linux/amd64` manifest/config digests and index rejection; chart package digest; capability, scenario, and workload digests; host-witness bundle path/hash; executor public-key bootstrap inputs; and producer repository, workflow path, workflow HEAD SHA, run ID, and attempt as descriptive joins. Successful conclusion, artifact ID, and artifact digest exist only in the later authenticated GitHub API evidence and are never embedded into the bundle they digest.
5. `campaign.json` is generated by the authenticated external runner. It binds campaign parameters to authenticated GitHub run/attempt/artifact identity, the exact downloaded bundle SHA-256, the exact raw-byte SHA-256 of `release-manifest.json`, derived runtime and pause `repository@sha256:<linux-amd64-manifest-digest>` references with config digests, and chart and values digests. The SHA-256 of its exact bytes is stored in `/var/lib/cortexkit-chaos/active-campaign.json` and in every control and evidence binding.
6. `runtime-image-attestations.jsonl` is produced only by enrolled host-witness processes after deployment. Each signed record binds campaign/release/policy digests, host-witness enrollment and validity epoch, node UID/boot ID, Pod UID, canonical container ID/start time, containerd target manifest and config/image ID, exact sandbox pause-image manifest/config digests, rootfs mount identity, and witness signature.
7. `runtime-artifact-reports.jsonl` is produced only by enrolled host-witness processes. Host-witness opens the container rootfs itself and binds baked-manifest hashes, actual fixed-path binary/model hashes, modes, symlink/realpath/mount checks, and dedicated probe-container results to the CRI attestation. After admission it records product `(PID, starttime, /proc/<pid>/exe hash, spawn nonce)` observations as evidence, not per-process admissions. Preflight, `stackd`, and in-cluster agents may emit separately named diagnostic hints, but those hints are never accepted as provenance, death, or admission evidence.

The only provenance chain is:

```text
authenticated GitHub API run/artifact response
  -> API artifact digest -> SHA256(exact downloaded release-bundle bytes)
  -> SHA256(exact extracted release-manifest.json bytes)

active-campaign.json
  -> SHA256(exact campaign.json bytes)
  -> SHA256(exact release-manifest.json bytes)
  -> OCI manifest digest + SHA256(runtime-image.v1.yaml/source-lock.json/artifacts.json/chart bytes)
  -> OCI layers containing source-lock.json and artifacts.json
```

No file contains its own hash. All bindings hash the exact serialized bytes; canonical serialization makes generation reproducible but does not self-authenticate a file. In particular, consistency among caller-supplied context and caller-created JSON files is not measured provenance and is never accepted.

Build profile, target, compiler, and source association are measured execution facts from the protected workflow. They are not cryptographic proof that arbitrary binary bytes have a semantic relationship to source; the exact source, command, staged bytes, pullback bytes, and runtime bytes are retained so that limitation remains explicit.

### 6.2 Release and runtime preflight

Protected `.github/workflows/chaos-image-release.yml` performs exact-SHA clean checkouts, locked builds, fixed staging, and source/artifact/policy measurement before registry credentials are available. It then pushes, observes the registry digest, pulls by that digest, logs out, and in a no-secret, network-disabled, read-only-root environment rehashes the extracted baked manifests and fixed paths and reruns every fixed probe. It verifies the policy-pinned pause image is a single `linux/amd64` manifest with the exact repository, manifest, and config digests; an index or tag is a release failure. The exact-source ship gate, chart/input hashes, host-witness binary, and immutable release bundle must pass before `release-manifest.json` can become eligible. A release failure preserves the bundle for diagnosis but cannot produce campaign admission. Existing `.github/workflows/e2e.yml`, including default-branch source and latest-AFT drift coverage, remains a non-promotable smoke gate; its outputs are never release authority.

The external runner accepts a protected GitHub Actions run ID/attempt and artifact ID, not a local manifest. Using an authenticated GitHub API session and its reviewed repository/workflow allowlist, it independently verifies—without trusting bundle fields—the repository, exact `.github/workflows/chaos-image-release.yml` path, workflow HEAD SHA, run ID and attempt, successful conclusion, artifact ID, and API-reported artifact digest. It downloads the exact release archive, verifies its digest against the API response, records the exact downloaded bundle SHA-256, then rejects duplicate, symlink, absolute, or traversal archive members and extracts/hashes the single fixed-path release-manifest bytes. A local cache is usable only after its bytes match freshly retrieved API metadata and artifact digest; the manifest's descriptive producer joins must exactly equal those API fields, but caller-supplied archive or manifest claims never establish origin. The exact secret-free authenticated API run and artifact response bodies, API artifact digest, exact bundle digest, extraction index, and release-manifest digest are retained as provenance evidence.

The runner verifies the release/policy chain, derives the digest-qualified runtime and pause-image references, acquires the exclusive host lease, writes the active-campaign marker, installs and enrolls host-witness on every node through authenticated host control, and provisions the campaign mTLS CA/certificates and executor generation-signing key. The exact non-restarting executor Pod receives its private key read-only during runner-controlled installation; its service account cannot read Secrets. The executor public-key fingerprint is bound into campaign admission and delivered to `stackd` through runner-created immutable data. A dedicated runner admission-signing leaf under the campaign CA signs a capability over each created ConfigMap's name, namespace, UID, immutable data-byte digest, campaign/release digests, and validity epoch after the API returns the object; receivers trust that runner-provisioned public key without Kubernetes RBAC. Executor death, replacement, or key drift fails the campaign.

Provenance preflight uses only dedicated no-network probe containers with no provider credentials, service-account token, writable `/opt`, workload, or fault capability. Enrolled host-witness—not the probe image—queries containerd, opens the stopped container rootfs, hashes policy/source-lock/artifacts and every fixed binary/model, and checks realpath/mode/mount invariants. It asks containerd to launch each dedicated probe with only policy-fixed argv/timeout, captures start identity, stdout/stderr, exit status, and timeout itself, then signs the result. It also compares the sandbox pause-image manifest/config identity directly with policy and release. Pod status and image-local reports are never authority.

After complete provenance reports pass, the runner creates immutable campaign provenance admission. Each later calibration or serving container receives its own immutable epoch admission after host-witness measures that stackd-only root; `stackd` cannot spawn product processes before its exact epoch object exists. Module/worker replacements within that immutable epoch inherit admission; host-witness process observations are evidence only. Every container change or epoch-invalidating path, mount, symlink, write, override, or undeclared exec requires fresh host-witness measurement and a new immutable epoch object.

Behavioral calibration is a separate post-provenance, pre-scenario phase. The release-bound capability manifest declares the supervisor failure threshold, restart budget, and automatic reset-window duration. The runner creates an immutable calibration admission for a disposable universe with a separate state PVC and retained calibration-evidence path; only then may the admitted executor/host-witness surfaces verify required `catalog.list` registration, perform the fixed manifest-declared threshold/reset-budget actions, capture complete evidence, destroy its processes/resources/state PVC, and prove zero CRI/process/cgroup/effect/storage residuals. Any value or reset-window drift fails admission. Only after calibration, fault-layer readiness, and evidence-storage checks pass does the runner create the immutable scenario-enablement object. No campaign workload or scenario fault runs before it. Any missing report or mismatch in GitHub identity, bundle, policy, source tree, recipe, binary, probe, image/pause digest, CRI identity, witness enrollment/signature, executor key, calibration, capability, module registration, fault layer, evidence PVC, or release/campaign digest fails closed with no scenario and no capability skip.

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

Once an optional provider credential Secret exists, the operator invokes only the authenticated external runner:

```bash
cortexkit-chaos campaign start \
  --campaign campaign.yaml \
  --release-run CortexKit/cortexkit-e2e:<run-id>:<attempt> \
  --release-artifact-id <artifact-id> \
  --values charts/chaos-fleet/values-soak.yaml \
  --credentials-secret cke2e-provider-credentials
```

Campaign YAML supplies requested parameters but is not provenance authority. The runner authenticates to the GitHub API, verifies and downloads the named protected run artifact, checks exact release/policy/chart/values/pause-image bytes, generates `campaign.json`, and derives the image as `repository@sha256:<manifest-digest>`. It drives four ordered phases: no-network provenance probes; admitted disposable calibration and zero-residual teardown; admitted serving-container epochs with no product spawn before epoch admission; and final scenario enablement. Direct Helm installation or a local release bundle/manifest can create debugging resources but cannot produce any runner admission object and is non-promotable.

The packaged chart includes its pinned Chaos Mesh dependency when `chaosMesh.install=true`. Managed clusters with an existing compatible installation set `chaosMesh.install=false`; the preflight then validates required CRDs, controller readiness, runtime socket configuration, and namespace injection policy.

The two runtime profiles select the same chart resources through values:

- `values-ci.yaml`: deterministic chaos-aimock workloads, bounded conformance catalog, and only the security pools required by that matrix.
- `values-soak.yaml`: two initial universes across platform and deterministic pools, free-provider traffic only in `platform-real`, randomized event-driven schedules, and long retention.

A capability missing from a profile is a configuration error if a selected scenario requires it. There is no silent Helm conditional that produces a green partial campaign. Before preflight installation, the external runner acquires the node's exclusive chaos lease and atomically writes `/var/lib/cortexkit-chaos/active-campaign.json` with the exact campaign-byte hash. It refuses any pre-existing active marker or `/var/lib/cortexkit-chaos/host-quarantine.json` without a newer signed clean-host attestation. Only normal full cleanup may clear the active marker: the enrolled host-witness first signs a zero-residual scan, the runner completes admission GC, then revokes/stops host-witness through host control and destroys campaign/executor keys. This runner-owned admission fence is outside Kubernetes and survives runner, controller, executor, namespace, and k3s loss.

## 8. Scheduler decision

Chaos Mesh is selected as the Kubernetes fault injector, not as the scenario orchestrator.

Native Chaos Mesh `Schedule` is time-based. It cannot wait for a specific `tool_call`, WAL append, health cadence, or in-flight request boundary. Using it as the primary scheduler would violate observable-state synchronization and make pod-kill-mid-turn probabilistic.

The custom controller therefore owns only the deterministic scenario state machine and asks the stale-acquisition-fenced effect-executor to create one-shot Chaos Mesh resources after both external admission and an observable gate. It also calls the in-pod fault agent for process-level actions. Chaos Mesh `Workflow` can be used internally for a single compound platform action, but neither Chaos Mesh nor the controller is the source of provenance or campaign admission.

### 8.1 Campaign admission and scenario lifecycle

Before any scenario state exists, only the authenticated external runner may advance these persisted admission states:

```text
GitHubRunArtifactAuthenticated
  -> ReleaseBundleDownloadedAndVerified
  -> CampaignBound
  -> HostFenceAcquired
  -> HostWitnessesEnrolled
  -> ProbeContainersDeployed
  -> ProbeRootsMeasured
  -> ProvenanceReportsValidated
  -> CampaignProvenanceAdmissionCreated
  -> CalibrationUniverseDeployed
  -> CalibrationEpochAdmissionCreated
  -> CalibrationGrantConsumed
  -> CalibrationProductsSpawned
  -> CalibrationActionsProven
  -> CalibrationUniverseDestroyed
  -> CalibrationZeroResidualsProven
  -> ScenarioEnablementCreated
  -> ServingEpochsDeployedStackdOnly
  -> ServingRootsMeasured
  -> ServingEpochAdmissionsCreated
  -> ServingGrantsConsumed
  -> ServingProductsSpawned
  -> CampaignAdmitted
```

The GitHub states require freshly authenticated API run/artifact metadata and exact downloaded bundle bytes. Host-witness enrollment precedes all CRI/rootfs authority. Probe containers have no network, credentials, service-account token, workload, fault receiver, or serving process. `CampaignProvenanceAdmissionCreated` binds exact release, policy, campaign, pause-image, witness enrollment, and executor-key digests and has a runner-signed capability binding its returned Kubernetes UID and immutable data bytes. Calibration is then the only allowed behavioral action: its separately stored disposable universe receives an admitted container epoch, runs only capability-declared supervisor threshold/restart/reset-window actions through admitted executor and host-witness surfaces, is destroyed, and reaches zero residuals before `ScenarioEnablementCreated`. Serving containers are deployed with `stackd` blocked; host-witness measures their roots and the runner creates exact epoch admissions before any generation grant can reach `ReleaseAuthorized` or any product can spawn. Controller state, NetworkPolicy, Pod status, and in-image output cannot advance these states.

Container re-attestation is a runner-owned subgraph:

```text
ContainerIdentityOrInvariantChanged
  -> ContainerEpochRevoked
  -> WorkloadAndFaultEffectsBlocked
  -> PriorContainerDeathAttested
  -> ReplacementDeployedStackdOnly
  -> ReplacementRootMeasured
  -> ReplacementEpochAdmissionCreated
  -> GrantReleaseAuthorized
  -> ProductSpawnAllowed
  -> RuntimeEpochReadmitted
```

Module or worker PID replacement within an unchanged valid container does not enter this graph and does not claim per-process admission. Host-witness records its executable identity as evidence. An undeclared in-place exec or product-path/mount mutation enters `ContainerEpochRevoked`. Any mismatch or missing report enters `PreflightFailed -> AdmissionDenied` before enablement or the existing failure/quarantine saga afterward; there are no capability skips.

Admission ConfigMaps are immutable and digest-named. The runner may garbage-collect an obsolete epoch object only after host-witness attests the exact container/cgroup dead and every affected specimen is closed and copies the object; it first writes a runner-owned GC tombstone containing object UID/digest, death-attestation digest, and finalized `specimen.json` digest. Campaign, calibration, and scenario-enablement objects remain through campaign finalization. No in-cluster identity performs admission GC.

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
  -> ContainerRootAttested
  -> ContainerEpochAdmitted
  -> GrantReleaseAuthorized
  -> StackProductSpawned
  -> LaunchAttested
  -> BootstrapCorrectionObserved
  -> LoadGateObserved
  -> InvariantsObserved
  -> PostBootstrapProven
  -> SpecimenFinalized
  -> Passed
```

`BootInjectionRequested` is durable before the low-limit container is created. Host-witness attests its immutable root and the runner admits the exact container epoch before `stackd` may spawn any product; only then does the declared low-limit boot occur. `LaunchAttested` proves the requested OCI/container limit, `BootstrapCorrectionObserved` proves the daemon raise, and only then may the load gate run. No arm, injection, or heal state is recorded retroactively.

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

Abort is also a persisted state machine. Before an uncommitted or failed injection can enter the failure saga, the controller records `InjectionGuardAbortRequested` and starts the selected gate's release contract: chaos-aimock first reaches a containment terminal; C04 closes the FIFO keeper so a later read observes EOF; quiescent rows have no target gate to release. It then resumes every surviving stopped process/cgroup and verifies `TracerPid`/process state or `cgroup.freeze=0`. After resume, C04 must receive or honestly settle the response, remove the FIFO, and prove no inode holder; C05/C13 must settle or quarantine. Only those gate-specific proofs authorize fsynced `InjectionGuardAborted`. An effect whose execution may already have started is reconciled from the agent, host-witness, or effect-executor receiver journal before abort; it is never guessed. Failure to prove release or containment escalates to campaign-level `InfrastructureFailed`. This final cut, not an earlier acknowledgement, closes the DUR-to-injection TOCTOU and C12 post-barrier-write window.

### 8.3 Controller replay protocol

The Kubernetes Lease provides controller liveness but has no server-issued fencing term. Each controller process uses a random incarnation UUID as `holderIdentity`. After acquiring the Lease, it sends the effect-executor the exact Lease UID, holder identity, `leaseTransitions`, and observed resource version. Under its global transaction lock, the executor independently GETs the current Lease, verifies the same UID/holder/transitions and an unexpired renewal against the API server `Date` clock, then assigns and signs its own monotonically increasing executor term. Effects and grants carry that executor-issued term. Before every effect request, the controller persists deterministic action ID, type, target, request digest, expected receiver, and signed acquisition token.

Replay rules are exhaustive:

- The effect-executor is the only holder of Kubernetes mutation credentials and the runner-provisioned generation-signing private key. During installation the runner creates that key and campaign mTLS credentials, binds the public-key fingerprint into authenticated campaign admission, and mounts the private key read-only into the exact bare Pod; its service account cannot read any Secret. `stackd` receives the fingerprint only through runner-anchored immutable admission data. The executor has `restartPolicy: Never`, no Deployment/StatefulSet owner, immutable admitted Pod UID, pinned node UID, and `/var/lib/cortexkit-chaos/executor/<campaign-id>/` created `O_EXCL` by the runner. There is no in-campaign failover or replacement. A host `flock`, identity file, SQLite `BEGIN IMMEDIATE`, and readiness gate keep an accidental second process or Pod non-Ready, but the suite has no path that creates a replacement. Executor exit, pod deletion, node loss, key/fingerprint drift, identity drift, API-call ambiguity, or lock loss immediately stops the campaign as `InfrastructureFailed` and invokes external host reset.
- At readiness and before every effect or grant transition, the executor independently GETs the exact digest-named campaign, scenario-enablement, calibration when applicable, and target container-epoch admission ConfigMaps and verifies their raw-byte digests, object UIDs, immutability, witness validity epoch, and executor-key fingerprint against runner-authenticated state. Controller state is never sufficient. For each universe the executor then serializes acquisition-token issuance, term advancement, and effects. In the same critical section that moves an action to `Executing`, it re-reads both admission and Lease, checks the signed acquisition token and highest term, and holds the lock through API result persistence. Revoked/missing admission, lower or no-longer-current acquisition, or changed identity is rejected. A newer acquisition cannot advance while an older API call is unresolved, and an API-ambiguous executor loss invalidates the campaign.
- Chaos Mesh and other Kubernetes objects use deterministic names derived from the action ID and carry immutable campaign, action-ID, executor-term, Lease-holder-incarnation, request-digest, and canonical-spec-digest annotations. The executor adopts `AlreadyExists` only when kind, namespace, target selector, immutable annotations, and canonical spec digest exactly match its durable action record; any mismatch latches failure. Before heal-by-delete, it persists UID, resource version, active status, and delete intent, then sends both UID and resource-version delete preconditions. Conflict causes re-observation and a new persisted precondition only if identity and spec still match. `NotFound` before delete intent is a violation; after delete intent it still requires target-local heal proof before a tombstone. Finalizer delay has a progress deadline and ends in heal proof or quarantine. A resource already proven active is never recreated.
- The agent, workload receiver, and chaos-aimock persist `(executor term, Lease-holder-incarnation, action ID, episode, request digest, result)` journals on their evidence PVC; host-witness persists signed observations in runner-owned host state. Every receiver independently verifies the runner-signed capabilities over the exact campaign/scenario/epoch admission names, UIDs, immutable data digests, and validity epochs carried by a request and rejects pre-admission, revoked, stale, lower-term, or mismatched requests regardless of controller state. A duplicate returns only the exact stored result.
- State-correct operator commands are executed through the agent journal, not sent directly by the controller. On an unknown reply, the controller observes supervisor state and PID epoch; if it cannot prove the command's result, it requests quarantine rather than repeating an ambiguous command.
- Fencing grants use only `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed` from section 5.2. No signed grant exists before `ReleaseAuthorized`; pre-authorization retries return non-deliverable pending. Every transition is an executor SQLite CAS, and duplicates at or after `Prepared` return the exact stored grant only after all term, action, identity, prerequisite, and admission fields match. `stackd` has no controller delivery path.
- Workload barriers, injection guards, latch transitions, and reconciliation requests are action-ID-bound and receiver-deduplicated.

A controller restart reacquires the Lease under a new holder-incarnation UUID, obtains a new executor-issued acquisition token, advances receiver high-water terms, reloads durable state, and reconciles the executor/receiver record. Missing or contradictory evidence enters the failure saga; it never causes a guessed reinjection. Conformance pauses an old controller before and after effect submission, lets a newer term heal/delete the fault, then releases the old controller and proves the executor rejects reactivation. The controller-restart suite interrupts every side-effecting state, including injection cuts and failure cleanup.

A selected conformance scenario has only `Passed` or `Failed`. Optional free-provider observations close as `NotObserved` at their configured observation deadline and do not count as conformance passes.

### 8.4 Scenario definition

Each YAML scenario declares:

- stable ID and schema version;
- conformance or observational class;
- eligible tier and required capabilities;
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

The store backend is not assumed portable. Before `stackd` starts products, the storage-profile agent uses `nsenter` into the stack mount namespace, attaches a per-target image on the state PVC to a loop device, places a device-mapper layer above it, and mounts the filesystem at the target store. Disk-full uses fixed filesystem capacity; fsync latency switches the mapper to a measured delay target. The profile requires `/dev/loop-control`, `/dev/mapper/control`, and the necessary kernel targets. Blacksmith and k3s conformance must prove product-visible mount identity, target isolation, delay/error accounting, cleanup, and unaffected evidence I/O. Failure returns this backend to design review. Chaos Mesh IOChaos may replace it only after proving the same contract.

NetworkChaos does not own loopback faults between processes in one pod. Those peers share the pod network namespace. NetworkChaos owns provider and capability-gated federation paths only.

## 10. Fault injector mechanics

### 10.1 FD limit and exhaustion

C01 follows the separate boot-fault lifecycle in section 8.1. Its persisted low-limit launch profile is the armed fault and stack creation is the injection. The profile sets soft `RLIMIT_NOFILE=256` and hard limit at least 65,536. The daemon raises the soft limit before the agent can inspect its original `/proc` value, so activation uses two independent facts:

1. the container launch attestation records soft 256 and the configured hard limit;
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

C03 is an indexed repeated action. Before every `SIGKILL`, chaos-aimock arms a unique episode, the identical stable send reaches a durable `Held` provider request, and the same Broca actor reports `session.status=Active` with synced WAL start. Those target-local records plus absent run/provider completion cross `DUR`. The section 8.2 process cut then stops the exact target, subc-core publisher, and workload driver, revalidates `Held`/Active/no-completion from final authoritative offsets, and persists `InjectionGuardProven`. The agent sends the fatal signal only after that commit; host-witness proves exact death, then the agent resumes the surviving publishers, settles the operation, waits for a replacement PID to reach `Running`, then opens the next gate. It repeats until the configured budget is exhausted.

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

C06 first opens the same action-bound Broca gate as C03: chaos-aimock is `Held`, the live actor is Active with synced WAL start, and no run/provider completion exists. A ptrace action then makes the selected production module perform `exit_group(0)`. During the section 8.2 cut, every target TID is ptrace-held and the subc-core/workload terminal publishers remain stopped; after `InjectionGuardProven` the injected target thread alone runs the exit syscall, and publishers resume only after zero-exit proof. The dead handler/episode is durably abandoned, then operator restart and same-send reconciliation prove recovery. This injects process state from outside the binary and does not require a test hook or signal handler. Runner architecture, seccomp policy, Yama policy, register injection, and the exact syscall sequence are mandatory platform conformance inputs.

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

For each generation, the surviving workload client reissues the identical `session.send` with the original `send_id`; shipped `FreshOrResume` reconstructs the unfinished episode. The gate requires the current live actor's `session.status=Active` (never WAL-only `run.status`) and a new chaos-aimock request-arrival record for the indexed episode. The controller crosses a fresh indexed durability barrier whose durable WAL head is strictly beyond the prior barrier, then obtains the process cut over Broca, subc-core, and workload. While they are stopped, the agent fsyncs and revalidates the advanced WAL head, current `Held`/Active witnesses, and absent provider/run completion; only `InjectionGuardProven` authorizes `SIGKILL`. Exact PID death is proven before surviving publishers resume, the held handler is durably marked `AbandonedByProcessDeath`, and the subaction settles before the next episode is armed. The source-pinned effective budget in `expected-evidence.json` declares one symbolic generation/subaction witness per expected index; each binds once before its guarded kill. At its boundary public lifecycle must be `Failed`, `live=false`, the agent must attest no process, and the trace must show no unconsumed replacement event; an early or late boundary fails instead of discovering a count dynamically.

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

C12 runs only in the agent-bearing `process-deterministic` profile. Before dispatch, the controller persists the action and chaos-aimock `ArmLatch` reaches `Armed`; the workload then sends the preallocated stable `send_id`. Chaos-aimock persists `Held` with the matching request digest before withholding the selected nonterminal response. LLM-runner must report the live session Active with synced WAL start. The workload quiesces new dispatch, fsyncs its operation/acceptance ledger, and confirms no terminal. The agent fsyncs WAL observation, process snapshot, and cgroup snapshot. Barrier acknowledgements bind action ID, scenario revision, pod/container/fencing epochs, the exact expected participant manifest, offsets, and digests.

That barrier does not authorize PodChaos. Host-witness next freezes the complete target pod cgroup, waits for a stable frozen task set, opens the evidence files through the frozen container/host mount, fsyncs any final bytes, and signs a second Active/WAL-synced/no-completion snapshot. The controller simultaneously requires the exact chaos-aimock episode to remain `Held`, then fsyncs `InjectionGuardProven`. Only the effect-executor may create zero-grace PodChaos, and the pod remains frozen until host-witness attests every old CRI container/cgroup dead. A provider arrival before `Armed`, any terminal in the final cut, participant drift, inability to freeze, or chaos-aimock restart fails activation. Abort durably aborts the latch and unfreezes the pod before failure cleanup; there is no path that resumes an uncommitted stale barrier.

If the controller restarts before the injection cut, the independent chaos-aimock process remains `Held`; the controller verifies that durable state and requests a fresh barrier. If it restarts while the pod is frozen, it reconciles the host-witness guard journal and effect-executor record: an unstarted effect takes the durable abort/unfreeze path, while `Executing` or later must reconcile PodChaos and death without releasing the cut. If evidence is inconsistent, chaos-aimock restarted, or the pod is unexpectedly absent without an executor action, it enters the containment saga; it never proceeds from a stale acknowledgement.

API deletion is not death proof. Activation requires host-witness attestation that every old CRI container and cgroup is gone. With that witness, chaos-aimock first records the dead handler attempt `AbandonedByProcessDeath`, then persists `ReleaseAuthorized` without consuming the script. The replacement's exact-digest re-drive receives the script once. Host-witness measures the replacement's stackd-only roots, the runner creates exact container-epoch admissions, and only then may the executor complete the release-authorized grant handshake and product startup with the same ordinal/PVC identities but new Pod UID and containers. Failure to attest death/root, admit the epoch, consume the grant, or attach the PVC before the deadline fails the scenario and blocks startup.

The old client machine dies, so C12 does not claim original-client recovery or a client-side `NotSent`/`OutcomeUnknown` callback. A replacement client reconciles the durable operation by resending/querying the same `send_id`. The prime assertions are controller generation fencing, WAL replay and durable run recovery, stable `send_id` to `run_id`, at-most-once side effects, no invented terminal, and successful post-heal work without deleting persistent state. The separate capability-gated `C12F` variant selects `FED` and snapshots federation identity alongside the C12 operation. The same PVC recovery must preserve the fed-store incarnation and its monotonic counter; the first post-replacement effect must continue the full federation identity sequence rather than deriving identity from the new stackd boot key or fencing epoch. This evidence is never conditionally added to plain C12.

### 10.13 Federation network partition

This family is enabled only when `fed-module` is present in the artifact and capability manifests. Two stack pods establish a real `fed:` peer relationship, then NetworkChaos partitions only the inter-pod link.

Activation requires the Chaos Mesh resource to report active and a nonce probe on the selected federation path to stop arriving while an unpartitioned control path remains live. The checker then requires:

- peer reaping within three observed keepalive windows;
- correct dormant-versus-partitioned classification;
- no cross-universe daemon death;
- every cross-peer effect settles exactly once after heal, joined by `(authenticated origin device public key, fed-store incarnation, monotonic sequence)`;
- original surviving clients recover without restart.

That full tuple is the shipped federation identity and is carried unabridged in both peer ledgers. A digest or display effect ID may index it but cannot replace any component. Stackd's ephemeral boot key, pod/container identity, and fencing epoch are transport-generation evidence only, never federation identity. The checker snapshots the fed-store incarnation/counter before the partition and proves monotonic continuity after heal.

Heal asks the effect-executor to delete the exact NetworkChaos CR with section 8.3 identity preconditions, waits for finalizer removal, and requires the blocked federation nonce plus keepalive traffic to resume. The controller counts protocol keepalive observations rather than sleeping for a nominal duration.

### 10.14 Provider faults

C15N is deterministic NetworkChaos between a stack and chaos-aimock. Activation requires active Chaos Mesh status, target-side connection failure or bounded delay, and chaos-aimock non-arrival for a known nonce while a control service remains reachable. Heal asks the effect-executor to delete the exact CR with the replay preconditions in section 8.3, waits for finalizer removal, and requires the same nonce path to work again.

C15R is deterministic chaos-aimock response injection. Chaos-aimock journals a selected 429, 5xx, truncated stream, or reset action before serving it. The journal plus client observation proves activation.

Free-provider failures are observational soak inputs, not injected conformance faults. They close as `NotObserved` at the configured observation deadline when an organic gate never opens, never block the conformance matrix, and never substitute for C15N or C15R.

### 10.15 Memory pressure

C18 applies StressChaos memory pressure to the `stack` container below its memory limit while real work is active. Activation requires a declared `memory.current` watermark and pressure or reclaim delta. `memory.events.oom_kill` is snapshotted before pressure and must have zero delta through `HealProven`. The daemon, modules, and workload outcomes must remain honest and recover after pressure removal.

A targeted OOM-kill row is not claimed until the platform can place a real production worker in a dedicated delegated cgroup and prove the kernel killed only that target. Whole-stack OOM is treated as a machine casualty, not a module-isolation test.

## 11. Workload driver

The workload driver is a first-class test component. Faults are injected only after it proves the target behavior is active.

### 11.1 Deterministic traffic

Nightly scenarios use chaos-aimock for byte-exact assertions. It runs outside the stack pods so NetworkChaos can affect provider traffic. Its receiver/action journal is keyed by campaign, universe, action, session, episode, and canonical request digest, persisted on its own PVC, and copied into the campaign specimen.

Deterministic workloads include:

- real AFT read and edit calls against seeded repositories with unique nonces;
- multi-root indexing and callgraph work;
- Broca multi-turn sessions with queued work, subscribers, cursor replay, and `run.status`;
- Magic Context transform traffic with realistic conversation shapes and durable store checks;
- Synapse local embed, batch, result, admission, and worker traffic using pinned local models;
- federation effects when the capability is present.

A served-turn journal entry, matching tool result, durable state mutation, and final terminal are separate proofs. One cannot substitute for another.

### 11.2 Real free-provider traffic

Soak adds normal provider catalog entries for OpenRouter `:free` models and the opencode-go free tier only in the `platform-real` pool. Those pods do not run a privileged in-pod agent. Ephemeral credentials are supplied through an existing Kubernetes Secret and normal CortexKit configuration. They never appear in chart values, logs, specimens, or the repository.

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

Before checker compilation, the controller verifies exact runner-created campaign, scenario-enablement, and container-epoch admission objects. Authenticated GitHub/release evidence, host-witness enrollment plus `runtime-image-attestations.jsonl`/`runtime-artifact-reports.jsonl`, and executor public-key binding establish the admitted container epoch and its fixed executable set. Later PID/starttime/exe/spawn observations are evidence within that epoch, not per-process admission. Controller-selected paths/probes, Pod status, image-local claims, and agent hints cannot establish provenance. Every control request, expected-evidence file, source interval, binding-root update, and specimen index carries campaign, release, policy, admission, witness-validity, and executor-key digests. Missing, revoked, replaced, stale, or mismatched admission blocks the state machine before a fault can be armed.

Before baseline, or before C01's `BootInjectionRequested`, scenario compilation persists and fsyncs immutable `expected-evidence.json`. It contains deterministic action/subaction IDs, an authoritative-source registry, and symbolic witness slots. Each slot declares its checker and assertion IDs, exact nonzero witness cardinality, record kinds, resolver predicate, source interval, and required/forbidden predicate. Future values such as replacement PID/start time, pod/CRI UID, fencing generation, or probe sequence are symbols, never guessed physical identities. An asynchronous predicate occupies one exact witness slot whose witness may reference a complete variable-length record sequence; exact cardinality applies to required witness objects, not to every background record in that source.

Every authoritative source is opened with an fsynced start cursor/digest before the action that can affect it. C01 opens runner, OCI, and host-log intervals before creating the stack pod. As physical identities appear, `evidence-bindings.jsonl` binds each symbolic slot once through a controller SQLite compare-and-set to the concrete identity and source range; rebinding or a second candidate fails. Action requests carry the immutable template digest plus the current append-only binding-root digest. Every pre-effect targeting/admission slot must be bound before its effect; post-effect identity slots remain symbolic and bind on first observation against a parent authoritative stream whose start boundary was already open. At `InvariantsObserved`, `PostHealProven`, or the first failure/containment terminal, the controller fsyncs closing cursor/digests for every source interval.

Checkers scan the complete authoritative bytes between those boundaries and derive witnesses from raw product, receiver, kernel, Kubernetes, and workload records rather than trusting a producer-selected checker stream. Every checker-relevant record in the interval must classify as a consumed witness, explicitly allowed background, or forbidden; forbidden or unclassified relevant records fail. A diagnostic stream that can contain an adverse fact for a selected assertion must be authoritative and closed, not placed in an unrestricted raw-log category. Physical records shared by multiple checkers are produced once and referenced by explicit evidence key. Missing/zero slots, unresolved or multiply resolved symbols, missing records, forbidden/unclassified records, duplicate witness identity, unconsumed slots, incomplete intervals, or digest mismatch fail the scenario. The template, binding log/root, closed interval table, derived witness objects, and assertion-consumption map are all specimen evidence.

### 12.1 `ACT`, fault activation

Rejects a scenario unless the platform reports the requested action and target-local evidence confirms it. Platform status alone is insufficient. Examples include stopped process state, changed PID epoch, observed probe misses, real `ENOSPC`, a path probe blocked by NetworkChaos, or node-attested container death.

### 12.2 `DUR`, durability barrier

For abrupt process, container, or pod faults, verifies the exact binding-resolved ledger and snapshot participants were fsynced, then requires the section 8.2 progress-impossible cut, final manifest-predicate revalidation (target-local incomplete execution plus absent completion for mid-operation rows, explicit quiescence for C07/C11), and durable `InjectionGuardProven` before the effect. It fails on participant drift, writes by a manifest-declared frozen participant beyond its final offset, missing guard abort/release evidence, or injection before the guard commit; external agent/executor activation records use separately declared streams.

### 12.3 `DS`, daemon survival

Whenever selected, the evidence template predeclares a daemon-identity slot and interval; baseline binds the slot once to the observed PID/ID and opens the interval. Module, store, descriptor, and bounded whole-stack pressure rows require that daemon identity to remain unchanged, `server.describe` to succeed, and a control request to complete after the guarded or pressure interval. C01 measures from `BootstrapCorrectionObserved` through `PostBootstrapProven`; C18 measures baseline through pressure heal. A full daemon/container/pod replacement row does not select `DS`.

### 12.4 `HH`, health honesty

For a running health-capable module, each observed cadence must contain a current probe result or the shipped non-ok transition at the configured threshold. A running module without a configured health probe must instead remain explicitly `unknown`; the checker never relabels that value as healthy and requires lifecycle `running` plus `live=true` and a successful module-specific admission request before and after the fault. For terminal `Failed`, `Stopped`, or `Disabled`, the oracle is the lifecycle state plus public `live=false` and host-witness-attested process absence; the last cached health value is recorded but never treated as a current probe. Thus shipped stale `ok` on terminal exit neither blocks activation nor passes a liveness assertion. Capability entries name the supervision transport, task/runtime dependencies, locks touched by the probe, and whether the exposed value is current or cached.

### 12.5 `SET`, settlement

Every binding-resolved intent witness receives one terminal client classification: proven success, typed module/provider error, `NotSent`, or `OutcomeUnknown`. Side-effecting strategies then reconcile through their declared source of truth before their persisted progress deadline. Federated effects must reconcile by the full shipped identity tuple, not a display ID.

The checker rejects a missing terminal where the client survived, two success terminals, success without the required effect, more than one effect nonce, or an effect incompatible with its result. For whole-pod death, where the client cannot emit a terminal, the durable operation identity must reconcile from the replacement client without an invented classification.

### 12.6 `ISO`, cross-module isolation

During a target-scoped module, store, or descriptor fault, a designated neighbor control and data operation completes. Process epoch, route, result, and store/device identity prove that the neighbor was not silently restarted, faulted, or bypassed. Whole-container, whole-pod, and whole-stack resource faults instead use their explicitly scoped machine-level invariants.

### 12.7 `BUD`, supervisor anti-flap

Counts automatic PID epochs and causal health-restart records against the shipped budget, requires the state-correct terminal, and proves no further automatic spawn occurs. `boundary` mode ends there; `reset` mode additionally requires a second bounded fault cycle after the operator recovery verb to receive the full budget. `shared` mode calibrates a single-path boundary, resets, then requires a mixed crash-plus-health sequence to exhaust at the same combined ordinal while neither individual path reaches its own calibrated count. C03 uses `reset`, C04 uses `shared` plus final reset recovery, and C10 uses `boundary`. The evidence template lists a symbolic witness for every indexed subaction and its `crash` or `health` path; missing, extra, reordered, or wrong-cause evidence fails. This is a black-box proof because public supervisor control responses do not expose `restart_count`.

### 12.8 `REC`, post-heal recovery

When the workload process survives, its original PID/client epoch must reconnect or reuse its connection and complete a fresh operation. Daemon replacement must expose the new daemon epoch; module replacement must expose the new spawn nonce. A replacement client does not satisfy these cases.

For C12 whole-pod death only, a replacement client is required. It must recover the same durable operation identity and prove at-most-once effect before new work.

### 12.9 `BYT`, byte honesty

Compares request and result digests, nonce-bearing effects, stream terminal shape, and provider error flags. It rejects truncated content labeled complete, error payloads labeled success, and a fixed expected string not derived from the real operation.

### 12.10 `FEN`, generation fencing and death

Requires a current signed Lease-acquisition/executor term, an effect-executor fencing-epoch transition, host-witness CRI/cgroup death attestation for the old generation, host-witness binding of the replacement's boot key/nonce to its exact admitted CRI container, the `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed` handshake in section 5.2, no signed grant before release authorization, no overlap between product-serving epochs, and startup block until exact runner admission and the consumed executor grant are verified.

### 12.11 `FED`, federation

Joins both universe ledgers by the exact `(authenticated origin device public key, fed-store incarnation, monotonic sequence)` tuple and proves path activation, dormant/partition state transitions, counted keepalive-window reaping, and exactly-once settlement after heal. It rejects a tuple component missing from either side, tuple reuse, sequence regression, or substitution of stackd's ephemeral boot key/fencing epoch. For the distinct C12F row, it also requires the fed-store incarnation and counter to persist across PVC remount before the next monotonic effect.

### 12.12 `WDG`, watchdog detection

Selected by C08D/C. It scans the complete closed daemon-log interval opened before connection-file mutation and requires one action-bound first failure after `ACT`: same daemon PID, exact connection-file path, `stage=connection_file`, `consecutive_failures=1`, and monotonic action-to-log delay no greater than configured interval plus its source-defined 10% jitter bound plus watchdog deadline. C08D consumes the missing-file error witness; C08C consumes the key/port divergence witness. Absence, another stage/path, streak greater than one as the first post-action record, daemon replacement, recovery before detection, or a failure outside the authoritative interval fails. This checker proves the shipped detection-only contract and never infers file repair.

### 12.13 Mandatory sets

- Every conformance fault: `ACT`, `SET`, `REC`, `BYT`.
- Abrupt process/container/pod fault: add `DUR`. Store pressure without process/container/pod death does not require `DUR`.
- Module-only lifecycle fault: add `DS`, `HH`, `ISO`; budget-boundary scenarios add `BUD`.
- Stack-container or whole-pod replacement: add `FEN`. Whole-pod fault also replaces original-client `REC` behavior with its C12 branch.
- Federation fault: add `FED`.
- Connection-file hostility: add `WDG`.

A row may add checkers but may not remove its mandatory set. The scenario compiler expands every matrix core-assertion phrase into stable predicate IDs and requires at least one consuming checker: activation (`ACT`), pre-fault durability/cut (`DUR`), daemon continuity (`DS`), health/cadence (`HH`), settlement/side effects (`SET`), neighbor isolation (`ISO`), budget/state transition (`BUD`), post-heal client/product behavior (`REC`), byte/digest/authenticity (`BYT`), generation death/fence (`FEN`), federation identity (`FED`), or watchdog-stage detection (`WDG`). Checker results return the assertion IDs they consumed; finalization rejects an unmapped assertion, consumption by an unselected checker, or a selected assertion with no passing consumer. The prose matrix is therefore a review surface, while compiled scenario predicates are the executable contract.

## 13. Scenario matrix

`D` means deterministic nightly. `S` means randomized soak. `O` means observational only and never counts as conformance. Capability-gated conformance rows fail preflight if selected without the capability.

| ID | Fault | Primary target | Observable gate | Activation proof | Core assertions | Checkers | Tier |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C01 | Low inherited FD limit plus multi-root load | subc-core, AFT | AFT roots active | launch attestation, daemon raise log, measured FD count at least 300 | no `EMFILE`, daemon/AFT and neighbor spawn serve | ACT, DS, HH, ISO, SET, REC, BYT | D, S |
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
| C12 | Abrupt whole-pod kill mid-turn | full stack, process profile | Held latch plus whole-pod `InjectionGuardProven` | no post-cut writes, old CRI/cgroups dead, executor new-epoch grant | dead handler abandoned, exact-digest script delivery, PVC/WAL/run recovery, at-most-once effect | ACT, DUR, FEN, SET, REC, BYT | D, S |
| C12F | C12 plus federation identity persistence | full stack plus fed-module | C12 cut plus pre-fault fed-store identity snapshot | C12 death/grant plus same PVC fed-store incarnation/counter | first post-heal full tuple continues monotonically; no boot-key/fence substitution | ACT, DUR, FEN, FED, SET, REC, BYT | D, S, gated |
| C13 | Worker crash | Synapse worker | embed admitted and worker active | worker PID epoch changes | typed engine crash/recovery, module and neighbors live | ACT, DUR, DS, HH, ISO, SET, REC, BYT | D, S |
| C14 | Store sync delay | AFT, Magic Context, Synapse | mutating operation active | mapper I/O delta plus same-mount sync-barrier latency | typed outcome, honest health, daemon/neighbor isolation, durable state agrees | ACT, DS, HH, ISO, SET, REC, BYT | S |
| C15N | Provider network partition/delay | Broca to chaos-aimock | provider request journaled | CR active plus failed/delayed nonce probe plus live control | byte-honest classification and recovery | ACT, SET, REC, BYT | D, S |
| C15R | Provider 429/5xx/truncation/reset | Broca to chaos-aimock | scripted episode selected | chaos-aimock fault journal plus client observation | exact typed/framing classification, later success | ACT, SET, REC, BYT | D, S |
| C15O | Organic free-provider failure | Broca provider path | organic error observed | provider response or disconnect journal | classification and recovery report only | SET, REC, BYT | O |
| C16 | Two-universe federation partition | fed-module | peer and keepalive established | CR active plus blocked fed nonce plus live control path | three-window reap; full origin-key/store-incarnation/sequence tuple settles exactly once | ACT, FED, SET, REC, BYT | D, S, gated |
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

The deterministic matrix uses the incident-owning or highest-value target above. Soak rotates applicable process, pressure, and store faults across capability-declared products, but C05 remains AFT-only. Another module may enter the slow-configure row only after its capability entry names a concrete module-specific in-configure gate, durable action/request identity channel, and non-vacuous checker that pass preflight; AFT's pending-bind breadcrumb cannot authorize another module. Rotation never changes checker contracts silently. Per-module capability entries declare supervision transport, probe dependencies, persistent store path, side-effect oracle, worker hierarchy, recovery surface, exact failure threshold/restart budget, and any automatic budget-reset window. Calibration rejects missing values or observed drift, so C04 `BUD.shared` cannot race an unspecified reset.
## 14. Specimen capture

### 14.1 Durability model

The effect-executor is the only issuer of Kubernetes faults; the in-cluster agent is a process-action receiver and runner-owned host-witness is the independent host freeze/death observer. The external runner's authenticated GitHub responses, downloaded release bundle, active-campaign marker, host-witness enrollment/revocation records, immutable admission objects, executor-key binding, CRI attestations, and runtime-artifact reports remain outside controller authorship and are copied by exact bytes into evidence. Boundary-bearing ledger events are fsynced before acknowledgement. Before abrupt injection, workload and agent collectors fsync the scenario-required range and snapshots to the universe evidence PVC, then return action/epoch-bound offsets and digests. When a latch is required, chaos-aimock's durable episode state is a barrier participant. The initial barrier is followed by the section 8.2 progress-impossible cut: agent or host-witness freezes the exact manifest participants, fsyncs and revalidates final target-local incomplete/no-completion or explicit quiescence evidence while participants cannot advance, and the controller fsyncs `InjectionGuardProven`. Only then may the receiver execute the process action or the effect-executor create PodChaos. Bulk diagnostic logs use a recorded bounded flush cadence, but no correctness assertion depends on bytes after the final guarded offsets.

A dead pod can lose process memory and any evidence-PVC write after the acknowledged fsync offsets. It cannot erase:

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
├── campaign-manifest.json             # post-finalization; excludes itself
├── controller-events.jsonl
├── actions.jsonl
├── fencing.jsonl
├── resource-profile.jsonl
└── universes/<ordinal>/scenarios/<scenario-id>/
    ├── specimen.json
    ├── timeline.jsonl
    ├── fault.json
    ├── provenance/
    │   ├── runtime-image.v1.yaml
    │   ├── github-run-response.json
    │   ├── github-artifact-response.json
    │   ├── release-bundle.zip
    │   ├── release-bundle-digest.json
    │   ├── release-manifest.json
    │   ├── source-lock.json
    │   ├── artifacts.json
    │   ├── chart.tgz
    │   ├── values.yaml
    │   ├── campaign.json
    │   ├── active-campaign.json
    │   ├── host-witness-enrollments.jsonl
    │   ├── host-witness-revocations.jsonl
    │   ├── admission/
    │   │   ├── campaign.json
    │   │   ├── calibration.json
    │   │   ├── scenario-enablement.json
    │   │   └── container-epochs.jsonl
    │   ├── executor-public-key-binding.json
    │   ├── admission-capabilities.jsonl
    │   ├── runtime-image-attestations.jsonl
    │   ├── runtime-artifact-reports.jsonl
    │   ├── admission-gc-tombstones.jsonl
    │   └── quarantine/
    │       ├── host-quarantine.json    # when applicable
    │       └── clean-host-attestations.jsonl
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

### 14.3 `specimen.json`

The manifest contains:

- schema version, campaign ID, scenario ID, universe, and seed;
- result and exact failed invariant;
- a `provenance/` file index containing only relative path, exact byte size, and SHA-256 for every exact copied provenance file shown above; `specimen.json` does not redeclare image, source, build, path, probe, workflow, admission, enrollment, or key claims;
- cluster, node, kernel, container runtime, cgroup, filesystem, and storage class data;
- security profile, admitted executor pod/node UID and host-journal identity, Lease UID/holder/transitions, executor terms, pod UIDs, canonical CRI container IDs, boot nonce/public-key bindings, grant states, process PIDs/start times, daemon IDs, module spawn nonces, client epochs, and fencing epochs;
- fault request, action ID/episode, owner, target, activation evidence, heal evidence, ptrace transcript digest, host-witness attestation, and Chaos Mesh object identity/status;
- evidence-template digest, append-only binding root/log, closed source intervals, exact consumed witness-slot cardinalities, assertion-consumption map, workload operation IDs, strategy IDs, settlements, guarded fsynced offsets, and barrier digests;
- federation origin-device keys, fed-store incarnations, monotonic sequences, and pre/post-C12 counter continuity when selected;
- monotonic and wall timestamps for correlation, without using wall time as correctness evidence;
- path, size, and hash entries for captured files other than `specimen.json` and any enclosing index;
- redaction report.

`specimen.json` never hashes itself and no index inside it or its directory encloses its own hash. After all specimens close, the external runner may create `campaign-manifest.json` to hash finalized specimen bytes and other campaign files; that post-finalization manifest explicitly excludes itself. Provenance files are copied byte-for-byte before indexing, including the exact GitHub API responses and downloaded archive digest rather than reconstructed claims.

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
- Kubernetes Pod, Event, PVC, Node, and Chaos Mesh resource status;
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

After reset, the runner requires a changed boot/node incarnation where applicable, installs and enrolls a fresh host-witness validity epoch through authenticated host control, and requires its privileged clean-host scan proving no campaign-labeled CRI container, process, cgroup, frozen subtree, namespace mount, loop device, device-mapper target, tc/nftables rule, executor/aimock/old-host-witness process, campaign witness key material, or attached chaos volume remains. The runner copies that witness's signed scan record containing prior failure ID, new boot/node identity, scanned resources, and zero residuals, then revokes its key and stops it through host control before clearing the durable marker and releasing the exclusive chaos lease. Conformance deliberately strands each resource class, removes the in-cluster cleanup path, and proves subsequent campaign admission remains blocked until the out-of-band reset and scan succeed.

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

Protected `.github/workflows/chaos-image-release.yml` is the only promotion path. It measures the harness checkout at `github.sha` without a recursive self-pin, verifies the exact policy bytes, checks every policy-pinned dependency at a full SHA, executes locked toolchains and the reviewed recipe, stages fixed outputs, and emits `source-lock.json` and `artifacts.json` before registry credentials are available. It publishes one `linux/amd64` runtime image, observes manifest/config digests, pulls by manifest digest, logs out, and reruns hashes and fixed probes with no secrets, network, or writable root. It independently pulls and verifies the policy-pinned single-platform pause manifest/config, includes the fixed host-witness binary, applies the exact-source ship gate, hashes chart/capability/scenario/workload inputs, and uploads one immutable GitHub Actions release-bundle artifact containing the post-push release manifest.

Promotion fails on any mutable dependency ref, source/policy mismatch, undeclared or symlinked path, recipe/toolchain drift, binary/model/probe mismatch, wrong ELF/platform, runtime or pause OCI index, pullback mismatch, host-witness mismatch, or incomplete workflow/artifact identity. GitHub records the protected run, attempt, successful conclusion, artifact ID, and artifact digest. Failed runs retain diagnostic artifacts but are ineligible for admission. Existing `.github/workflows/e2e.yml` deliberately remains a default-branch/latest-AFT drift and smoke gate; nothing it builds, downloads, caches, or reports can authorize a release.

### 16.2 Nightly Blacksmith

The authenticated external runner retrieves the protected GitHub release artifact, installs k3s, installs/enrolls root host-witness through local VM control, and drives provenance, calibration, admitted-epoch, and scenario phases of the same Helm chart used on Hetzner. It runs one deterministic instance of every required fault family, including a two-universe federation row when that capability is part of the image.

Blacksmith must first pass platform conformance proving:

- authenticated GitHub API verification of repository/workflow path/HEAD/run/attempt/conclusion/artifact ID/API digest, exact archive download, cache-byte comparison, and rejection of arbitrary local bundle or release-manifest authority;
- the exact acyclic raw-byte chain in section 6, including policy-byte binding, nonrecursive harness measurement, and rejection of a baked image digest, self-hash, caller-supplied provenance context, mutable dependency ref, altered serialized bytes, or mismatched pullback manifest;
- single-platform `linux/amd64` runtime and pause-image publication with exact policy/release repository, manifest, and config digests and rejection of tags, indexes, or platform ambiguity;
- runner-controlled root installation, byte verification, SSH/local launch, enrollment, key/certificate rotation and revocation of host-witness, plus rejection of witness process/key/boot/validity drift and loss of the containerd/host-control anchor;
- host-witness-direct containerd/rootfs/`/proc`/cgroup measurement rather than Pod status or image-local reports, with rejection of stale, missing, wrong-campaign/release/policy/node/container/config/pause/path/probe/mount/signature evidence;
- probe isolation with no provider credentials, service-account token, writable `/opt`, network, workloads, faults, or serving product spawn;
- immutable read-only product roots, `noexec` state/evidence mounts, no executable override, epoch admission before any `subc-core` spawn, inherited same-container module admission, and epoch invalidation for container/mount/path/symlink/write/undeclared-exec changes; C10's checker-specific held exec remains proven;
- separate admitted disposable calibration of threshold, budget, and declared reset window, zero-residual teardown, and runner-created scenario enablement before any campaign workload/fault;
- runner-provisioned executor key/mTLS credentials, immutable public-fingerprint binding, executor and receiver independent admission checks, and campaign failure on executor death or key drift;
- external-runner-only creation and post-death/specimen-close GC of digest-named campaign/calibration/scenario/epoch objects, plus denial of every in-cluster create/update/patch/delete;
- pinned Chaos Mesh CRDs and daemon operation with the k3s containerd socket;
- `container-kill` removes every old stack-container PID while the workload container survives;
- process, container, and pod `InjectionGuardProven` cuts: exact participant stop/freeze, post-cut fsync and target-local incomplete-execution/no-completion or quiescence revalidation, target activation while the cut stays held, verified resume on abort/heal, and no post-cut C12 participant writes;
- zero-grace PodChaos, host-witness CRI/cgroup death attestation, PVC continuity, and evidence upload;
- the sole grant CAS graph `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed`, including no pre-authorization grant, non-deliverable pending retries that cannot bypass C07, atomic preparation checks, exact duplicate matching, phantom-grant reclamation after death, and rejection of fake, stale, wrong-admission, wrong-term, wrong-pod, or wrong-container grants;
- executor acquisition terms from exact Lease UID/unique holder/transitions, rejection after holder change, and a deliberate dual-executor/force-delete attempt proving the second Pod stays non-Ready, no owner recreates the admitted executor, no effect occurs after identity drift, and the campaign enters external host reset;
- StressChaos CPU/memory activation, target-local probes, and zero `memory.events.oom_kill` delta through heal for bounded pressure;
- shared PID visibility without assuming `stackd` is PID 1;
- causal ptrace `exit_group(0)` and subc-core thread/fork/vfork/clone/exec/exit transcripts on the actual architecture, seccomp, and Yama configuration; C10 must reach thread-group-complete `TraceCoverageProven`, capture an actual replacement spawned by a non-leader Tokio worker TID at the held exec stop, pass through non-target events without an ISO/health transition, and reach `TraceDisarmed` before proving the operator-restart child is untraced;
- real AFT slow-configure evidence with untruncated queued/running request identity captured losslessly from the action-bound raw log offset and joined to health metrics;
- C04's production AFT `read_magic` FIFO gate: unique action-path inode held by the exact AFT PID, route/correlation identity, live response-task delta, absent response, guarded stop, and post-heal FIFO cleanup;
- supervisor recovery-verb behavior, full black-box reset budget, a `BUD.shared` mixed crash-plus-health cycle that exhausts one counter, and C02T's ordered same-PID probe-miss -> Unresponsive -> causal health-restart chain;
- C08's complete daemon-log interval, exact action/path/PID binding, first `connection_file` watchdog failure with streak one inside the source-derived interval-plus-jitter-plus-deadline bound, and rejection when `WDG` is missing or points at another stage;
- `nsenter` store mount visibility, loop and device-mapper cleanup, real `ENOSPC`, measured delay activation, and unaffected evidence I/O;
- NetworkChaos CR activation plus a blocked target nonce and live control path;
- chaos-aimock arm/hold/release authorization/delivery behavior, abort from every nonterminal, C12 dead-handler abandonment plus exact-digest replacement delivery, controller restart while Held, per-generation C03/C06/C10 episodes, and crash-window recovery to exactly one of Delivered/Aborted/Abandoned/DeliveryAmbiguous with no redelivery;
- full federation identity tuple joins and fed-store incarnation/counter continuity across C12 PVC recovery;
- immutable nonzero symbolic witness slots, one-time CAS identity binding, complete closed-source scans, and rejection of missing, multiply bound, forbidden, unclassified, duplicate, or unconsumed evidence; mutation cases place an adverse record only in the raw authoritative stream and add an unmapped matrix assertion, and both must fail;
- identity-safe `AlreadyExists` adoption and UID/resource-version-preconditioned delete handling through the sole effect-executor;
- the negative-RBAC matrix in section 17;
- controller restart replay for deterministic Kubernetes names, receiver journals, barriers/cuts, fencing grants, repeated subactions, and every failure-cleanup state without duplicate injection;
- paused-old-holder release after a newer executor acquisition heals an effect, proving executor/receiver high-water rejection prevents reactivation;
- exhaustive `QuarantineProven` containment, plus campaign-level `InfrastructureFailed` for every missing containment group;
- out-of-band host quarantine admission: a stale active-campaign marker and stranded CRI/cgroup, frozen subtree, ptrace, mount/loop/device-mapper, network-rule, and executor cases each block the next campaign until runner reset and a signed zero-residual host scan.

These are implementation acceptance tests, not permanent skips. If the runner cannot provide a required primitive, the affected conformance architecture returns to design review. It does not silently downgrade to a green bare-process subset.

### 16.3 Hetzner soak

The standing Ubuntu 24.04 Hetzner soak host runs k3s with persistent volume roots under the durable CortexKit data path. For each campaign the external runner verifies, installs, enrolls, and later revokes the root host-witness through authenticated SSH. Its address is deployment configuration, not repository documentation. A seeded campaign runs for a configured duration and schedules faults at eligible workload events across the fleet.

Soak combines:

- deterministic aimock episodes for exact oracles;
- free-provider traffic for realistic remote failure input;
- randomized module, process, pressure, storage, network, daemon, and pod faults;
- periodic baseline controls with no fault;
- continuous invariant checking and specimen finalization.

A soak pass requires zero invariant violations. Provider unavailability is not itself a violation when it is classified honestly and the stack remains recoverable.

## 17. Security, trust, and containment

Provenance trust is deliberately narrow and sequential: reviewed policy/recipe and protected workflow; authenticated GitHub API run/artifact metadata and digest; release builder only until OCI digest emission; GitHub's authenticated artifact service for exact release-bundle bytes; authenticated external runner and runner-owned state; registry content addressing; authenticated SSH/local root host control plus the local containerd socket; enrolled host-witness processes; and runner-provisioned campaign mTLS and executor generation keys. There is no Sigstore/OIDC dependency. Local manifests/bundles, YAML, tags, default branches, Pod status, image-local output, agents, and controller remain outside this authority chain. Registry identity is measured first from buildx/registry and then by host-witness from containerd; it is never accepted from campaign input or Pod status.

Every source, output, runtime, manifest, host-witness, and probe path and every probe argv/timeout comes only from reviewed `chaos/runtime-image.v1.yaml`. Release and host-witness use `lstat` plus `realpath` containment and reject absolute escapes, traversal, symlinks, undeclared IDs, non-regular files, mode mismatches, and any probe override. Serving image roots and `/opt` are read-only; state/evidence mounts are `noexec`; launcher configuration cannot override executable paths. The workflow's profile, target, compiler, and source association are measured protected-execution facts, not cryptographic claims about arbitrary bytes.

- A privileged in-pod agent is stack-root-equivalent but cannot attest provenance, death, or admission. `stackd` and `subc-core` are trusted only to launch fixed premeasured executables after epoch admission; compromise, path bypass, or undeclared exec by either invalidates that epoch and the campaign. Compromise of an agent, host-witness, executor key, or runner host-control channel invalidates the campaign.
- External provider credentials exist only in `platform-real`, which has no agent and no shared PID namespace. The Secret is mounted as a restrictive file only into the stack container, never injected through argv or environment. Process and storage profiles use chaos-aimock and never mount it.
- Provider credentials are ephemeral, referenced by Secret name, and absent from Helm values, repository files, and specimens.
- The runner provisions the campaign mTLS CA and leaf certificates for controller, executor, agents, stackd, workload receiver, chaos-aimock, and host-witness. Every control request carries exact campaign/release/policy/admission digests, runner-signed admission capabilities and validity epoch, executor acquisition token, action ID, evidence-template and binding-root digests, and request digest and is independently rejected or deduplicated. Host-witness additionally requires its runner enrollment and host-control channel; mTLS alone cannot enroll it. Chaos-aimock's provider port is separate. `stackd` uses a projected audience-bound token plus its ephemeral incarnation signature for grants. NetworkPolicy is defense in depth, never the loopback or admission gate.
- The controller and effect-executor use separate service accounts. The controller is observation-only except for its Lease. The non-restarting executor alone holds the mutation allowlist and read-only mounted generation key. Neither has wildcard access, `pods/exec`, Secret reads, workload-controller mutation, or node mutation. Host-witness has no Pod, service account, Kubernetes RBAC, or DaemonSet lifecycle.

| Identity | API group | Resource | Verbs | Scope/purpose |
| --- | --- | --- | --- | --- |
| controller | `chaos-mesh.org` | `podchaos`, `stresschaos`, `networkchaos` | `get,list,watch` | observe exact chaos namespace |
| controller | core | `pods`, `pods/status`, `persistentvolumeclaims`, `events` | `get,list,watch` (`pods/status`: `get`) | operational identity/status/evidence observation only; never image provenance |
| controller | core | digest-named campaign/calibration/scenario/epoch admission `configmaps` | `get` | observe exact external-runner admission objects only |
| controller | `coordination.k8s.io` | `leases` | `create,get,watch,update,patch` | controller leadership lease only |
| controller | `networking.k8s.io` | `networkpolicies` | `get,list,watch` | quarantine proof only |
| effect-executor | `chaos-mesh.org` | `podchaos`, `stresschaos`, `networkchaos` | `create,get,list,watch,delete` | exact chaos namespace, journaled effects only |
| effect-executor | core | `pods`, `pods/status` | `get,list,watch,delete` (`pods/status`: `get`; `pods/delete`: quarantine only) | effect identity and proven quarantine death |
| effect-executor | `networking.k8s.io` | `networkpolicies` | `create,get,list,watch,delete` | exact-selector quarantine only |
| effect-executor | `coordination.k8s.io` | `leases` | `get,watch` | validate exact UID/holder/transitions/renewal before executor-term advance |
| effect-executor | `authentication.k8s.io` | `tokenreviews` | `create` | cluster-scoped stackd token authentication |
| effect-executor | core | exact digest-named admission `configmaps` | `get` | independently gate readiness and every effect/grant |
| stackd | all | all resources, including admission `configmaps` | none | projected audience token is for executor TokenReview only; immutable admission is runner-anchored data |
| fault-agent | all | all resources, including admission `configmaps` | none | mTLS process/file/store receiver; hints only |
| workload | all | all resources, including admission `configmaps` | none | mTLS workload receiver only |
| chaos-aimock | all | all resources, including admission `configmaps` | none | mTLS control/data service only |
| preflight probe | all | all resources, including admission `configmaps` | none | no service-account token |
| host-witness | all | all resources | not applicable | root host process outside Kubernetes; no service account |
| external runner | core | digest-named admission `configmaps` | `create,get,delete` | authenticated out-of-cluster authority; delete only after GC prerequisites |
| external runner | core, apps, batch, RBAC, networking, storage | exact reviewed chart/namespace/node-reset resources | install/observe/delete as required | out-of-cluster campaign install, evidence, and reset credential; never delegated in cluster |
| Chaos Mesh controller/daemon | pinned upstream chart groups | chart-declared fault/runtime resources | pinned chart allowlist | dedicated-cluster fault implementation; zero admission-ConfigMap verbs |

Negative-RBAC conformance exercises every in-cluster identity. Only controller and executor receive narrow `get` for exact admission names; all others have zero admission verbs, and every service account is denied admission create/update/patch/delete. Controller and executor are denied Secret reads, `pods/exec`, node mutation, wildcard access, and workload-controller mutation. Kubernetes RBAC scopes executor pod deletion to the chaos namespace; executor policy requires durable `QuarantineRequested` for the exact universe/action. Only the authenticated external runner can create admission objects, and it deletes obsolete epoch objects only after host-witness death proof, specimen close, and durable GC tombstone.
- Capability sets, seccomp policy, device access, service-account token mounts, and PID-namespace mode are static per security profile and recorded in the specimen. Pods are recreated when profiles change.
- Faultable mounts target disposable test state only. Host roots, controller state, and evidence volumes are never fault targets.
- Chaos Mesh namespace filtering is enabled, and every selector resolves to exact pod names or ordinals before injection. Its containerd-socket DaemonSet is the highest-privilege dependency and is confined to the dedicated chaos cluster.
- The dedicated chaos cluster is the containment boundary. Compromise of a privileged agent, host-witness, or Chaos Mesh daemon invalidates the campaign; no evidence produced after that compromise can restore trust within the same campaign.

## 18. Current gap and implementation layout

### 18.1 Current gap

The repository does not yet implement this design:

- Current CI builds subc-core and Broca, downloads AFT, and does not build Synapse or federation into a stack image.
- Magic Context is locally exercised by `transform-spine`, but its required-binary gate is not part of the current CI ship gate.
- `Rig` owns only the daemon process, captures limited stderr in memory, stores its run under a temporary directory, and deletes that directory on stop.
- Supervised module PIDs, process epochs, durable logs, cgroup state, and Kubernetes state are not exposed by reusable harness objects.
- Existing client wrappers contain duplicated parsers and fixed timing assumptions that the chaos layer must not copy.
- No current workflow uploads a complete failure specimen.
- No current reviewed `runtime-image.v1.yaml`, measured source-lock/artifacts generator, protected GitHub release artifact and API verifier, authenticated external campaign authority, runner-installed host-witness, rooted executor key/CA provisioning, independent runtime measurement, calibration phase, or runner-created admission object exists.
- No current durable effect-executor, symbolic-evidence compiler, injection-cut receiver, or quarantine containment implementation exists.
- Current `src/aimock-module.ts` and `src/aimock-server.ts` wrappers are stateless and have no action-bound latch, control journal, PVC state, or restart-failure oracle. They do not satisfy sections 5.5, 10.3, 10.6, 10.10, or 10.12.

The design therefore makes no claim that current green tests cover any chaos row.

### 18.2 Planned layout

The planned code surfaces are:

```text
chaos/
└── runtime-image.v1.yaml # reviewed source/build/path/probe policy
src/chaos/
├── release/             # measured source/artifact and post-push release manifests
├── campaign-runner/     # GitHub retrieval, campaign binding, host control, and admission
├── host-witness/        # root host binary for containerd/rootfs/proc/cgroup evidence
├── preflight/           # dedicated no-network probe containers and calibration
├── controller/          # admitted persisted scenario state machine
├── executor/            # stale-acquisition-fenced Kubernetes effects and generation grants
├── agent/               # process, file, port, and store injectors
├── stackd/              # stack-container parent and startup fencing
├── workload/            # deterministic and free-provider drivers
├── aimock/              # durable control journal and action-bound response latches
├── checkers/            # invariant implementations
├── specimen/            # append-only event and snapshot writers
├── kubernetes/          # Chaos Mesh and pod/PVC client
└── schema/              # scenario, capability, event, and specimen types
```

Existing `Rig`, client parsing, route binding, nonce, cursor replay, and durable status logic are reused through shared abstractions rather than copied into a second harness. The stateless aimock wrappers remain for ordinary E2E tests; the planned chaos-aimock control plane wraps the same response engine behind the section 5.5 journal/latch contract. The current bare-process E2E tests remain fast component-spine gates; the chaos controller becomes the system-failure layer.

## 19. Implementation plan and validation gates

### 19.1 Gate and implementation order

1. An Athena council re-audits this revision. Every Critical, High, Medium, and Low provenance/admission finding is closed in design; none is deferred. SUBCONSCIOUS then re-approves corrected invariants and shipped-state mappings, and Oracle closes the authority architecture. No production implementation or cloud credential request precedes those gates.
2. Implement hand-reviewed `chaos/runtime-image.v1.yaml`, its closed schema, nonrecursive harness measurement at `github.sha`, full-SHA dependency pins, exact pause runtime policy, fixed host/product paths, source-lock/artifact/policy byte joins, containment checks, and negative fixtures.
3. Implement protected `chaos-image-release.yml` and authenticated GitHub artifact consumption: locked builds, single-platform runtime/pause verification, pullback, isolated probes, exact-source gate, fixed host-witness binary, immutable bundle upload, API run/artifact verification, exact download hashing, cache validation, and rejection of local-manifest authority. Keep `e2e.yml` non-promotable.
4. Implement runner-owned SSH/local host control, fixed root host-witness installation, per-campaign key/certificate enrollment/rotation/revocation, direct containerd/rootfs/`/proc`/cgroup measurement, campaign CA, executor generation-key provisioning, active marker, admissions, GC tombstones, and quarantine.
5. Implement dedicated no-network probe containers, immutable container-epoch admission before any serving product spawn, same-container process evidence without per-PID admission, disposable admitted calibration with declared reset window and zero-residual teardown, and final scenario enablement.
6. Implement executor/receiver independent admission checks and the sole `AwaitingIncarnationAttestation -> AwaitingSpawnRelease -> ReleaseAuthorized -> Prepared -> Delivered -> Consumed` CAS graph before the admitted scenario controller, evidence compiler, fault receivers, checkers, and specimens.
7. Run the platform and behavior spikes below. Only after provenance, calibration, one complete single-universe scenario, and all negative admission conformance pass does the chart scale to the two-universe soak baseline.

### 19.2 Acceptance criteria

1. Golden and mutation tests prove authenticated GitHub API run/artifact response -> API digest -> exact downloaded bundle -> extracted release-manifest bytes, then active marker -> campaign -> release -> OCI plus policy/source-lock/artifacts/chart bytes -> layers. A local bundle/manifest or stale cache cannot replace the API root. No file hashes itself, and changing any serialized byte breaks its binding.
2. Release tests reject recursive harness pins, mutable dependency refs, dirty/wrong trees, policy drift, undeclared IDs, path escape/traversal/symlink/non-regular files, path/probe overrides, wrong profile/target/toolchain/ELF, fictitious model fields, recipe/pullback mismatch, runtime or pause tag/index/platform/config mismatch, host-witness mismatch, and incomplete GitHub workflow/artifact identity.
3. Campaign tests prove fixed root host-witness installation through authenticated host control, binary/process/key/boot/validity enrollment, direct containerd/rootfs/`/proc`/cgroup measurement, rotation/revocation, and admission invalidation. Missing, stale, image-local, unsigned, wrong-node/container/campaign/release/policy/pause/path/probe/mount/witness evidence fails closed.
4. Lifecycle/RBAC tests prove no product loopback endpoint exists before container-epoch admission; read-only `/opt`, `noexec` state/evidence, fixed launcher paths, and epoch invalidation reject writable/symlink/override/mount/container/undeclared-exec changes. Same-container module replacements inherit epoch admission with evidence only. Executor and every receiver independently reject missing/revoked admission, all in-cluster identities have zero admission mutation verbs, and only controller/executor have narrow exact-name `get`.
5. Specimen tests prove every exact provenance byte listed in section 14—including policy, GitHub responses, bundle, release, chart/values, source-lock/artifacts, campaign/active marker, witness enrollment/revocation, all admissions/capabilities, executor-key binding, runtime reports, GC and applicable quarantine/clean-host records—is copied and indexed only by path/size/hash. `specimen.json` and the post-finalization campaign manifest never hash themselves.
6. Blacksmith k3s proves every platform primitive listed in section 16.2, including injection cuts, exact Lease-acquisition/executor-term fencing with no in-campaign executor replacement, thread-group-complete subc-core ptrace coverage, non-leader-worker replacement capture, transparent non-target passthrough, and verified disarm before recovery.
7. A local single-universe spike proves one complete state machine: external admission, mid-turn module `SIGKILL`, durability barrier, progress-impossible injection cut, final target-local Held/Active/no-completion revalidation, activation while publishers remain stopped, verified resume, honest settlement, in-band heal, original-client recovery, and a symbolic-slot/closed-source durable specimen with exact witness cardinality. A focused C10 spike separately proves trace bootstrap convergence, every automatic generation guard, the optional launch-time traced-launcher hardening, and trace disarm.
8. A pod-kill spike proves pre-dispatch chaos-aimock arming, held-response controller restart, whole-pod frozen final cut with no post-cut writes, dead-handler abandonment, exact-digest replacement delivery, host-witness death/root evidence, fresh container-epoch admission, and the no-grant-before-`ReleaseAuthorized` executor CAS through `Consumed`. Separate abort-from-Armed/Held/ReleaseAuthorized, every `DeliveryStarted` crash window, and chaos-aimock-restart cases must reach an exact containment terminal, fail closed where ambiguous, preserve the journal, and never redeliver.
9. An AFT FD spike uses the daemon structured raise log and a real multi-root workload to prove the original low-soft-limit regression.
10. A storage spike proves mount-namespace entry, real `ENOSPC`, device-mapper delay plus same-mount sync latency, target isolation, cleanup, and evidence-volume separation.
11. A controller-restart suite interrupts deterministic Kubernetes creates/deletes, executor acquisition advancement, receiver-journal actions, every generation-grant state, injection guards, C12 barriers, repeated subactions, and every success/failure-cleanup state. It releases paused old holders after a newer acquisition heals, proves identity-safe adoption/deletion or `QuarantineProven` without reinjection, and forces each missing quarantine group plus snapshot/evidence/finalization failure to its declared campaign or scenario terminal. A separate executor-failure suite proves there is no replacement/replay path: exit, force deletion, API ambiguity, lock loss, or a second-Pod attempt stops the campaign, writes the external host marker, and blocks admission until runner reset/scan.
12. Compromise or identity drift of stackd/subc-core, privileged agent, host-witness, executor key, runner host-control channel, or runtime evidence invalidates the campaign; no in-cluster hint can restore trust. Checker/scenario mandatory sets and no-retry semantics remain unchanged.
13. Calibration tests prove only manifest-declared supervisor threshold/budget/reset-window actions run in the separately stored admitted universe, teardown reaches zero residuals before scenario enablement, and drift blocks all scenarios. C01 separately proves low-limit intent persistence, stackd-only container-root attestation, epoch admission, grant release, and only then non-retroactive low-limit product boot.

## 20. Platform references

The Kubernetes and Chaos Mesh decisions above are grounded in their current official contracts:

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
