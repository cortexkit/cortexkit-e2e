#!/usr/bin/env bash
set -euo pipefail

# Keep check bodies identical to CI. The workflow contract test audits the bodies,
# including the package-script expansion that is split between the two phases.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
mode="${1:---all}"
case "$mode" in
  --all|--phase-1|--remote-rust|--remote-linux) ;;
  *) echo "Usage: bun run gate [--phase-1|--remote-rust|--remote-linux]" >&2; exit 2 ;;
esac
if [ "$#" -gt 1 ]; then echo "Only one gate mode may be selected" >&2; exit 2; fi
mkdir -p target/scratch
scratch="$(mktemp -d "$root/target/scratch/gate.XXXXXX")"
results="$scratch/main.results"
remote_log="$scratch/remote.log"
touch "$results" "$remote_log"
failed=0
export GITHUB_SHA="${GITHUB_SHA:-$(git rev-parse HEAD)}"
export GATE_SCRATCH="$scratch"

# Under bash 3.2 (macOS's /bin/bash), `set -u` aborting on an unbound variable runs this
# EXIT trap with $? = 0, so the gate would report success having run only part of its
# checks. Every intended exit sets `finished=1` first; a 0 without it is turned into a
# failure. Nonzero statuses pass through unchanged.
finished=0
summary() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -eq 0 ] && [ "$finished" != 1 ]; then
    echo "Gate stopped before finishing (a shell error ended it); treating as failure." >&2
    rc=1
  fi
  echo
  echo "Gate summary (SKIP means not covered, not passed):"
  local file name result duration
  for file in "$scratch"/*.results; do
    while IFS=$'\t' read -r name result duration; do
      printf 'gate-result\t%s\t%s\t%ss\n' "$name" "$result" "$duration"
    done < "$file"
  done
  # Motor streams the remote summary; replay it here so the final summary also
  # contains the individual remote checks, not just the job's exit status.
  while IFS= read -r line; do
    case "$line" in gate-result$'\t'*) printf '%s\n' "$line" ;; esac
  done < "$remote_log"
  echo "Gate logs: $scratch"
  exit "$rc"
}
trap summary EXIT

skip_reason() {
  case "$1" in
    always) return 1 ;;
    root)
      if [ "$(id -u)" -eq 0 ] && command -v sudo >/dev/null 2>&1; then return 1; fi
      if sudo -n true 2>/dev/null; then return 1; fi
      echo "runner cannot execute CI's sudo listener harness; no root is simulated" ;;
    rig)
      if [ -n "${SUBC_CORE_BIN:-}" ] && [ -x "$SUBC_CORE_BIN" ] && [ -n "${AFT_BIN:-}" ] && [ -x "$AFT_BIN" ]; then return 1; fi
      echo "remote snapshot needs Linux SUBC_CORE_BIN and AFT_BIN; local binaries cannot run on Linux" ;;
    c03)
      if [ -n "${SUBC_CORE_BIN:-}" ] && [ -x "$SUBC_CORE_BIN" ] && [ -n "${AFT_BIN:-}" ] && [ -x "$AFT_BIN" ] && [ -n "${BROCA_MODULE_BIN:-}" ] && [ -x "$BROCA_MODULE_BIN" ] && [ -n "${BROCA_SESSION_BIN:-}" ] && [ -x "$BROCA_SESSION_BIN" ]; then return 1; fi
      echo "C03 needs Linux subc, Broca module/session and AFT binaries, absent from an e2e-only snapshot" ;;
    k3s)
      if [ "${CKE2E_GATE_K3S:-0}" = 1 ]; then return 1; fi
      if ! git cat-file -e origin/master^{commit} 2>/dev/null; then return 1; fi
      if ! git diff --quiet origin/master HEAD -- chaos/platform-versions.yaml src/chaos/schema/platform-dependencies.v1.schema.json; then return 1; fi
      echo "platform pins unchanged since origin/master, as in CI; CKE2E_GATE_K3S=1 forces it" ;;
    gitleaks)
      if command -v gitleaks >/dev/null 2>&1; then return 1; fi
      echo "gitleaks is not installed; CI runs this scan in the chaos foundation job" ;;
    cache)
      if [ "${CACHE_HIT:-}" = true ] && [ -d "${CKE2E_ARTIFACT_CACHE:-}/synapse" ]; then return 1; fi
      echo "GitHub's restored Synapse cache is unavailable; set CACHE_HIT=true only for an actual restored cache" ;;
    *) echo "Unknown prerequisite: $1" >&2; exit 2 ;;
  esac
}

check() {
  local group=$1 name=$2 prerequisite=$3 command reason start rc hour
  command="$(< /dev/stdin)"
  [ "$group" = "$active" ] || return 0
  [ "${only_check:-$name}" = "$name" ] || return 0
  # Recheck at suite startup in case the launch crossed the end of the window.
  if [ "$active" = local ] && [ "${CKE2E_GATE_ANY_HOUR:-0}" != 1 ]; then
    hour="$(TZ=Europe/Madrid date +%H)"
    if [ "$hour" -lt 1 ] || [ "$hour" -ge 8 ]; then
      echo "FAIL $name: refusing to start heavy local work outside 01:00–08:00 Europe/Madrid (CKE2E_GATE_ANY_HOUR=1 overrides)" >&2
      printf '%s\tFAIL(outside-window)\t0\n' "$name" >> "$results"
      failed=1
      return 0
    fi
  fi
  if reason="$(skip_reason "$prerequisite")"; then
    echo "SKIP $name: $reason"
    printf '%s\tSKIP\t0\n' "$name" >> "$results"
    return 0
  fi
  echo "START $name"
  start=$SECONDS
  # Do not call this shell in an `if`: bash would disable errexit throughout
  # compound check bodies and could turn an early failure into a passing check.
  set +e
  bash -euo pipefail -c "$command"
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    printf '%s\tPASS\t%s\n' "$name" "$((SECONDS - start))" >> "$results"
  else
    echo "FAIL $name (exit $rc)" >&2
    printf '%s\tFAIL(%s)\t%s\n' "$name" "$rc" "$((SECONDS - start))" >> "$results"
    failed=1
    if [ "$active" = fast ]; then exit "$rc"; fi
  fi
}

checks() {
check fast history always <<'CHECK'
set -euo pipefail
test "$(git rev-parse --is-shallow-repository)" = "false"
original=3cd333305918da3cffb5def7e10ea9756b589f72
resolved="$(jq -r --arg id "$original" '.[$id] // empty' chaos/commit-aliases.json)"
if ! [[ "$resolved" =~ ^[0-9a-f]{40}$ ]]; then
  echo "commit $original has no full commit id in chaos/commit-aliases.json" >&2
  exit 1
fi
if [ "$resolved" != "$original" ]; then echo "reading commit $original from $resolved"; fi
git show "$resolved:src/chaos/schema/active-campaign-marker.v1.schema.json" >/dev/null
git merge-base --is-ancestor "$resolved" "$GITHUB_SHA"
CHECK
check fast tracked-agent-files always <<'CHECK'
bash scripts/check-cortexkit-layout.sh
CHECK
check fast secret-scan gitleaks <<'CHECK'
bash scripts/scan-secrets.sh
CHECK
check fast typecheck always <<'CHECK'
node_modules/.bin/tsc --noEmit -p tsconfig.json
CHECK
check fast foundation-typecheck always <<'CHECK'
.github/chaos-foundation/node_modules/.bin/tsc --noEmit -p tsconfig.chaos-foundation.json
CHECK
check fast bootstrap-invariants always <<'CHECK'
bun run chaos:verify-bootstrap-v2-invariants
CHECK
check fast cargo-metadata always <<'CHECK'
cargo metadata --locked --format-version 1 > /dev/null
CHECK
check fast cargo-format always <<'CHECK'
cargo fmt --check
CHECK
# CI downloads and verifies k3s only when the platform pins moved (chaos-foundation.yml's
# platform-change step) or on a manual dispatch. The download takes over a minute, so the
# gate uses the same rule against origin/master, and forces it with CKE2E_GATE_K3S=1. An
# unknown base verifies rather than skips, as CI does. The output goes in this run's own
# scratch folder, because the verifier refuses to overwrite an existing file.
check fast k3s-pin k3s <<'CHECK'
bun scripts/verify-k3s-binary.ts --network --output "$GATE_SCRATCH/k3s-verified"
CHECK
check local cross-module always <<'CHECK'
bun run test
CHECK
check local foundation-bun always <<'CHECK'
bun scripts/run-chaos-foundation-bun-tests.ts
CHECK
check rust clippy always <<'CHECK'
cargo clippy --locked --workspace --all-targets -- -D warnings
CHECK
check rust chaos-wire always <<'CHECK'
cargo test --locked --workspace --profile full-suite
CHECK
check rust transport-helper always <<'CHECK'
cargo test --locked -p chaos-wire --features aimock-v3-transport-test-helper --test aimock_v3_transport
CHECK
check rust corpus always <<'CHECK'
cargo test --locked -p chaos-wire --features aimock-v3-corpus --test aimock_authority_v3 --bin generate_aimock_v3_fixture -- --test-threads=1
CHECK
check rust reachability always <<'CHECK'
bun scripts/probes/verify-authority-reachability-baseline.ts
CHECK
check rust listener-root root <<'CHECK'
harness=native/chaos-wire/src/aimock_v3_bun_listener_process_tests.rs
listener_expected=$(grep -c '^#\[ignore = "real-listener harness' "$harness")
test "$listener_expected" -gt 0
test "$listener_expected" -eq "$(grep -c '^#\[test\]' "$harness")"
expected=$(grep -R -h '^[[:space:]]*#\[ignore = "real-listener harness' native/chaos-wire/src | wc -l)
test "$expected" -ge "$listener_expected"
umask 077
sudo install -d -m 0755 /etc/cortexkit /run/cortexkit
sudo env "PATH=$PATH" bun build --compile --target=bun-linux-x64 src/chaos/aimock/production/listener/main.ts --outfile /usr/local/bin/chaos-aimock-listener
sudo env "PATH=$PATH" "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}" \
  cargo test --locked -p chaos-wire --lib --profile full-suite -- --ignored --test-threads=1 2>&1 | tee /tmp/listener-harness.log
test "${PIPESTATUS[0]}" -eq 0
grep -Eq "^test result: ok\. ${expected} passed; 0 failed;" /tmp/listener-harness.log
CHECK
check linux rig-signalling rig <<'CHECK'
CKE2E_REQUIRE_BINS=1 bun test tests/rig-teardown.test.ts tests/rig-orphan-reaper.test.ts
CHECK
check linux c03 c03 <<'CHECK'
bun run test:chaos:ci
CHECK
check linux fixture-cache cache <<'CHECK'
if [ "$CACHE_HIT" != "true" ]; then
  echo "expected the ship-gate fixture cache to be restored" >&2
  exit 1
fi
shopt -s globstar nullglob
sidecars=("$CKE2E_ARTIFACT_CACHE"/synapse/**/*.sha256)
if [ "${#sidecars[@]}" -ne 2 ]; then
  echo "expected two restored checksum sidecars, found ${#sidecars[@]}" >&2
  exit 1
fi
for sidecar in "${sidecars[@]}"; do
  mode="$(stat -c '%a' "$sidecar")"
  if (( 8#$mode & 8#222 )); then
    echo "expected restored sidecar to be read-only, found mode $mode: $sidecar" >&2
    exit 1
  fi
done
bash scripts/provision-synapse-fixtures.sh
CHECK
}

# These checks require CI-managed checkouts or artifacts, rather than this
# checkout's sources. Keep the limitations visible in every full-gate summary.
uncovered() {
  local reason=$4
  case "$3" in Build\ *) reason="gate tests placed builds, not sibling source at head; $reason" ;; esac
  echo "SKIP $1/$2/$3: $reason"
  printf '%s/%s/%s\tSKIP\t0\n' "$1" "$2" "$3" >> "$results"
}

limitations() {
uncovered e2e ship-gate 'Record resolved sibling commits' 'GitHub run metadata and the last-green ledger are not available locally'
uncovered e2e ship-gate 'Build ck-subc and the MCP gateway' 'prepare sibling binaries before the local suite; the gate does not rebuild floating siblings'
uncovered e2e ship-gate 'Build Broca binaries' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build engram' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build insula' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build basal module and worker' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build astrocyte' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build prefrontal' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build striatum' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build thalamus' 'prepare sibling binaries before the local suite; private Git dependencies require credentials'
uncovered e2e ship-gate 'Build Synapse binaries' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build callosum module' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build claustrum' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build fusiform' 'prepare sibling binaries before the local suite'
uncovered e2e ship-gate 'Build Magic Context module' 'prepare the reviewed-version binary before the local suite; CI version probe is not rerun here'
uncovered e2e ship-gate 'Report sibling build failures' 'GitHub per-step build outcomes do not exist locally; missing required binaries fail the local suite'
uncovered e2e ship-gate 'Compare sibling commits with last green run' 'GitHub run outcome and the last-green ledger are not available locally'
uncovered chaos-foundation private-source-access 'Read and validate reviewed source pins' 'privileged dispatch job uses a separate immutable sibling checkout layout'
uncovered chaos-foundation private-source-access 'Record and verify immutable checkout provenance' 'local floating sibling checkouts are not the reviewed immutable checkouts'
uncovered chaos-foundation private-source-access 'Verify the reviewed pins compile together' 'needs six separate sibling checkouts at reviewed SHAs; the gate never rewrites local sibling checkouts'
}

if [ "$mode" = --remote-rust ] || [ "$mode" = --remote-linux ]; then
  if [ "$(uname -s)" != Linux ]; then
    echo "Remote modes run only on the Linux build server" >&2
    exit 2
  fi
  active=rust
  checks
  if [ "$mode" = --remote-linux ]; then active=linux; checks; fi
  finished=1
  exit "$failed"
fi

active=fast
checks
if [ "$mode" = --phase-1 ]; then finished=1; exit 0; fi

limitations
hour="$(TZ=Europe/Madrid date +%H)"
local_allowed=1
if [ "${CKE2E_GATE_ANY_HOUR:-0}" != 1 ] && { [ "$hour" -lt 1 ] || [ "$hour" -ge 8 ]; }; then
  echo "Refusing local heavy suites: Europe/Madrid hour $hour is outside 01:00–08:00. Set CKE2E_GATE_ANY_HOUR=1 to override." >&2
  printf 'local-heavy-window\tFAIL(outside-window)\t0\n' >> "$results"
  local_allowed=0
  failed=1
fi

# Start all three jobs before waiting. Each child owns its result file.
# Optional CKE2E_GATE_LINUX_* values name inputs already present on the runner;
# never forward local macOS binary paths as though they were Linux executables.
# ck motor run refuses `--env` for variables it doesn't forward ("set it inside the command
# instead"), so the job's variables go to `env` at the front of the remote command.
remote_env=(env CKE2E_CHAOS_FOUNDATION_LINUX=required)
for name in SUBC_CORE_BIN AFT_BIN BROCA_MODULE_BIN BROCA_SESSION_BIN CK_BIN CKE2E_ARTIFACT_CACHE CACHE_HIT; do
  variable="CKE2E_GATE_LINUX_$name"
  value="${!variable-}"
  if [ -n "$value" ]; then remote_env+=("$name=$value"); fi
done
(
  start=$SECONDS
  # A job "refused before start" (runner_full, broker unreachable) never ran, so retrying
  # it is safe, up to three tries. The job asks for 8 cores, about what a full workspace
  # build and test keeps busy: a job holds every core it asks for for its whole run, so
  # a bigger request only makes other jobs wait. If every try is refused, report
  # NOT-RUN, not FAIL: no Rust check ran, and none failed.
  rc=200
  for attempt in 1 2 3; do
    : > "$remote_log"
    set +e
    ck motor run --platform linux --vcpus 8 --timeout 7200 --cwd "$root" -- "${remote_env[@]}" bash scripts/gate.sh --remote-linux 2>&1 | tee -a "$remote_log"
    rc=${PIPESTATUS[0]}
    set -e
    if [ "$rc" -ne 200 ] || ! grep -q 'refused before start' "$remote_log"; then break; fi
    sleep 30
  done
  if [ "$rc" -eq 0 ]; then status=PASS
  elif [ "$rc" -eq 200 ]; then status="NOT-RUN(refused before start)"
  else status="FAIL($rc)"
  fi
  printf 'remote-linux-job\t%s\t%s\n' "$status" "$((SECONDS - start))" >> "$scratch/job.results"
  exit "$rc"
) &
remote_pid=$!
local_pids=()
if [ "$local_allowed" -eq 1 ]; then
  for suite in cross-module foundation-bun; do
    (
      results="$scratch/$suite.results"
      active=local
      only_check="$suite"
      export CKE2E_REQUIRE_BINS=1 CKE2E_REQUIRE_DOCKER=1
      checks
      exit "$failed"
    ) &
    local_pids+=("$!")
  done
fi
if ! wait "$remote_pid"; then failed=1; fi
for pid in ${local_pids[@]+"${local_pids[@]}"}; do
  if ! wait "$pid"; then failed=1; fi
done
finished=1
exit "$failed"
