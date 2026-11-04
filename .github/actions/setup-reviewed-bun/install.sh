#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

for command in curl install mktemp python3 sha256sum stat timeout uname unzip; do
  command -v "$command" >/dev/null 2>&1 || {
    printf 'reviewed Bun installer requires %s\n' "$command" >&2
    exit 1
  }
done

[[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]] || {
  printf 'reviewed Bun installer only supports linux-x64\n' >&2
  exit 1
}

: "${GITHUB_ACTION_PATH:?GITHUB_ACTION_PATH is required}"
: "${GITHUB_PATH:?GITHUB_PATH is required}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
[[ "$RUNNER_TEMP" == /* && -d "$RUNNER_TEMP" ]] || {
  printf 'RUNNER_TEMP must be an existing absolute directory\n' >&2
  exit 1
}

policy_path="$GITHUB_ACTION_PATH/../../../chaos/reviewed-toolchain-pins.json"
[[ -f "$policy_path" ]] || {
  printf 'reviewed Bun policy is missing: %s\n' "$policy_path" >&2
  exit 1
}

work_dir="$(mktemp -d "$RUNNER_TEMP/reviewed-bun-work.XXXXXX")"
install_root="$(mktemp -d "$RUNNER_TEMP/reviewed-bun-install.XXXXXX")"
succeeded=false
# `succeeded` is set only after the last step. Under bash 3.2, a `set -u` abort reaches
# this EXIT trap with $? = 0, so a 0 without `succeeded` is turned into a failure.
cleanup() {
  local rc=$?
  rm -rf -- "$work_dir"
  if [[ "$succeeded" != true ]]; then
    rm -rf -- "$install_root"
    if [[ "$rc" -eq 0 ]]; then rc=1; fi
  fi
  exit "$rc"
}
trap cleanup EXIT

python3 - "$policy_path" >"$work_dir/pin-values" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as handle:
    document = json.load(handle)
if set(document) != {"schemaVersion", "bun"} or document.get("schemaVersion") != "chaos.reviewed-toolchain-pins/v1":
    raise SystemExit("invalid reviewed toolchain policy document")
bun = document.get("bun")
expected = {
    "version", "revision", "target", "archiveUrl", "archiveSha256", "archiveMember",
    "binarySha256", "maxArchiveBytes", "maxBinaryBytes",
}
if not isinstance(bun, dict) or set(bun) != expected:
    raise SystemExit("invalid reviewed Bun policy fields")
for key in ("version", "revision", "target", "archiveUrl", "archiveSha256", "archiveMember", "binarySha256"):
    value = bun[key]
    if not isinstance(value, str) or not value or "\n" in value or "\r" in value:
        raise SystemExit(f"invalid reviewed Bun {key}")
for key in ("maxArchiveBytes", "maxBinaryBytes"):
    value = bun[key]
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise SystemExit(f"invalid reviewed Bun {key}")
for key in ("version", "revision", "target", "archiveUrl", "archiveSha256", "archiveMember", "binarySha256", "maxArchiveBytes", "maxBinaryBytes"):
    print(bun[key])
PY

mapfile -t pin_values <"$work_dir/pin-values"
[[ "${#pin_values[@]}" -eq 9 ]] || {
  printf 'reviewed Bun policy did not produce the exact pin set\n' >&2
  exit 1
}
version="${pin_values[0]}"
revision="${pin_values[1]}"
target="${pin_values[2]}"
archive_url="${pin_values[3]}"
archive_sha256="${pin_values[4]}"
archive_member="${pin_values[5]}"
binary_sha256="${pin_values[6]}"
max_archive_bytes="${pin_values[7]}"
max_binary_bytes="${pin_values[8]}"

[[ "$target" == "linux-x64" ]] || exit 1
[[ "$archive_sha256" =~ ^[a-f0-9]{64}$ && "$binary_sha256" =~ ^[a-f0-9]{64}$ ]] || exit 1
[[ "$max_archive_bytes" =~ ^[1-9][0-9]*$ && "$max_binary_bytes" =~ ^[1-9][0-9]*$ ]] || exit 1

archive_path="$work_dir/bun.zip"
candidate_path="$work_dir/bun"
# --retry covers transient upstream failures (a 503 from the release CDN reddened an otherwise
# green run) without weakening anything: the archive and binary are both checked against pinned
# SHA-256 digests below, so a retry can only produce the reviewed bytes or fail. --retry-all-errors
# is required because 503 is not in curl's default retryable set when --fail is set.
curl --fail --location --proto '=https' --tlsv1.2 \
  --retry 5 --retry-delay 2 --retry-all-errors \
  --connect-timeout 15 --max-time 120 --max-filesize "$max_archive_bytes" \
  --output "$archive_path" "$archive_url"
archive_size="$(stat -c '%s' "$archive_path")"
[[ "$archive_size" -le "$max_archive_bytes" ]] || {
  printf 'reviewed Bun archive exceeds its byte bound\n' >&2
  exit 1
}
printf '%s  %s\n' "$archive_sha256" "$archive_path" | sha256sum --check --strict -

archive_listing="$(timeout 15s unzip -Z1 "$archive_path")"
archive_directory="${archive_member%/*}/"
[[ "$archive_listing" == "$archive_directory"$'\n'"$archive_member" ]] || {
  printf 'reviewed Bun archive contains an unexpected member set\n' >&2
  exit 1
}

file_blocks="$(( (max_binary_bytes + 1023) / 1024 ))"
(
  ulimit -f "$file_blocks"
  timeout 30s unzip -p "$archive_path" "$archive_member" >"$candidate_path"
)
binary_size="$(stat -c '%s' "$candidate_path")"
[[ "$binary_size" -gt 0 && "$binary_size" -le "$max_binary_bytes" ]] || {
  printf 'reviewed Bun binary violates its byte bound\n' >&2
  exit 1
}
printf '%s  %s\n' "$binary_sha256" "$candidate_path" | sha256sum --check --strict -
chmod 0755 "$candidate_path"
[[ "$("$candidate_path" --version)" == "$version" ]] || {
  printf 'reviewed Bun version output does not match policy\n' >&2
  exit 1
}
[[ "$("$candidate_path" --revision)" == "$revision" ]] || {
  printf 'reviewed Bun revision output does not match policy\n' >&2
  exit 1
}

install_dir="$install_root/bin"
install -d -m 0755 "$install_dir"
install -m 0755 "$candidate_path" "$install_dir/bun"
printf '%s  %s\n' "$binary_sha256" "$install_dir/bun" | sha256sum --check --strict -
[[ "$("$install_dir/bun" --version)" == "$version" && "$("$install_dir/bun" --revision)" == "$revision" ]] || {
  printf 'installed Bun identity changed after installation\n' >&2
  exit 1
}
printf '%s\n' "$install_dir" >>"$GITHUB_PATH"
succeeded=true
