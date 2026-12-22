#!/usr/bin/env bash
# Checks out the sources in chaos/reviewed-source-pins.json at their exact commits, records
# their provenance, and checks that they still compile together.
#
# This runs only on the maintainer's computer. The pinned Broca commit is in a private
# repository (chaos/source-fetch-aliases.json names it), and the public workflows hold no
# credential for it. Fetching uses whatever GitHub access git already has here.
#
# Usage: bash scripts/verify-reviewed-pins.sh <checkout-record.json to create>
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
record="${1:?usage: bash scripts/verify-reviewed-pins.sh <checkout-record.json to create>}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
GITHUB_OUTPUT="$work/pins" bun scripts/read-reviewed-source-pins.ts
pin() { sed -n "s/^$1=//p" "$work/pins"; }

# The repositories depend on each other through sibling paths, so they sit side by side.
sources="$work/sources"
checkout() {
  local directory=$1 url=$2 fetch_from=$3 sha=$4 tag=${5:-}
  git init --quiet "$sources/$directory"
  git -C "$sources/$directory" remote add origin "$url"
  git -C "$sources/$directory" fetch --quiet --no-tags --depth 1 "$fetch_from" \
    "$sha" ${tag:+"refs/tags/$tag:refs/tags/$tag"}
  git -C "$sources/$directory" checkout --quiet --detach "$sha"
}

# This commit is read from this checkout, so it doesn't have to be pushed yet.
self_url=https://github.com/cortexkit/cortexkit-e2e
self_sha="$(git rev-parse HEAD)"
checkout cortexkit-e2e "$self_url" "file://$root" "$self_sha"
specifications=("$self_url,$self_sha,$sources/cortexkit-e2e")
for name in subconscious broca synapse callosum commons magic_context; do
  repository="$(pin "${name}_repository")"
  sha="$(pin "${name}_sha")"
  tag="$(pin "${name}_tag")"
  url="$(jq -r --arg repository "$repository" '.[$repository] // $repository' chaos/source-fetch-aliases.json)"
  checkout "${name//_/-}" "$url" "$url" "$sha" "$tag"
  specifications+=("$repository,$sha,$sources/${name//_/-}${tag:+,$tag}")
done

# Recorded before the build, because the recorder refuses a checkout with ignored files in it.
# The maintainer's own git settings are left out: a URL rewrite there changes the origin git
# reports, and the recorder compares that with the pin.
env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_COUNT=0 \
  bun scripts/record-checkout-provenance.ts "$record" "${specifications[@]}"
echo "checkout provenance: $record"

# Commons has no binary, and every package here compiles it. All packages are tried, so one
# run names every pin that has drifted. The siblings build with this repository's toolchain.
RUSTUP_TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
export RUSTUP_TOOLCHAIN
failed=""
for pair in subconscious:subc-core broca:broca-module-serve synapse:synapse-module callosum:fed-module magic-context:mc-module; do
  if ! (cd "$sources/${pair%%:*}" && cargo check --locked -p "${pair#*:}"); then
    failed="$failed ${pair%%:*}(${pair#*:})"
  fi
done
if [ -n "$failed" ]; then
  echo "Reviewed pins do not compile together:$failed" >&2
  exit 1
fi
echo "All 5 pinned packages compile against the reviewed sibling sources."
