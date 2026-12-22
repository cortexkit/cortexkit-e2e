#!/usr/bin/env bash
# Scans commits for secrets with gitleaks, using the exceptions in .gitleaks.toml.
#
# It scans the commits that are new since BASE_SHA, or since origin/master when BASE_SHA is
# unset. A full-history scan takes many minutes, and the older commits were scanned when they
# landed. When the base is unknown (a new branch, or a push that replaced history), nothing says
# the older commits were ever scanned, so it scans everything reachable from HEAD.
#
# Findings are redacted: the log names the rule, file, line and commit, never the value.
set -euo pipefail

base="${BASE_SHA-origin/master}"
if [ -n "$base" ] && git merge-base --is-ancestor "$base^{commit}" HEAD 2>/dev/null; then
  range="$base..HEAD"
  if [ "$(git rev-list --count "$range")" -eq 0 ]; then
    echo "secret scan: no commits in $range, so nothing was scanned"
    exit 0
  fi
elif [ -n "$base" ] && fork="$(git merge-base "$base^{commit}" HEAD 2>/dev/null)"; then
  range="$fork..HEAD"
else
  range=HEAD
fi
echo "secret scan: $(git rev-list --count "$range") commits in $range"
gitleaks git --config .gitleaks.toml --redact --no-banner --verbose --log-opts="--full-history $range" .
