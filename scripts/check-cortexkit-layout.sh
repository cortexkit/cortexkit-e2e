#!/usr/bin/env bash
# Nothing under .cortexkit/ may be tracked except the folders and files the fleet allows.
#
# .cortexkit/ holds agent state and internal documents (design notes, investigations), kept
# out of git and backed up elsewhere. Git may track only release-notes/, skills/, rules/,
# WORKER.md and top-level project settings files (`.cortexkit/<module>.jsonc`, which the
# daemon reads as project settings). This check lists every tracked path under .cortexkit/
# and refuses any outside that list. It doesn't rely on the ignore rules alone: asking git
# only for tracked files that are also ignored (`ls-files -ci`) misses a private file that a
# stray `!` line in some .gitignore un-ignores, since that file is tracked but no longer
# ignored.
#
# The ignore rules still matter, because they keep internal files from being added by
# accident. So the check also confirms them: an internal path must be ignored and
# WORKER.md must not be. If either control fails, or git can't list the tracked files, the
# check reports itself BLIND and exits 2 rather than passing.
#
# Run it from the repository root. Exit 0 clean, 1 a disallowed file is tracked, 2 blind.
# Adapted from subconscious's scripts/check-cortexkit-layout.sh.

set -u

if ! git check-ignore -q --no-index .cortexkit/internal-docs/designs/control.md; then
  echo "BLIND: .cortexkit/internal-docs/ is not ignored; the .cortexkit rules are missing from .gitignore" >&2
  exit 2
fi
if git check-ignore -q --no-index .cortexkit/WORKER.md; then
  echo "BLIND: .cortexkit/WORKER.md is ignored; the .gitignore exception for it is missing" >&2
  exit 2
fi

if ! all="$(git ls-files -- .cortexkit)"; then
  echo "BLIND: git ls-files failed, so the tracked files under .cortexkit/ are unknown" >&2
  exit 2
fi
tracked="$(printf '%s\n' "$all" | grep -vE '^\.cortexkit/(release-notes/|skills/|rules/|WORKER\.md$|[a-z0-9-]+\.jsonc$)' | grep -v '^$')"
if [ -n "$tracked" ]; then
  echo "tracked files under .cortexkit/ outside release-notes/, skills/, rules/, WORKER.md and <module>.jsonc:" >&2
  printf '%s\n' "$tracked" | sed 's/^/  /' >&2
  echo "move them to .cortexkit/internal-docs/ (or remove them) and 'git rm --cached' them" >&2
  exit 1
fi
echo "controls hold; no disallowed file is tracked under .cortexkit/"
