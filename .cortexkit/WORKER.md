# Notes for workers in cortexkit-e2e

Implement the change, and run only the filtered tests for what you touched, plus the typecheck
for the package you changed.

For a bug fix, add one test, and show once that it fails without the fix.

Do not write break proofs or mutation rows (scripts or catalogue entries that deliberately break
a guard to show a test turns red). Do not run full suites or repeat a passing run. The agent that
merges your work runs the full checks once per batch.

Do not run anything that signals real processes on macOS. The rig-teardown and rig-orphan-reaper
suites run only on Linux, on the build server.

Heavy local work runs only between 01:00 and 08:00 Europe/Madrid.
