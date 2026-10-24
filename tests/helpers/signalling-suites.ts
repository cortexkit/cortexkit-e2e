// Suites that SIGKILL real processes from a computed process list (the rig teardown and
// orphan-reaper suites) run only on Linux: the build server, CI, or a throwaway VM.
//
// The reason is 2026-10-23, 02:08 Madrid: a first-draft process reader misread process
// groups, and the orphan-reaper test's cleanup SIGKILLed about 470 of the operator's
// processes on their Mac (Finder, Dock, apps, both VMs, the fleet daemon). The kill guard
// in src/kill-guard.ts now refuses anything it can't prove, but these suites stay off the
// operator's machine anyway, so a future guard or reader defect costs a build-server job
// rather than a working session. On macOS they skip, and say so; there is no override.
//
// A Linux workstation that someone uses day to day counts as an operator machine too. Run
// these suites there only inside a VM or container.
export const SIGNALLING_SUITES_ALLOWED = process.platform === "linux";

export function announceSignallingSkip(suite: string): void {
  if (!SIGNALLING_SUITES_ALLOWED) {
    console.log(`${suite}: skipped on ${process.platform}; it signals real processes and runs only on Linux (build server, CI or a throwaway VM)`);
  }
}
