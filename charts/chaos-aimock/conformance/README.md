# chaos-aimock isolation conformance

`aimock-isolation-conformance.yaml` is an executable test definition, not a result
fixture. The host-witness harness must run every observation on both listed
architectures and attach raw syscall/proc evidence. An empty `results` list is
intentional: this repository does not claim that a probe ran.

The production profile is used for every cross-UID observation. The permissive
profile is reserved for the same-UID dumpable positive control and is never a
production admission input.
