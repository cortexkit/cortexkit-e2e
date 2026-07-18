# chaos-aimock isolation conformance

`aimock-isolation-conformance.yaml` is a runner-consumed plan. It names the
observations that a host-witness harness must execute on both architectures;
it is not a result fixture. The empty `results` list is intentional because
this repository does not claim that a probe ran.

The production profiles are selected for every cross-UID observation. A
separately reviewed permissive profile may be used only for the same-UID
positive control and is never a production admission input.
