# Security

This repository is a test suite and a chaos-test sidecar for the CortexKit modules. It isn't a
product, and nothing here is meant to run outside a test.

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting: on
[cortexkit/cortexkit-e2e](https://github.com/cortexkit/cortexkit-e2e), open **Security**, then
**Report a vulnerability**. Please don't open a public issue or pull request for it. Say which
commit and operating system you used, and how to reproduce the problem.

A vulnerability in a CortexKit module (the daemon, AFT, Broca, Engram and so on) belongs in that
module's repository, even when a test here is what showed it.

## Private keys in this repository

The private keys under `native/chaos-wire/tests/fixtures/` are throwaway keys generated for the
listener's TLS tests. They protect nothing and are meant to be public, so finding them isn't a
vulnerability. The fixture signatures, public keys and digests under `fixtures/` are test material
too.
