# All modules together

This test does what a new customer's computer does: it installs every CortexKit module with the
real `ck setup` on an empty Linux computer, and then checks that the modules work together.

The other suites in this repository start two to five modules from a configuration written here.
This one takes the configuration from Setup, so it can't drift from a real installation.

## What it checks

1. Setup finishes and leaves nothing out, except parts the computer has no hardware for.
2. Every module becomes ready and healthy.
3. **No module misunderstands another one.** Each module's own tests use a stand-in for its
   neighbours, and a wrong idea about a neighbour's call or answer is often in both. With the real
   modules running it shows in a log, whichever two modules it is. `complaints.ts` holds the words
   it looks for, and a short list of known lines, each with its reason.
4. After the start has settled, a minute passes in which no module warns about anything.
5. All of this again after a restart of the service, which is what a reboot does, and after the
   message bus is killed.

## Running it

Use a throwaway Linux computer with systemd and `sudo` without a password. The test creates a user
called `cktest` and deletes that user at the start of each run.

```sh
bun stack/run.ts --packages <folder> --ck <ck>
```

- `<folder>` holds one file per program, named as it is installed (`ck-broca`, `ck-aft`, …).
  `components.json` lists them.
- `<ck>` is a `ck` built from `cortexkit/subconscious` with
  `cargo build --release -p subc-core --bin ck --features test-support`. Only that build installs
  from a list that this test signs.

To check a new build of one module before it goes onto a computer, name it:

```sh
bun stack/run.ts --packages <folder> --ck <ck> --with ck-broca=/path/to/new/ck-broca
```

## Limits

It runs on Linux only: it needs systemd, and on macOS and Windows an installation changes the
computer in ways a test can't take back. Their owners test those on virtual computers. A computer
without a graphics card leaves the Local AI Engine out.
