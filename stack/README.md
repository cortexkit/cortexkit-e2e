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
6. With `--account`: the computer signs in to a CortexKit account with a passkey, through a real
   browser and the real account service. With `--app`, an Alfonso app without a screen joins the
   account and pairs with the computer, and plays the person in step 7. At the end of the run both
   leave the account again. `--phone` adds a second device, Alfonso for Android without its screens:
   its person sees the Fonso on the home page, answers a question, answers another one that was open
   while the computer restarted, and opens the app again after Android has ended it.
7. With `--test-daemon`: a customer's first day. A project is added, a first Fonso is hired; it
   reads a file and answers, asks for a lookup, gives a job to a worker that commits, and posts in a
   room. Two commands ask to leave the sandbox: the app declines one card, and the other is allowed
   on the computer. The Spending Tracker must price all of it. The AI provider is a stand-in with prepared
   answers (`stand-in.ts`), so no real model runs. `stack-chat.json` holds what it was asked.

## Running it

Use a throwaway Linux computer with systemd and `sudo` without a password. The test creates a user
called `cktest` and deletes that user at the start of each run.

```sh
bun stack/run.ts --packages <folder> --ck <ck>
```

- `<folder>` holds one file per program, named as it is installed (`ck-broca`, `ck-aft`, …).
  `components.json` lists them. `bun stack/public-packages.ts <folder>` fills it with
  today's public release; `.github/workflows/all-modules.yml` does that every night.
- `<ck>` is a `ck` built from `cortexkit/subconscious` with
  `cargo build --release -p subc-core --bin ck --features test-support`. Only that build installs
  from a list that this test signs.

To check a new build of one module before it goes onto a computer, name it:

```sh
bun stack/run.ts --packages <folder> --ck <ck> --with ck-broca=/path/to/new/ck-broca
```

For the first day, build the daemon's test version and name it. It is the installed daemon plus two
things a test needs: it presents this suite as the Alfonso app, and it answers "Verify it's you"
from a list.

```sh
cargo build -p subc-core --features test-support --bin ck-subc-under-test
bun stack/run.ts --packages <folder> --ck <ck> --test-daemon <ck-subc-under-test>
```

The app is `fed-app-stdio` from [cortexkit/callosum](https://github.com/cortexkit/callosum)
(`cargo build --release --locked -p fed-app-stdio`). Without it, the test daemon presents this suite
as the app. The phone is `phone-probe` from cortexkit/alfonso-android (`scripts/build-probe.sh`).

Signing in needs an account that only tests use, Google Chrome, and the passkey as JSON on standard
input (`rpId`, `credentialId`, `privateKey`, `userHandle`).

### Setup, page by page

`run.ts` answers Setup's questions with flags. `setup-by-hand.ts` walks its pages in a terminal
instead, as a person does on a rented server: it chooses a password for the vault, has the recovery
key shown, and allows "Verify it's you" with the login password. Then the kernel is made to forget
the open vault's key, as a restart of the computer does. The vault must wait for its password,
refuse a wrong one and open with the right one. It takes about five minutes and also needs `tmux`
and `python3`.

```sh
bun stack/setup-by-hand.ts --packages <folder> --ck <ck>
```

## Limits

It runs on Linux only: it needs systemd, and on macOS and Windows an installation changes the
computer in ways a test can't take back. Their owners test those on virtual computers. A computer
without a graphics card leaves the Local AI Engine out.
