# partnerit-core

The terminal core of the PartnerIT application: a separate process that holds pseudo-terminals. It starts programs
(`ssh`, shells, agents) in terminals of their own, keeps a model of each screen, and serves any number of clients over
one Unix socket. Clients start, list, label, end and remove terminals, attach to a terminal's byte stream (several at
once, each with a complete first picture), read a screen as text and follow changes as events.

Status: in progress. The core and its tests are complete for Linux, and the application's window and test driver
start it as their terminal core. The window's build gets it from `partnerit-app/sidecars/build-core.sh`, which builds
this workspace and installs the executable as a Tauri sidecar (see "Building and testing" in the repository's README).
macOS is expected to work and is not verified. Windows (ConPTY and a named pipe) is not
written; the platform code sits behind `src/pty/` and `src/lifetime/` so it can be added there.

The application starts the core as its child: `partnerit-core --socket <private dir>/core.sock`, with a pipe as
standard input. When the application ends, even by SIGKILL, the pipe closes and the core ends every program it started,
removes its socket and exits. Nothing is kept on disk. The wire protocol, every method and these rules are in
[PROTOCOL.md](PROTOCOL.md).

## Build and test

The directory is a Cargo workspace of its own. On the owner's workstation, run builds and tests through the memory cap
from the repository root:

```
scripts/run-limited.sh -- cargo build --manifest-path partnerit-core/Cargo.toml
scripts/run-limited.sh -- cargo test --manifest-path partnerit-core/Cargo.toml
scripts/run-limited.sh -- cargo clippy --manifest-path partnerit-core/Cargo.toml --all-targets
```

The integration tests in `tests/` start the built core as a child, in a private temporary directory, and drive it with
the application's own client library (a development dependency by path, named once in `Cargo.toml`). They cover the
methods, the attach stream and flow control, several viewers of one terminal under continuous output, the events, the
socket rules and the core ending when its parent is killed. `echo_round_trip_is_fast` prints the measured key-echo
latency (`cargo test --test attach echo_round_trip -- --nocapture`).
