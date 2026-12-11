# partnerit-core

The terminal core of the PartnerIT application: a separate process that holds pseudo-terminals. It starts programs
(`ssh`, shells, agents) in terminals of their own, keeps a model of each screen, and serves any number of clients over
one Unix socket (a named pipe on Windows). Clients start, list, label, end and remove terminals, attach to a
terminal's byte stream (several at once, each with a complete first picture), read a screen as text and follow changes
as events.

Status: in progress. The core and its tests are complete for Linux, and the application's window and test driver
start it as their terminal core. The window's build gets it from `partnerit-app/sidecars/build-core.sh`, which builds
this program and installs the executable as a Tauri sidecar (see "Building and testing" in the repository's README).
macOS is expected to work and is not verified. Windows runs on ConPTY with a named pipe (`partnerit-app/crates/pty/src/pty/windows.rs`,
`socket/windows.rs`, `lifetime/windows.rs` beside it); its tests (`tests/windows.rs`) pass on a Windows 11 virtual
machine. The window does not run on Windows yet (other parts of it are Unix-only), so the Windows core has been
driven by its tests and the client library's, not by the window. The platform code sits behind `pty/`, `socket/` and `lifetime/` in the library.

The application starts the core as its child: `partnerit-core --socket <private dir>/core.sock` (on Windows
`--pipe \\.\pipe\partnerit-core-<pid>-<random>`), with a pipe as standard input. When the application ends, even by
SIGKILL, the pipe closes and the core ends every program it started, removes its socket and exits. Nothing is kept on disk. The wire protocol, every method and these rules are in
[PROTOCOL.md](PROTOCOL.md).

## Build and test

The code is the library `partnerit-app/crates/pty` (`partnerit-pty`: pseudo-terminals, screen models, attach streams, the
server over any byte stream, the private socket or pipe, the parent watch). This directory is the `partnerit-core` program:
its command line and the integration tests; it is a member of the application's workspace. On the owner's workstation,
run builds and tests through the memory cap from the repository root:

```
scripts/run-limited.sh -- cargo build --manifest-path partnerit-app/Cargo.toml -p partnerit-core
scripts/run-limited.sh -- cargo test --manifest-path partnerit-app/Cargo.toml -p partnerit-pty -p partnerit-core
scripts/run-limited.sh -- cargo clippy --manifest-path partnerit-app/Cargo.toml -p partnerit-pty -p partnerit-core --all-targets
```

The integration tests in `tests/` start the built core as a child, in a private temporary directory, and drive it with
the application's own client library (a development dependency by path, named once in `Cargo.toml`). They cover the
methods, the attach stream and flow control, several viewers of one terminal under continuous output, the events, the
socket rules and the core ending when its parent is killed. They are Unix-only; on Windows `tests/windows.rs` covers a
PowerShell session (write, read, resize, kill), `cmd.exe` by `argv` with its exit code and last output, the pipe's
rules (a second core on the same name, a client that finds another process serving the pipe), and the core ending its
programs when the parent pipe closes, on `server.stop` and when the core itself is killed. On Windows build and test
from a Developer PowerShell or Git Bash with the MSVC toolchain (`cargo test --manifest-path partnerit-app/Cargo.toml -p partnerit-pty -p partnerit-core`). `echo_round_trip_is_fast` prints the measured key-echo
latency (`cargo test --test attach echo_round_trip -- --nocapture`).
