# partnerit-core

The PartnerIT core: the one program that does the work on a computer. In one process it holds the pseudo-terminals
(`ssh`, shells, agents, each with a model of its screen), runs the services (SSH, RDP, VNC and web sessions, agents and
their MCP tools, the approval gate, the audit log, the knowledge base, synchronisation) and serves the link to a window
(`partnerit-app/crates/link/PROTOCOL.md`).

```
partnerit-core serve --state-dir <dir> --data-dir <dir>
```

runs the core in the foreground until SIGTERM, SIGINT or SIGHUP. The link listens on `<state-dir>/core.sock` (mode
0600 in a 0700 directory). A window is accepted only after it has proved that it holds a window key listed in
`<data-dir>/authorized_windows` (one key per line in its text form, then an optional label; `#` starts a comment; the
file is read again for every link). Over the link the window calls every command of the services by name
(`ui.call`), subscribes to their events, attaches to terminals as byte streams with their paint first, opens desktop
views as frame streams and answers the services' questions (passwords, host keys, certificates, approvals). The data
directory keeps the core's instance id (`instance`); every audit record names the core in `data.context.core`
(instance, host, account).

Status: in progress. `serve` works on Linux in the standalone mode, with the window keys written into
`authorized_windows` by hand or by a test. Still to come: the login through the core, pairing a window, the default
directories, the lock and the detached start, the named pipe on Windows, and the window as a client of the core (the
window still runs the services in its own process). macOS is expected to work and is not verified.

`partnerit-core --socket <private dir>/core.sock` (on Windows `--pipe \\.\pipe\partnerit-core-<pid>-<random>`, with a
pipe as standard input) serves only the pseudo-terminals, with the terminal protocol of [PROTOCOL.md](PROTOCOL.md), for
as long as its parent keeps standard input open; the programs and tests that drive pseudo-terminals directly start it
so (`partnerit-core-client`'s launcher). Windows runs on ConPTY (`partnerit-app/crates/pty/src/pty/windows.rs`,
`socket/windows.rs`, `lifetime/windows.rs`); its tests (`tests/windows.rs`) pass on a Windows 11 virtual machine.

## Build and test

The pseudo-terminals are the library `partnerit-app/crates/pty` (`partnerit-pty`: screen models, attach streams, the
server over any byte stream, the private socket or pipe, the parent watch), the services `partnerit-app/crates/services`,
the link `partnerit-app/crates/link`. This directory is the `partnerit-core` program: its library (`src/lib.rs`, the
composition, the window keys, the link's UI port and requests), its command line and the integration tests; it is a
member of the application's workspace. On the owner's workstation,
run builds and tests through the memory cap from the repository root:

```
scripts/run-limited.sh -- cargo build --manifest-path partnerit-app/Cargo.toml -p partnerit-core
scripts/run-limited.sh -- cargo test --manifest-path partnerit-app/Cargo.toml -p partnerit-pty -p partnerit-core
scripts/run-limited.sh -- cargo test --manifest-path partnerit-app/Cargo.toml -p partnerit-core --features test-driver --test ssh_audit
scripts/run-limited.sh -- cargo clippy --manifest-path partnerit-app/Cargo.toml -p partnerit-pty -p partnerit-core --all-targets
```

`tests/link.rs` starts the whole core in the test's process and checks that only a listed window key gets a link and
that a terminal's byte stream carries 1.5 MB of output whole, with its paint first. `tests/ssh_audit.rs` (the
`test-driver` feature, Docker) drives an SSH session through the link against the test sshd container, answers the
password question as the window would and reads `data.context.core` in the audit records. The other integration tests
in `tests/` start the built core as a child, in a private temporary directory, and drive it with
the application's own client library (a development dependency by path, named once in `Cargo.toml`). They cover the
methods, the attach stream and flow control, several viewers of one terminal under continuous output, the events, the
socket rules and the core ending when its parent is killed. They are Unix-only; on Windows `tests/windows.rs` covers a
PowerShell session (write, read, resize, kill), `cmd.exe` by `argv` with its exit code and last output, the pipe's
rules (a second core on the same name, a client that finds another process serving the pipe), and the core ending its
programs when the parent pipe closes, on `server.stop` and when the core itself is killed. On Windows build and test
from a Developer PowerShell or Git Bash with the MSVC toolchain (`cargo test --manifest-path partnerit-app/Cargo.toml -p partnerit-pty -p partnerit-core`). `echo_round_trip_is_fast` prints the measured key-echo
latency (`cargo test --test attach echo_round_trip -- --nocapture`).
