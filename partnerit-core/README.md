# partnerit-core

The PartnerIT core: the one program that does the work on a computer. In one process it holds the pseudo-terminals
(`ssh`, shells, agents, each with a model of its screen), runs the services (SSH, RDP, VNC and web sessions, agents and
their MCP tools, the approval gate, the audit log, the knowledge base, synchronisation) and serves the link to a window
(`partnerit-app/crates/link/PROTOCOL.md`). The window (`partnerit-app`) holds none of this: it is a client of a core. It
links the core of its own computer over a local socket (or named pipe), and the cores of other computers over SSH
(`stdio`), WSS (`front`) or RDP, and shows what the core streams. A core outlives the window that started it.

```
partnerit-core start     # attaches to the account's running core, or starts it detached; prints its pid and socket
partnerit-core stop      # the core ends every program it started, tells its windows, then exits
partnerit-core stdio [--x11] [--pair-for <key>]   # the core's end of an SSH link: attaches or starts, then copies frames to and
                         # from the socket (Unix only); --x11 also hands the login's forwarded DISPLAY to the core
partnerit-core serve     # the account's core in the foreground (what `start` runs detached)
partnerit-core serve --server <url> [--refresh-token key-store|window]   # the same in the server mode (also for `start`)
partnerit-core pair      # a one-time pairing code for a new window; `windows list|revoke` manage the paired keys
partnerit-core config show [--on-demand]   # every effective setting and where it comes from
partnerit-core front     # the jumphost's WSS front listener (Linux; Windows has `front install|uninstall`, see --help)
```

Platforms: Linux (all subcommands), Windows (all but `stdio`; see the status below) and macOS (expected to work, not
verified). `partnerit-core --help` lists every subcommand and flag of the platform it runs on.

## Where the window finds the core

The window carries no core. It looks for the program, in this order, and uses the first it finds: next to its own
executable, then at the fixed places of an installed core, the account's own first, then in the directories of `PATH`.

| System | Fixed places |
|---|---|
| Linux | `/usr/bin/partnerit-core` |
| macOS | `/usr/local/bin/partnerit-core` |
| Windows | `%LOCALAPPDATA%\Programs\PartnerIT\partnerit-core.exe`, then `%ProgramFiles%\PartnerIT\partnerit-core.exe` |

The RDP worker, which starts the core in a Windows session from the window's RDP link, searches the same two Windows
places and then `PATH`. The window reads the list in `partnerit-app/src-tauri/src/sidecar.rs`, the worker in
`partnerit-app/src-tauri/src/rdp_link.rs`.

## Data and runtime directories

| | Linux and macOS | Windows |
|---|---|---|
| lock (names the socket or pipe) | `~/.local/state/partnerit-core/core.lock` | `%LOCALAPPDATA%\PartnerIT\core\core.lock` |
| socket or pipe, runtime files | `/run/user/<uid>/partnerit-core/` (else `~/.local/state/partnerit-core/runtime/`) | a named pipe with a random name; files in `%LOCALAPPDATA%\PartnerIT\core\runtime` |
| data (`authorized_windows`, instance id, audit log, knowledge base) | `~/.local/share/partnerit-core/` | `%LOCALAPPDATA%\PartnerIT\core` |
| log of a detached core | `~/.local/state/partnerit-core/core.log` | none |

The `data` setting moves the data directory; `--state-dir` and `--data-dir` name directories of a test or development core.
Details follow.

No core runs until something needs it. One core runs per account: `serve` holds a lock,
`~/.local/state/partnerit-core/core.lock`, for its whole life, and writes into it its pid and, once it listens, its
socket; a second `serve` ends at once. Whoever needs the core (the window on this computer, `start`, `stdio` over
SSH and the front listener) reads the socket's name from the lock or starts `serve` detached, and never computes the
path itself (`partnerit_link::start::attach_or_start`). A detached start has its standard streams on `/dev/null`, a new
session, and a scope of its own under the account's user manager (`systemd-run --user --scope`) when that manager is
reachable; its environment is made from the account alone (home, name, shell, a fixed search path, the system locale,
the account's runtime directory and user bus), nothing of the starter's: no `DISPLAY`, no `XAUTHORITY`, no
`PARTNERIT_CORE_*`. The core outlives whoever started it and runs until `stop`, SIGTERM, SIGINT or SIGHUP; a detached
core writes its log to `~/.local/state/partnerit-core/core.log`.

The core's places come from the account, not from variables: the socket in `/run/user/<uid>/partnerit-core/` when
`/run/user/<uid>` exists at the core's start, else in `~/.local/state/partnerit-core/runtime/` (never `/tmp`; 0700
directories, a 0600 socket), the data in `~/.local/share/partnerit-core/`. Tests and development builds name their own
directories, `serve --state-dir <dir> --data-dir <dir>` (and the same for `start`; `stop --state-dir <dir>`); the lock
and the socket are then in the state directory, so they never meet the account's core.

The welcome to a window says whether the core outlives the account's logout (`outlives_logout`): it does when logind's
`KillUserProcesses` is off (the default of most distributions) or logind is absent, and under `KillUserProcesses=yes`
only in a scope of the user manager with lingering on (`loginctl enable-linger <account>`, which an administrator may
have to run). Both settings are read over the system bus.

Every program the core starts ends with it, also when the core is killed: the closed pseudo-terminals hang up their
sessions, each session leader gets SIGKILL when the core ends (`PR_SET_PDEATHSIG`), the core records its programs'
sessions and its scope in the state directory, and the next start on that directory first kills what the record proves
to be left and everything still in the previous core's scope. The core marks itself non-dumpable, so no other process
of the account can read its memory with a debugger or a core dump.

A window is accepted only after it has proved that it holds a window key listed in `authorized_windows` in the data
directory (one key per line in its text form, then an optional label; `#` starts a comment; the file is read again for
every link). Keys get there by pairing:

```
partnerit-core pair                  # prints a one-time code: 16 characters, 10 minutes
partnerit-core windows list          # the paired window keys and their labels
partnerit-core windows revoke <key>  # the key or at least its first 8 characters
```

(`pair --state-dir <dir>` and `windows … --data-dir <dir>` for a core with its own directories.) `pair` writes the code
to `pairing_code` (0600) next to the core's socket, and works with or without a running
core; a new code replaces the previous one. A window that proves the code in its handshake is paired (the protocol is
in section 2 of the link's `PROTOCOL.md`); a window on this computer reads the code from that file itself. While a
paired window is attached, the core asks it to confirm a new pairing (question kind `pairing`) and refuses the pairing
unless it is confirmed within 2 minutes. Five wrong codes on the local socket, over SSH or over RDP spend the code; over WSS a
wrong code counts only against the address it came from. `revoke` removes the key at once; a running core closes the link of that
window within seconds and writes the audit record. Every pairing and revocation is an audit record
(`window_key_paired`, `window_key_revoked`) and is listed in the welcome of the next window that attaches
(`window_key_changes` in the data directory keeps them until then). Over the link the window calls every command of the services by name
(`ui.call`), subscribes to their events, attaches to terminals as byte streams with their paint first, opens desktop
views as frame streams and answers the services' questions (passwords, host keys, certificates, approvals). With no
window attached nothing waits for a person: every such question, and every call the approval gate would hold, is
refused at once with `no_operator_window` and recorded (`operator_step_refused`); what is still open when the window
detaches is refused then. Two commands of the core itself go over `ui.call` too: `core_refused_steps` lists the steps
refused while no window was attached (`core_refused_steps_clear` empties the list) and `core_end_all` ends every
session and agent launch while the login and the services stay (`core_ended_all`). The data
directory keeps the core's instance id (`instance`); every audit record names the core in `data.context.core`
(instance, host, account).

With `--server <url>` the core works in the server mode: it is the OAuth client of its device and serves the window's
`auth.status`, `auth.begin`, `auth.complete`, `auth.logout` and `auth.refresh_token` (link protocol, section 5.6), renews
its ticket in the background, lets work start only with a valid ticket, and relays the login view's connection to that
server only (`relay.open {target: "server"}`). `--refresh-token` says where the refresh token is kept: `key-store`
(the workstation's key store; the window's local core) or `window` (memory, with the copy in the window; the default,
for a jumphost). The address starts with `https://`; `http://` is accepted only for `localhost`, `127.0.0.0/8` and
`::1`. `start --server` and the window refuse another one; a `serve` that has one in its file, its environment or its own
`--server` starts, logs why and sends nothing to the server until it is changed. Without a valid ticket it starts no new
work, and it cannot get a new one until then. Without `--server` the core works in the standalone mode, with no server and no login.

`start` passes the settings' flags to the `serve` it starts; a core that already runs keeps the configuration it
was started with (`stop` it first to change it).

## Configuration

Each setting has a flag, a variable and a key in the two TOML files. Strongest first: the command line, the
`PARTNERIT_CORE_*` variable, `~/.config/partnerit-core/core.toml`, `/etc/partnerit-core/core.toml`, the default. `lock = true`
in the system file makes every setting that file sets binding: the flag, the variable and the user's file cannot change it, and
the window shows it as read-only. Variables are read only by a `serve` started directly (by hand, by a unit file's
`Environment=`, by a test). A core started on demand (the window, `start`, `stdio`, the front and the RDP worker) is
started with a cleared environment, so it is configured by the two files alone and is the same core whoever starts it. Once
`serve` has read its settings it removes the `PARTNERIT_CORE_*` variables from its own environment, so no program it starts
inherits them. A file that cannot be read or understood stops the core with a message that names the file.

The system file binds every account's core, so only an administrator may have written it. On Unix a system file that is
not root's, or that others can write, stops the core. On Windows the files are `%APPDATA%\PartnerIT\core\core.toml` and
`%ProgramData%\PartnerIT\core\core.toml`; the second is used only when SYSTEM, Administrators or TrustedInstaller owns
it and its two folders and no one else can write them, and only as a real file, not a link. Otherwise it is ignored, with
a warning in the core's log and in `config show`. `partnerit-core front install` makes both folders so; without the
front, do it in Windows PowerShell started as administrator. Any account may make folders in `%ProgramData%`, and a new
access list takes nothing back from an account that has a folder open already, so a folder that is there is put aside and
the folder and the file are made anew:

```powershell
$dir = "$env:ProgramData\PartnerIT"
if (Test-Path -LiteralPath $dir) { Rename-Item -LiteralPath $dir -NewName "PartnerIT.old-$(Get-Date -Format yyyyMMddHHmmss)" }
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
[IO.Directory]::CreateDirectory($dir, $acl) | Out-Null
[IO.Directory]::CreateDirectory("$dir\core", $acl) | Out-Null
notepad "$dir\core\core.toml"      # a new file; type the settings, do not copy the old file over it
partnerit-core config show          # says whether the file is used, and why not
```

Take settings over from the `PartnerIT.old-…` folder only after you have read them. `front install` does the same: a folder that other
accounts could write is moved to `PartnerIT.untrusted-…` beside it, the command says so, and a folder that is the
administrators' alone is kept with what is in it.

| Key | Variable | Flag | Default |
|---|---|---|---|
| `ssh` | `PARTNERIT_CORE_SSH` (`0`/`1`) | `--ssh` / `--no-ssh` | on |
| `wss` | `PARTNERIT_CORE_WSS` | `--wss` / `--no-wss` | off |
| `tls_cert`, `tls_key` | `PARTNERIT_CORE_TLS_CERT`, `PARTNERIT_CORE_TLS_KEY` | `--tls-cert`, `--tls-key` | the core's own authority |
| `behind_proxy` | `PARTNERIT_CORE_BEHIND_PROXY` | `--behind-proxy` | off |
| `server` | `PARTNERIT_CORE_SERVER` | `--server` | none (standalone) |
| `refresh_token` | `PARTNERIT_CORE_REFRESH_TOKEN` | `--refresh-token` | `window` |
| `web_local` | `PARTNERIT_CORE_WEB_LOCAL` | `--web-local` / `--no-web-local` | off |
| `display` | `PARTNERIT_CORE_DISPLAY` | `--display` / `--no-display` | on |
| `data` | `PARTNERIT_CORE_DATA` | `--data-dir` | `~/.local/share/partnerit-core` |

The system file also has a `[front]` section (`listen`, `group`), read by the front listener.
The core enforces `ssh` and `wss` itself: a link over a switched-off transport is refused with the reason (`transport_off`).
WSS is never on by default; it is on only when `wss` is set. The core acts on `ssh`, `wss`, `server`, `refresh_token`,
`web_local`, `display` and `data`; `tls_cert`, `tls_key` and `behind_proxy` are used by the WSS transport. `web_local`
makes new web sessions run their browser on the window's computer unless `tmux_web_open` asks for `placement: "core"`
(the local-browser mode: the window's browser, every connection through the core; link protocol, section 5.9). A window that links
the core tells it its own switch for this core (`core_web_local_set`), which replaces `web_local` from then on; the setting
holds for a core no window has linked yet.
`partnerit-core config show` prints every effective value and where it comes from (`--on-demand` shows what a core started
on demand has). `--user-config <file>` and `--system-config <file>` name other files, for tests.

Programs with a graphical interface that the core starts (the person's terminals, agent launches) open on the person's
desktop when the window's link is local, from the desktop values of its hello. On any other link they get a display
session: TigerVNC's `Xvnc` per agent conversation and one for the person, on a Unix socket in `<state-dir>/run/display/`
with its own cookie and no TCP port, read by the core's VNC client and opened by the window with `view.open`
(`kind: "display"`); the commands `display_sessions`, `display_view_close` and `display_view_input` and the event
`display_sessions` go with it. A conversation's display session ends with its agent launch; all end with
`core_end_all`, the end of the login and the core's stop. The `display` setting (`--no-display`,
`PARTNERIT_CORE_DISPLAY=0` or `display = false` in a `core.toml`) switches display sessions off; without `Xvnc`
installed they are refused with the package to install.

`partnerit-core front [--listen <address>] [--system-config <file>] [--handoff <socket>]` is the front listener
(Linux), run by `partnerit-core-front.service` as the user `partnerit-front`; the package installs it disabled, with
the template unit `partnerit-core@.service`, the account check `partnerit-core-account@.service` with its PAM service
`/usr/lib/pam.d/partnerit-core`, the polkit rule `50-partnerit-core-front.rules` (its user may start those two template
units and nothing else) and `sysusers.d/partnerit-core-front.conf` (the files are in `packaging/`). It needs `group` in
the system file's `[front]` section and refuses to start without it. It peeks at the TLS ClientHello (`MSG_PEEK`; a
hello split into at most four records, 16 KiB at most, within 5 s), routes by the first label of the server name, and
passes the connection's descriptor with `SCM_RIGHTS` over its `SOCK_SEQPACKET` socket
`/run/partnerit-core-front/handoff.sock` to the core whose peer credentials are that account's. The account's core (not
a core with `--state-dir`) links itself to that socket, again every 5 s while it is not there, after checking that the
front's user owns the socket and that its directory is writable by its owner alone. The front takes no descriptor from
a core: an account that sends one may not connect to the socket again until the front restarts (Linux before 6.16; a
newer kernel refuses to pass it). Before each hand-over the front
asks PAM's account phase, through the check unit, whether the account may log in (an answer counts for ten seconds),
also when its core already runs: an expired account, one without a login shell or one PAM refuses gets no core
([`packaging/jumphost.md`](packaging/jumphost.md) has the details). On Windows an account that is disabled or expired
gets none. A core has 3 s to take a connection; when it does not, that connection is closed, the core keeps its link
and the other accounts are served meanwhile. The limits: 60 connections per source (an IPv6 source is its /64), 30 per
source and account and 600 per account a minute; at one time 16 per source, 8 per source and account, 128 per account
and 1024 in all may wait for their core. The core tells the front the addresses its links authenticated from (the last
64, in memory); such an address is held to its own share only, so strangers cannot use up the account's places for it.
A core whose `wss` switch is set serves what it is handed (`src/wss.rs`,
`partnerit_link::wss`): TLS 1.3 with its own certificate authority (made at its first start with the switch set, in
`<data>/wss/authority.pem` and `authority.key`, 0600) or the `tls_cert`/`tls_key` chain, a WebSocket on
`/partnerit-link`, and the link's handshake with the window key bound to the TLS exporter value (with `behind_proxy`,
to the authority the window pinned; pairing there needs a window and a core of v0.3.0 or newer, and a proxy certificate
of the authority that ends `tls_cert`). A window pairs over it with a code from `partnerit-core pair`, and the core sends
its authority with its proof of the code. With the switch off the core closes a handed connection before TLS and logs
why.

Status: `serve`, `start`, `stop`, `pair`, `windows` and `config show` work on Linux in the standalone mode and in the
server mode; `stdio` carries a link over SSH (the window runs `ssh -T <account>@<jumphost> partnerit-core stdio`) and a
window pairs on the local socket, over WSS, over its SSH login and, on Windows, over RDP; with `stdio --x11` the login's
forwarded X11 display goes to the person's terminals of that link only. macOS is expected to work and is not verified;
it has no `PR_SET_PDEATHSIG`, so there only the hangup ends a killed core's programs. On Windows `serve`, `start`,
`stop`, `pair`, `windows` and `config show` work (tested on a Windows 11 virtual machine): the lock and the runtime
files under `%LOCALAPPDATA%\PartnerIT\core`, a named pipe with a random name that only the account can open, the
start detached from the starter's console and job, `stop` through the core's stop event, and a job object that ends
the core's programs with it. The Windows core serves the RDP link of its session and, with its WSS switch set, the
connections its front listener hands it. There is no `stdio` (no SSH transport) on Windows. The Windows package carries
only the core: it has no helper files (askpass and the agents' MCP and hook bridges are its modes and subcommands); the
pinned `bd` is Unix-only and has no Windows build yet.

The terminal protocol of [PROTOCOL.md](PROTOCOL.md) is served inside the program, over an in-memory stream, for the
services; there is no separate pseudo-terminal process. Windows runs on ConPTY (`partnerit-app/crates/pty/src/pty/windows.rs`);
its tests (`tests/windows.rs`) serve the library in the test's own process.

## Build and test

The pseudo-terminals are the library `partnerit-app/crates/pty` (`partnerit-pty`: screen models, attach streams, the
server over any byte stream, the private socket or pipe of the link), the services `partnerit-app/crates/services`,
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
that a terminal's byte stream carries 1.5 MB of output whole, with its paint first. `tests/pairing.rs` checks pairing
in the whole core: an unpaired key refused on the local socket, also from a second client while a window is attached
(which can neither answer that window's questions nor take its link), five wrong codes spending the code, the code
file's mode, a pairing that the attached window declines and then confirms, a revoked key refused and its link
closed, the audit records and the welcome's list of changes, and a local window pairing by itself. `tests/ssh_audit.rs` (the
`test-driver` feature, Docker) drives an SSH session through the link against the test sshd container, answers the
password question as the window would and reads `data.context.core` in the audit records; with no window attached it
checks that the questions of a connect and of `su` and a held command are refused at once, that the next window lists
the refused steps, and that `core_end_all` ends the session while the services stay. The other integration tests
in `tests/` serve the pseudo-terminal library in the test's own process, in a private temporary directory, and drive it
with the application's own client library (a development dependency by path, named once in `Cargo.toml`). They cover the
methods, the attach stream and flow control, several viewers of one terminal under continuous output and the events.
`tests/pairing.rs`, `tests/login.rs`, `tests/wss.rs` and the link tests of `tests/link.rs` also run on Windows, over the
core's named pipe; the tests that run `sh` in a terminal and the rest are Unix-only, and on Windows `tests/windows.rs`
covers a PowerShell session (write, read, resize, kill), `cmd.exe` by `argv` with its exit code and last output, and
`server.stop`. On Windows build and test
from a Developer PowerShell or Git Bash with the MSVC toolchain (`cargo test --manifest-path partnerit-app/Cargo.toml -p partnerit-pty -p partnerit-core`). `echo_round_trip_is_fast` prints the measured key-echo
latency (`cargo test --test attach echo_round_trip -- --nocapture`).
