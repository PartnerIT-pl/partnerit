# partnerit-core protocol

This is the complete description of how a client talks to `partnerit-core`: how the core is started, the wire format,
every method, the attach and events streams, and what the core does with the programs it runs. Where the core
deliberately behaves differently from the terminal core the application used before ("the previous core"), the
difference is stated next to the behaviour and summarised at the end.

## 1. Starting and stopping the core

```
partnerit-core --socket <path> [--no-parent-watch] [--verbose]          (Linux, macOS)
partnerit-core --pipe \\.\pipe\<name> [--no-parent-watch] [--verbose]    (Windows)
```

The application starts the core as its own child process. The core stays in the foreground, never detaches, keeps
nothing on disk and adopts nothing from an earlier run.

**Standard input is the parent pipe.** The parent creates a pipe, gives the read end to the core as standard input,
keeps the write end open for as long as it lives and never writes to it. The write end must not be inherited by any
other process (Rust's standard library opens pipes close-on-exec, so `Stdio::piped()` is right). When the parent ends
for any reason, SIGKILL and crashes included, the operating system closes the write end, the core reads end-of-file
and shuts down. A terminal, a regular file or `/dev/null` as standard input is refused at start (exit code 2), unless
`--no-parent-watch` is given (for manual runs only; the core then stops only by a signal or `server.stop`).

**The socket.** `--socket` is an absolute path of at most 103 bytes. Its directory must be a real directory (not a
symbolic link), owned by the user the core runs as, with no permissions for the group or others (mode 0700). The core
creates the socket with mode 0600. A socket file left at the path by a core that was killed is replaced; a socket on
which a process is listening, or any other file at the path, is refused (exit code 2). The core removes the socket when
it exits.

**The named pipe (Windows).** `--pipe` names a local pipe, `\\.\pipe\<name>` (at most 256 characters). The core creates
it for the user it runs as only (a DACL with one entry, full access for that user; the default DACL of a pipe would also
give read access to Everyone), refuses remote clients (`PIPE_REJECT_REMOTE_CLIENTS`) and creates its first instance with
`FILE_FLAG_FIRST_PIPE_INSTANCE`, so a name that any process already uses is refused (exit code 2) instead of shared.
Between clients one instance of the core's own always waits, so the name is never free while the core runs. The
application chooses a new name with 128 random bits for every start and connects only when the pipe's server process
(`GetNamedPipeServerProcessId`) is the core it started. A pipe is not a file: nothing is left to remove at exit. On
Windows the parent pipe is an anonymous pipe; reading it fails with `ERROR_BROKEN_PIPE` once the parent has ended,
which counts as end-of-file. Ctrl+C, Ctrl+Break and closing the console stand in for the signals below.

**Shutdown.** The core shuts down when the parent pipe reaches end-of-file, on SIGTERM, SIGINT or SIGHUP, and after
`server.stop`. It stops accepting connections and removes the socket; ends every running program (section 7); sends
CLOSE with the reason `server_stop` on every attach and events channel; writes what is queued to the clients (at most
one second); and exits with code 0.

**Exit codes.** 0 after a shutdown; 2 for a bad command line, a refused standard input or a refused socket; 1 if the
signal handlers cannot be installed.

**Logging.** Lines on standard error, prefixed `partnerit-core[<pid>]:`. Errors are always logged, connections and
lifetime events only with `--verbose`. Terminal content and program arguments are never logged.

**Environment.** The core reads no variables of its own and exports none to its programs (the previous core exported
`*_TERMINAL_ID`, `*_TERMINAL_SOCKET`, `*_SCOPE` and `*_SESSION` variables; nothing in the application reads them).
Variables whose names start with `PARTNERIT_` are removed from the environment programs inherit.

## 2. Connection

A client connects to the socket and sends one line of JSON (the hello), ending with `\n`:

```json
{"jsonrpc":"2.0","id":1,"method":"hello","params":{"framed":true,"generation":1}}
```

The core answers with one line:

```json
{"jsonrpc":"2.0","id":1,"result":{"generation":1,"version":"0.1.0","core":{"id":"<32 hex digits>","name":"partnerit-core"},
 "framed":true,"methods":["hello","server.status",...],"features":["framed","attach","events","automatic_input"]}}
```

`core.id` is random for each run of the core. Only the framed mode exists: a hello without `"framed":true`, or a first
line that is not a hello, gets a JSON-RPC error line and the connection is closed. After the two lines both sides send
frames only. Any number of clients may be connected at once.

## 3. Frames

```
[u32 channel, little-endian][u8 kind][u32 length, little-endian][payload: length bytes]
```

Channel 0 carries the calls. Every other channel is a stream the core opened in reply to `terminal.attach` or
`events.subscribe`; the reply names it. Channel numbers are per connection. A frame of an unknown kind, or for a
channel the core does not know, is ignored. The largest frame the core accepts is 16 MiB.

| Kind | Name | Direction | Payload |
|---|---|---|---|
| 0 | DATA | both | Channel 0: one JSON-RPC message. Attach channel: terminal bytes (from the core) or input (to the core). Events channel: JSON lines. |
| 1 | CREDIT | client to core | u32 LE: bytes of DATA the client has consumed on this channel. |
| 2 | CLOSE | both | From the core: JSON close reason, nothing follows on the channel. From the client: empty; the client leaves the channel. |
| 3 | RESIZE | client to core | u16 LE columns, u16 LE rows. |
| 4 | FOCUS | client to core | One byte: 1 focused, 0 not. |
| 6 | AUTOMATIC_INPUT | client to core | Input a program sends on the user's behalf (section 5.4). |

Kind 5 is not used.

## 4. Calls

A call is a JSON-RPC 2.0 request in one DATA frame on channel 0; the reply comes in one DATA frame on channel 0. Calls
of one connection are served concurrently, so replies may come in another order than the calls; match them by `id`. A
request without `id` gets no reply.

Errors:

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"no terminal \"t9\"","data":{"kind":"not_found","hint":"..."}}}
```

Clients act on `data.kind`; `message` and `hint` are for people.

| kind | code | when |
|---|---|---|
| `invalid_params` | -32602 | a parameter has the wrong type or value (also a bad terminal name) |
| `unknown_method` | -32601 | no such method |
| `parse_error` | -32700 | the call is not JSON |
| `not_found` | -32000 | no terminal with this address or name |
| `live` | -32000 | `terminal.rm` of a running terminal |
| `finished` | -32000 | `terminal.attach` to a finished terminal |
| `name_taken` | -32000 | `terminal.run` with the name of a running terminal |
| `spawn_failed` | -32000 | the program or its working directory cannot be used |
| `stopping` | -32000 | `terminal.run` while the core shuts down |

A terminal is named in parameters by its address (`t1`, `t2`, ... in the order of creation, never reused while the
core runs) or by its name. A name finds the running terminal with that name, else the most recent finished one.

### hello

Also callable on channel 0; returns the hello result again.

### server.status

```json
{"core":{"id":"...","name":"partnerit-core"},"version":"0.1.0","pid":4242,"uptime_ms":1234,"holders":[],
 "live":2,"finished":1,"keeps_running_after_logout":null,"logout_linger_user":null}
```

`holders` is always empty and the last two fields are always null; they are kept so the previous core's clients parse
the answer.

### server.stop

Shuts the core down (section 1). The reply `{"stopped":true}` is sent after every program has ended, then the core
exits; the connection may end before the client reads the reply.

### terminal.run

| param | type | default |
|---|---|---|
| `argv` | array of strings | empty: the shell in `env.SHELL`, else the core's `SHELL`, else `/bin/sh` (an absolute path is required) |
| `cwd` | string | the core's working directory |
| `env` | object of strings | nothing added; these replace inherited variables of the same name |
| `labels` | object of strings | none |
| `size` | `{"cols","rows"}` | 200x120 |
| `name` | string | none: 1 to 32 of `a-z 0-9 - _ .`, starting with a letter or digit, not shaped like an address (`t7`) |

Other parameters (the client sends `no_parent` and `no_notify`) are ignored. Sizes are clamped to 1..1000. The
program's environment is the core's environment, then `env`, then `TERM=xterm-256color` unless `TERM` is set.
`argv[0]` is looked up in `PATH`. Returns the terminal record (section 6) without `foreground`. Emits `created`.

### terminal.list

Params: `all` (bool, default false: running terminals only), `labels` (object: only terminals carrying all of them).
Returns `{"terminals":[record, ...]}` in order of creation.

### terminal.get

Params: `terminal`. Returns the record, with `foreground` for a running terminal.

### terminal.label

Params: `terminal`, `labels` (object of strings; an empty value removes the label). Returns the record. Emits
`labels` when something changed.

### terminal.kill

Params: `terminal`. Ends the program (section 7) and returns the record once it has finished: `reason` is `killed`
(unless the program had already ended), `signal` the signal that ended it or `exit_code` its exit code. For a
terminal that has already finished it returns the record at once.

### terminal.rm

Params: `terminal`. Removes a finished terminal; error `live` for a running one. Returns `{}`. Emits `removed`.

### terminal.read

Params: `terminal`, `lines` (default 0). Returns `{"text","complete","how"}` and, when the answer is shorter than
asked, `"why"`:

* `lines` = 0: the screen. `how` is `screen`, `complete` is true.
* `lines` > 0 on the main screen: up to `lines` rows of history above the screen, then the screen. `how` is
  `history`; `complete` is true when the history held at least `lines` rows.
* `lines` > 0 on the alternate screen: the screen alone, `how` is `screen`, `complete` is false, `why` is
  `alternate_screen`. The previous core could scroll a full-screen program to read past its screen (`how`
  `stitched`); this core never moves a program to read it.

`text` is plain text: rows that the program's line wrapped across are joined into one line, trailing blanks of each
line and trailing empty lines are left out, lines are separated by `\n`. A finished terminal can be read. The history
holds up to 10,000 rows or 8 MiB of the main screen; the alternate screen has none.

### terminal.attach and events.subscribe

Sections 5 and 8.

## 5. Attach

Params: `terminal`, `cols`, `rows` (default 200x120), `history` (rows of history put before the screen in the
paint, default 0), `observe` (default false).

The reply:

```json
{"channel":3,"terminal":{record with foreground},"automatic_input":true,"resize_notifications":false}
```

### 5.1 Order

The core queues, in this order and with nothing in between: the reply on channel 0, then **exactly one DATA frame with
the paint** on the new channel, then the terminal's bytes from the moment of the paint on. The paint reflects exactly
the bytes before it and the live bytes are exactly those after it: no gap, no duplicate. Every attach gets its own
paint; other channels of the terminal are not affected by an attach.

### 5.2 The paint

Fed to a fresh terminal emulator of the terminal's size, the paint rebuilds the screen: cells with colours and
attributes, the cursor (also the pending wrap at the last column), the scroll margins, the input modes (application
cursor keys and keypad, bracketed paste, mouse reporting, focus reporting), the cursor shape, the title and, if active,
the alternate screen with the main screen kept underneath it. The paint begins with a reset (`CAN`, `CSI ! p`, modes
off, `CSI ? 1049 l`, `CSI H CSI 2 J`), so a receiver that already has a screen ends up in the same state as a fresh
one. Then come, with `history` > 0 and on the main screen, up to that many history rows pushed into the receiver's
scrollback; then the main screen; then, if active, `CSI ? 1049 h` and the alternate screen; then the modes, the cursor
shape and `OSC 2 ; title ST`.

Rows that wrapped are drawn as one continuous line, so a receiver keeps them as one line. The previous core drew every
row as its own line; the application's test of that behaviour (job-8vg.23) changes with this core.

Not part of the paint: a cursor saved with `ESC 7`, origin mode, custom tab stops, character sets. The `vt100` 0.18
emulator the core uses does not expose them.

### 5.3 Size

Every attach that is not `observe` claims a size: the size it attached with, or the size of its latest RESIZE. The
terminal has the size of the claim that was used last: the attach that attached, typed (DATA) or resized most
recently. When that attach leaves, the claim used before it applies; when none is left the terminal goes back to
200x120. The reply's record already shows the size after the claim. A size change resizes the terminal (the program
gets SIGWINCH) and the screen model, and emits `size`. There is no RESIZE from the core to the clients
(`resize_notifications` is false): a client learns the size from the record and the events.

### 5.4 Input

DATA from the client is written to the program and claims the size. AUTOMATIC_INPUT is written the same way but does
not claim the size: for input the application sends on the user's behalf, which must not take the terminal from the
view the user types in. FOCUS sends `CSI I` (focused) or `CSI O` to the program, only while the program has focus
reporting on (`CSI ? 1004 h`). An `observe` attach never changes the size, and its DATA, AUTOMATIC_INPUT, RESIZE and
FOCUS are ignored.

### 5.5 Flow control

The core has at most 256 KiB of DATA outstanding per channel: bytes sent but not yet returned in CREDIT. The paint
counts too. A client returns CREDIT as it consumes DATA (the application's client does so at once). What does not fit
waits on the channel. When more than 4 MiB waits, the core drops it and, once the client has returned credit again,
sends one new paint instead; the bytes in between are in it. A slow client never slows the program or the other
channels.

### 5.6 End

When the program has finished, the core sends what remains, then CLOSE with

```json
{"exit_code":7,"finished_ms":1765400000000,"reason":"exited","signal":null}
```

`reason` is `exited` (the program ended by itself, also by a signal it did not get from the core), `killed` (after
`terminal.kill`) or `server_stop` (the core shut down). `connection_lost` is the client library's word for a connection
that dropped; the core never sends it. CLOSE from the client ends the attach: its size claim goes, the program goes on.
When a connection ends, all its attaches end the same way.

## 6. Terminal record

| field | meaning |
|---|---|
| `address` | `t1`, `t2`, ... |
| `argv`, `cwd` | as started (`cwd` absolute as given or inherited) |
| `cols`, `rows` | the current size |
| `created_ms`, `finished_ms` | Unix time in milliseconds; `finished_ms` null while running |
| `state` | `live` or `finished` |
| `pid` | the program's process id (also the id of its process group and session; on Windows the first process of the terminal's job object) |
| `exit_code`, `signal`, `reason` | null while running; see 5.6 |
| `foreground` | `{"pid","name","argv","cwd"}` of the leader of the terminal's foreground process group, in `get`, `list` and `attach` replies of a running terminal. On Linux from `/proc`; on Windows, which has no foreground process group, the newest process of the terminal's job with its image name without `.exe` (`ssh.exe` reads `ssh`); elsewhere only `pid` is filled. |
| `labels` | object of strings |
| `name` | string or null |
| `title` | the title the program set (`OSC 0`/`OSC 2`), control characters removed, at most 512 characters |
| `screen` | always `exact` |
| `status`, `status_ms` | always null: the core does not implement the previous core's `OSC 7501` status reports |
| `turn` | always 0 |
| `keep` | always false |

## 7. Programs

Each program runs in a new session with the terminal as its controlling terminal; its process id is the id of the
session and of its first process group. On Linux the program gets SIGKILL when the core ends in any way, a crash or a
SIGKILL included (`PR_SET_PDEATHSIG`; every program is started from one thread that lives as long as the core), and
the closed terminal hangs up its session. A program that ends is finished once its output is drained (at most 0.5 s
after it exited, so a process it left behind holding the terminal does not keep it running).

Ending a program (`terminal.kill` and shutdown): SIGHUP to the program's process group and to the terminal's
foreground process group; after one second, if it still runs, SIGTERM; after another second SIGKILL, also to every
process of the program's session (Linux). At shutdown the core also kills, on Linux, every process still in the session
of any of its programs, so background jobs in process groups of their own do not outlive the core.

A session is swept only while it is provably still the program's: one of the processes the core knows to be in it
(the leader, or a member noted when the leader ended, before the core reaped it), identified by pid and start time,
must still be in the session. A session whose number was reused by an unrelated process after the program's whole
session ended is therefore never touched; if no such proof is left, a leftover outlives the core instead. A process
that left the session with `setsid` is not found, and on macOS only the process groups are signalled (not verified).

**Windows.** Each terminal is a pseudo-console (ConPTY). The program is started suspended, put into a job object of its
own and then resumed, so everything it starts belongs to the job. The job is created to end its processes when its last
handle closes: when a finished terminal is released, and when the core ends in any way, a crash or a kill included,
nothing of its programs is left (unless a process broke away from the job). Ending a program: closing the pseudo-console
(its programs get `CTRL_CLOSE_EVENT`, the counterpart of SIGHUP); after one second, if it still runs, the job is
terminated (Windows has no separate polite terminate; the exit code is then 1 and `signal` is always null). The console
host keeps the output open after the program has ended, so the core closes the pseudo-console once the program has
ended and its output has been quiet for 150 ms, and takes the last output until the console host closes the pipe (at
most 0.5 s each). A `terminal.run` without `argv` starts PowerShell 7 (`pwsh.exe`) when it is on the program's `PATH`,
else Windows PowerShell; `cmd.exe` or any other program is chosen by `argv`, which is quoted for the Microsoft C
runtime's rules and found the way `CreateProcessW` finds it.

## 8. Events

`events.subscribe` params: `labels` (only terminals carrying all of them), `terminal` (only this address). The reply
`{"channel","seq","terminals"}` carries the matching terminals at that moment and the sequence number they reflect.
Then the channel carries JSON lines, one per DATA frame or several, each ending with `\n`:

```json
{"jsonrpc":"2.0","method":"event","params":{"seq":12,"terminal":"t3","type":"finished","data":{...}}}
```

| type | data |
|---|---|
| `created` | the record |
| `labels` | `{"labels"}` after the change (sent to subscribers matching the labels before or after it) |
| `size` | `{"cols","rows"}` |
| `finished` | `{"exit_code","finished_ms","reason","signal"}` |
| `removed` | `{}` |

`seq` grows by one for every event of the core, whoever receives it. Every 15 seconds a
`{"jsonrpc":"2.0","method":"heartbeat","params":{"seq":N}}` line comes. A subscriber with more than 1 MiB of lines
waiting loses them and gets `{"jsonrpc":"2.0","method":"missed","params":{"seq":N}}` once it has room again; it should
subscribe again for a new snapshot. Flow control is that of section 5.5. The previous core also sent `foreground`,
`status` and `turn` events; this core does not (the application does not read them).

## 9. Terminal queries

The core answers three queries itself and removes them from what clients receive: primary device attributes
(`CSI c`, answer `CSI ? 62 ; 22 c`), the status report (`CSI 5 n`, answer `CSI 0 n`) and the cursor position report
(`CSI 6 n`, from the screen model). So a program gets exactly one answer whether no client, one or several are
attached. Every other query passes through to the clients, whose terminals answer through their input.

## 10. Differences from the previous core

* Started as a child on an explicit socket in a private directory; ends with its parent through the parent pipe.
  No server daemon, sessions, systemd units, state files, adoption of programs after a restart or marker files.
* No exported variables in programs' environments.
* Paints keep wrapped rows joined (5.2).
* `terminal.read` never scrolls a full-screen program (`stitched` does not exist).
* No `OSC 7501` status reports, no `foreground`, `status` or `turn` events; `holders` is empty.
* Background jobs of programs are killed at shutdown (Linux).
