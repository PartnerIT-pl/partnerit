# The link between a window and a core

A PartnerIT window and a `partnerit-core` exchange everything over one byte stream: the link. This document describes
what travels on it once the handshake is done: the frames, the five classes of traffic and the order in which they are
written. The crate `partnerit-link` implements both ends; the core program, the window and a headless test client use
the same types.

The handshake (hello, nonce, the window key's signature, the version check) runs before the first frame and is
described in its own section once it is implemented. Files, the clipboard, compression and the relay of the browser's
DevTools protocol are later additions to this protocol.

## 1. Transport

Any reliable, ordered byte stream in both directions: a Unix socket, a named pipe, the standard streams of `ssh`, a TLS
stream, an RDP dynamic virtual channel. The crate takes one `AsyncRead + AsyncWrite` stream (`CoreEnd::new`,
`WindowEnd::new`) or a separate read half and write half (`from_parts`). Either end may close the stream; the other
end then fails every waiting call, ends every channel with the reason "lost" and ends its receivers.

## 2. Frames

```
[u32 channel, little-endian][u8 kind][u32 length, little-endian][payload: length bytes]
```

The format of the pseudo-terminal protocol (`partnerit-core/PROTOCOL.md`, section 3), with the kinds of the link.
Channel 0 carries JSON-RPC 2.0 messages, one per DATA frame. Every other channel is opened by a call on channel 0 whose
reply names it; the core chooses the numbers, from 1, and never reuses one on the same link. A frame of an unknown kind,
or for a channel the receiving end does not know (closed a moment ago, never opened), is ignored. The largest payload
either end accepts is 16 MiB; a larger frame ends the link.

| Kind | Name | Payload |
|---|---|---|
| 0 | DATA | Channel 0: one JSON-RPC message. Byte stream: bytes. Events channel: JSON lines. Frame stream: a binary message, or the last part of one. |
| 1 | CREDIT | u32 LE: bytes of DATA (and AUTOMATIC_INPUT) the receiver has consumed on a byte stream or events channel. |
| 2 | CLOSE | From the core: a JSON reason, or empty. From the window: empty. Nothing follows on the channel in either direction. |
| 3 | RESIZE | Terminal, window to core: u16 LE columns, u16 LE rows. |
| 4 | FOCUS | Terminal, window to core: one byte, 1 focused, 0 not. |
| 5 | TEXT | Frame stream: one JSON message (from the core a control message of the view, from the window an input event). |
| 6 | AUTOMATIC_INPUT | Terminal, window to core: input sent on the person's behalf; it does not claim the terminal's size. |
| 7 | ACK | Frame stream, window to core: u32 LE, binary messages the window has drawn. |
| 8 | PART | Frame stream, core to window: a part of a binary message that is not its last; the message ends with a DATA frame. |

## 3. Channel 0

Requests carry an `id` and get exactly one reply with the same `id`, with `result` or `error`. Replies may come in
another order than the requests. Notifications carry no `id` and get no reply.

The window's requests: `ui.call`, `ui.subscribe`, `terminal.attach`, `relay.open`, `view.open`. Its notification:
`answer`. The core's notifications: `question`, `withdrawn`.

Errors:

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"terminal_not_found","data":{"kind":"api","code":"terminal_not_found","data":{"id":"t9"}}}}
```

| `data.kind` | `code` | when |
|---|---|---|
| `api` | -32000 | the command failed; `data.code` and `data.data` are the `ApiError` of `crates/services` (the page translates the code). A request the core dropped without an answer gets the code `core_error`. |
| `unknown_method` | -32601 | no such method |
| `invalid_params` | -32602 | the parameters do not have the method's shape |

A message on channel 0 that is not JSON is ignored and logged by its length.

## 4. The five classes

### 4.1 Commands

```json
{"jsonrpc":"2.0","id":3,"method":"ui.call","params":{"command":"ssh_connect","args":{...}}}
```

`command` names one command of `crates/services` or an `auth.*` command; `args` are its arguments. The reply's `result`
is the command's result. Arguments and results pass through the link as the JSON text the sender wrote: neither end
parses or rewrites them, so the page keeps its contracts. A failed command answers with the `api` error above.

### 4.2 Events

`ui.subscribe` (no parameters) answers `{"channel":N,"seq":S}`: the events channel and the sequence number of the last
event before it. Then the channel carries JSON lines, each ending with `\n`, in DATA frames (a line may be split across
frames):

```json
{"type":"event","seq":12,"event":"kb_changed","payload":{...}}
{"type":"missed","seq":40}
```

`seq` grows by one for every event the core emits on the link, whether or not a subscription is open. `event` and
`payload` are the name and the JSON payload the services emitted (`approvals`, `kb_changed`, session rows, the sync
status), passed through. Flow control is CREDIT by whole lines (section 6): with more than 1 MiB of lines waiting, the
waiting lines are dropped, and once the window returns credit it gets one `missed` line with the `seq` of the last event
dropped; it should then load its state again. CLOSE from the window ends the subscription.

### 4.3 Byte streams

`terminal.attach` and `relay.open` take parameters the core's program interprets and answer
`{"channel":N,"result":{...}}`. Both directions carry DATA, metered by CREDIT (section 6).

A **terminal**: the core queues, in this order, the reply on channel 0, then exactly one DATA frame with the paint, then
the terminal's bytes from the moment of the paint on. The window sends typed input as DATA, input on the person's behalf
as AUTOMATIC_INPUT, and RESIZE and FOCUS. When more than 4 MiB of output waits beyond the window's credit, the core
drops it; once the window returns credit the core sends one new paint (one DATA frame) and the bytes after it. When the
program ends, the core sends what remains and CLOSE with `{"exit_code","finished_ms","reason","signal"}`. CLOSE from the
window leaves the terminal; the program goes on.

A **relay** (`relay.open {target:"server"}` for the login view; in the local-browser mode `{session, host, port}` to an
origin approved in that session; the core's program refuses every other target): relayed bytes in both directions.
Nothing is dropped: a sender that is ahead of the receiver's credit waits.

### 4.4 Frame streams

`view.open {session}` answers `{"channel":N,"result":{...}}` (the result of `crates/services/src/desktop_view.rs`:
view, size, control). The core sends the messages of `desktop_view.rs` unchanged: its JSON control messages (`size`,
`pointer`, `closed`) as TEXT, its binary messages (16-byte header, then raw RGBA or a JPEG) as DATA, or, when longer
than 64 KiB, as PART frames and a final DATA frame that the window joins. The window sends its input events as TEXT and
ACK after it has drawn binary messages. CLOSE from the core carries a JSON reason; CLOSE from the window leaves the view.

At most three binary messages are unacknowledged on a channel; the rest wait in the core. A binary message that is a
**whole picture** (one rectangle at 0,0 the size of the desktop, flagged as the last of its update) replaces every binary
message of its channel that has not started to go out; TEXT messages stay, in order. The core's program learns how many
binary messages it may send again (`ViewEvent::Released`): one for each acknowledged by the window and one for each
replaced, so the window of `desktop_view.rs` and the link's window agree.

### 4.5 Questions

```json
{"jsonrpc":"2.0","method":"question","params":{"id":"q4","kind":"ssh_password","core":"...","session":"s1","payload":{...}}}
{"jsonrpc":"2.0","method":"answer","params":{"id":"q4","choice":"ok","value":"..."}}
{"jsonrpc":"2.0","method":"withdrawn","params":{"id":"q4"}}
```

The core asks; `id` is unique on the link, `kind` is one of `ssh_password`, `host_key`, `su_password`,
`rdp_certificate`, `rdp_password`, `vnc_password`, the web kinds and `approval`; `payload` is what the window shows. The
window answers with a `choice` and, for a credential, a `value`. The core sends `withdrawn` when it no longer waits (the
question was dropped, answered elsewhere, timed out, or its session ended); an answer to a question that is not open is
ignored. With no window attached the core does not ask.

**A `value` is a secret.** Neither end logs or formats it. The window writes it straight into the frame's buffer,
reserved large enough that it never grows, and zeroes the buffer once it is written (or dropped unwritten). The core
reads channel 0 without a buffering layer, parses the value straight into the `Secret` of `crates/credentials` (no
`Debug` output, zeroed when dropped) and zeroes the frame's buffer after parsing. Copies made outside the crate (the
TLS layer, the kernel) and serde_json's scratch buffer for a string with escapes are not zeroed.

## 5. Scheduling

Each end writes its frames in three tiers; a tier is served only when the tiers above it have nothing ready:

1. **control**: every frame on channel 0, and CREDIT and ACK of every channel;
2. **streams**: terminal bytes and paints, relay bytes, event lines, input on a view, and the CLOSE of those channels;
3. **frames**: the messages of desktop views, channel by channel in turn.

Within a tier frames keep the order in which they were queued. So the reply that opens a channel always precedes the
channel's first frame, a question or an answer is never behind a picture, and a terminal's bytes are never behind a
picture. Binary messages longer than 64 KiB go out in 64 KiB parts and the tiers above are looked at again between two
parts: on a slow transport a picture delays a question by one part, not by the picture. A frame channel never holds more
than the latest whole picture behind the ones in flight (section 4.4).

The receiving end never waits on its program: it hands every frame to the channel's queue at once, so a window that is
slow to draw a view does not hold up the terminal bytes, events or answers that follow on the link. The queues stay
bounded by the credit (byte streams, events) and by the window of three (frame streams).

## 6. Flow control

A sender may have at most 256 KiB of DATA (and AUTOMATIC_INPUT) on a byte stream or events channel that the receiver
has not returned as CREDIT. The receiver returns CREDIT when its program takes the bytes, not when they arrive. What
does not fit waits on the channel:

- a terminal's output: over 4 MiB waiting, everything waiting is dropped and a paint replaces it (4.3); the paint is
  sent whatever the credit;
- relayed bytes: the sender waits while one window of bytes is waiting;
- event lines: whole lines only; a line goes out whole once any credit is left (the credit may go below zero by one
  line), over 1 MiB waiting the waiting lines are dropped and `missed` follows (4.2).

Frame streams are metered by ACK instead (4.4).

## 7. Logging

Each end may be given a log function. A log line names channels, kinds, lengths, methods, numeric request ids and
question ids. It never holds a payload, terminal content, command arguments, an answer's value or the text of a parse
error (which can quote the input). `Debug` of the crate's types follows the same rule.
