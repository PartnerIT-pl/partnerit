# The link between a window and a core

A PartnerIT window and a `partnerit-core` exchange everything over one byte stream: the link. This document describes
how a link opens (the handshake that proves the window's key) and what travels on it then: the frames, the five classes
of traffic and the order in which they are written. The crate `partnerit-link` implements both ends; the core program,
the window and a headless test client use the same types.

Files, the clipboard, compression and the relay of the browser's DevTools protocol are later additions to this protocol.

## 1. Transport

Any reliable, ordered byte stream in both directions: a Unix socket, a named pipe, the standard streams of `ssh`, a TLS
stream, an RDP dynamic virtual channel. The crate takes one `AsyncRead + AsyncWrite` stream (`Acceptor::accept_stream`,
`connect_stream`) or a separate read half and write half (`Acceptor::accept`, `connect`). Either end may close the
stream; the other end then fails every waiting call, ends every channel with the reason "lost" and ends its receivers.

**WSS** (`partnerit_link::wss`, the crate's `wss` feature). The window opens TCP to the jumphost's front listener
(port 7443), TLS 1.3 with the server name `<account>.<jumphost>`, and a WebSocket on `/partnerit-link` (any other path
gets 404); the link's bytes travel as binary WebSocket messages of at most 64 KiB, and either end closing the WebSocket
ends the link. The front hands the TCP connection, its ClientHello unread, to the account's core, which terminates TLS
itself. Its certificate is issued for the server name the window asked for by the core's own certificate authority
(an ECDSA P-256 key and a self-signed certificate in `<data>/wss/`, made at the first start of a core whose WSS switch
is set), or is the configured certificate (`tls_cert`, `tls_key`), whose chain file ends with the authority windows
pin. The binding value of the handshake (section 2) is 32 bytes of the TLS exporter (RFC 8446, section 7.5) with the
label `EXPORTER-PartnerIT-link-binding` and no context. The window trusts one authority per core, the one it pinned
when it paired, as the only trust anchor of rustls' standard WebPKI verifier; another certificate ends TLS and the
window reports `untrusted_certificate`. A pairing connection accepts a certificate the window has not pinned, but the
TLS handshake signature is still verified with that certificate's key; the window pins the authority from `paired` only
after the core's code proof checked and the presented certificate verifies against that authority for the server name
(`untrusted_certificate` otherwise). A man in the middle holds two TLS connections with two exporter values, so neither
the window's signature nor a code proof passes through it. Behind a TLS-terminating proxy (`behind_proxy` on the core,
`Target::behind_proxy` on the window) the binding value is empty: weaker, because a signature is then bound to the
core's nonce and to the authority the window pinned (section 2), not to the connection, and the proxy sees the link in
plaintext. The core takes at most 32 connections through TLS and the
WebSocket at once, each within 10 seconds, before the handshake's own limits apply.

## 2. Handshake

Every link opens with a handshake, and nothing else of the window is read before it ends. Its messages use the frame
format of section 3: each is one DATA frame on channel 0 holding one JSON object whose `type` names it, at most 64 KiB
of payload. They are not JSON-RPC. The core's end of the link (`CoreEnd`) exists only after the window's key has been
proved and accepted (`Verified::open`), and it reads the window's frames only after the welcome has gone out
(`Opening::send`), so no call, subscription, terminal, relay or view of a window is acted on before. A frame of any other shape where a handshake message is due (a `ui.call`, a
`terminal.attach`) ends the handshake with a refusal.

```
accepting side -> core   {"type":"transport","transport":"ssh","x11":{"DISPLAY":"localhost:10.0"}}
window -> core           {"type":"hello","version":"0.2.10","protocol":1,"min_protocol":1,"window":{"id":"w-…","key":"<public key>"},
                          "resume":{"session":"ws-…","token":"<resume token>"},"desktop":{…},
                          "compression":["zstd"]}
core -> window           {"type":"challenge","nonce":"<32 random bytes>","instance":"<core instance id>"}
window -> core           {"type":"proof","signature":"<64 bytes>"}
core -> window           {"type":"welcome","core":{"instance":"…","host":"…","account":"…","version":"0.2.10",
                          "protocol":1,"min_protocol":1,"capabilities":["core_ready","issues_list",…]},
                          "transport":"ssh","window_session":"ws-…","resume_token":"<fresh token>","generation":7,
                          "outlives_logout":true,"interactive_session":true,"transports":["local","ssh"],"key_changes":[…],"compression":"zstd","x11":true}
either step, core -> window  {"type":"refused","code":"…","message":"…","versions":{"core":"…","window":"…",
                              "core_protocol":1,"window_protocol":0,"update":"window"}}
```

Keys, nonces and signatures are written in URL-safe base64 without padding.

**The transport.** The accepting side, the process that receives the window's connection on the core's computer,
writes the statement as the first frame on the core's stream before it passes on any byte of the window
(`state_transport`): the window itself for a local link (`local`), `partnerit-core stdio` for SSH (`ssh`). A window
behind `stdio` cannot choose the label: its own first frame reaches the core after the statement and is read as the
hello. A core that takes a WSS connection terminates TLS itself, and a core on Windows opens the RDP link channel
(`PartnerIT::Link`) in its own session itself, so each knows its transport (`Stated::ByCore`); `wss` or `rdp` stated on
a stream is refused (`transport_refused`). The label is an
audit field and a switch, not a protection: any process of the account can connect to the core's socket and state
any other label.

**The X11 display of an SSH link.** The statement of `ssh` may carry `x11`, an object with the `DISPLAY` that `sshd`
set up for the login and the path of its cookie file `XAUTHORITY` (only when the login's environment has one: `sshd`
sets none, and the cookie then goes to the default `~/.Xauthority`). `partnerit-core stdio` writes `x11` only when the
window's command carries `--x11` (the window forwards X11) and reads the values from its own environment; without
`--x11` the environment is ignored. The core takes only the names `DISPLAY` and `XAUTHORITY`, each a non-empty string of
at most 4096 bytes without control characters, and only a statement of `ssh`; `XAUTHORITY` without a `DISPLAY` and
anything else is dropped. The values come from the accepting side, never from the window's hello, which has no such
field. The cookie itself is never passed on, only its path. The welcome says `x11: true` when the core holds a display
for this link (the field is absent otherwise); a window that asked for forwarding and gets none tells the person.

**Over SSH** (`process` and `stdio` in this crate). The window runs `ssh -T [options] <account>@<jumphost> partnerit-core
stdio` and speaks the handshake over the process's standard streams; `stdio` attaches to the account's core or starts it,
connects to its socket (after the same checks of the socket's owner as the local transport), states `ssh` and copies bytes
both ways, so its output carries nothing but frames. The window's `ssh` has `ClearAllForwardings`, no
control master, `ForwardAgent` as the core's entry says (off by default) and X11 forwarding as the entry says (off by
default: `ForwardX11=no`) as its first options, so no option of the person's `ssh_config` can add a forwarding to the
link. An entry that forwards X11 says untrusted (`ForwardX11=yes`, `ForwardX11Trusted=no`, `ForwardX11Timeout=0`: the
trust is stated because Debian's `ssh_config` makes a bare `-X` trusted, and the 20-minute timeout of an untrusted cookie
would break a long-lived link) or trusted (`ForwardX11=yes`, `ForwardX11Trusted=yes`, as `-Y`), and the remote command
becomes `partnerit-core stdio --x11 …`. The window pairs in the link's own SSH login, so the person
answers `ssh`'s questions once: its first link runs `partnerit-core stdio --pair-for <window key>`, which, before the
first byte of the core, writes one handshake-format message to the window, `{"type":"pairing_code","code":"…"}`, with
the valid automatic pairing code (or a new one) when the core does not accept that key, without `code` when it does, and
with `"unavailable":true` in place of the code when none could be had (the window reports `pairing_unavailable`). The
window then sends a pairing hello with that code, or a plain one. A link after a break
runs plain `partnerit-core stdio` and never pairs. When `ssh` ends before the welcome, its
error output and exit status give the code: `ssh_auth_failed`, `ssh_host_key_failed`, `ssh_unreachable` (the only one a
window tries again) or `remote_core_missing`. The window kills its `ssh` when the link ends.

**Over RDP** (the window's `rdp_link.rs`, the core's `rdp.rs`, `partnerit-rdp`'s link channel). The window logs on to
the Windows account's session with its RDP client (NLA required; the certificate and the password are asked in the
window) and registers the dynamic virtual channel `PartnerIT::Link`. The account's core opens the channel's server end in
its own session (`WTSVirtualChannelOpenEx`), whenever an RDP client is connected, and serves one link on it with the
transport it knows itself (`Stated::ByCore(Transport::Rdp)`); the binding value is empty, as on the other transports,
the RDP logon being the connection's authentication. The link's bytes travel as DVC messages of at most 64 KiB in
each direction (each read on the core's side is one chunk with its `CHANNEL_PDU_HEADER`, reassembled by the core). The
core closes the channel when the link ends and opens it again; a refused handshake therefore ends that channel, and the
window may link again on the same connection once it reopens. The core starts the handshake, and its time limit, with
the window's first message (the window always writes first), not when the channel opens: a reopened channel may wait
for many seconds while the window runs its worker job. When the channel does not open within a few seconds (no
core runs in the session), or the core does not accept the window's key, the window starts the PowerShell worker in the
same connection (Win+R and `\\tsclient\ai\agent.ps1` on the connection's redirected drive, the RDP tools' worker) and
has it run `partnerit-core pair --for <window key>` on a first link (it attaches to the core or starts it, and prints
`accepted`, `code <code>` or `unavailable`), or `partnerit-core start` after a break; a link after a break never pairs.
The window disconnects the RDP connection when the link ends: the Windows session stays, disconnected and not logged
off, with the core and its programs, and the next connection reaches the same session. Every connection runs NLA, so a
link after a break asks the person for the password again; the window keeps no copy.

**The hello.** `version` is the PartnerIT version of the window. `window.id` names the window installation and
`window.key` is the public half of its Ed25519 window key. `resume` asks to resume a window session with the token the
last welcome gave. `desktop` (the person's `DISPLAY` or `WAYLAND_DISPLAY`, `XAUTHORITY` and session bus, for a local
core) is passed to the core's program as it is.

`desktop` is an object of environment variables. The core takes only the keys `DISPLAY`, `WAYLAND_DISPLAY`,
`XAUTHORITY` and `DBUS_SESSION_BUS_ADDRESS`, each a non-empty string of at most 4096 bytes without a NUL, and ignores
every other key and value. It uses them only on a local link: the programs with a graphical interface that it starts
from then on (the person's terminals, agent launches) get them in place of its own graphical variables. On any other
link it ignores `desktop` and gives those programs a display session (`view.open` with `kind: "display"`, section 5.4).

**The version and the protocol.** A window and a core link when their link protocols are compatible, whatever their
versions of PartnerIT (owner's decision, 2026-12-21; job-q38c). Each end has a current protocol (`protocol`) and the
oldest one it still speaks (`min_protocol`), defined once in `handshake.rs` (`PROTOCOL`, `MIN_PROTOCOL`). Two ends are
compatible when the older of their current protocols is one both still speak: `min(a.protocol, b.protocol) >=
max(a.min_protocol, b.min_protocol)`. The core reads the hello's `version`, `protocol` and `min_protocol` before the
rest of it; a hello without a protocol is from a window before v0.2.10 and counts as protocol 0, which no build
accepts. When the protocols are not compatible, the core refuses with `version_mismatch` and `versions`: both versions,
both current protocols and `update`, the end that is too old (`core` when its protocol is below the oldest the window
speaks, `window` otherwise). A refusal without the protocols comes from a core before v0.2.10, which refuses every
version but its own: the window tells the person to update that core. Another version with a compatible protocol
goes on to the challenge.

The protocol changes only on an incompatible change of this document or of a command's meaning. A new command, a new
optional field or a new event does not change it: an end ignores fields it does not know, and the window learns what a
core can do from the welcome's `core.capabilities`.

**The challenge and the proof.** The core answers a well-formed hello with a fresh nonce and its instance id. The nonce
is 24 random bytes from the system's generator and the mark `meantfor` (8 bytes, ASCII). The window signs, with the secret
half of its window key:

```
"PartnerIT link: window key proof for one use\0"
|| u32 LE length || the window's public key (32 bytes)
|| u32 LE length || the nonce (32 bytes)
|| u32 LE length || the core's instance id (UTF-8)
|| u32 LE length || the transport's binding value
|| u32 LE length || the use (ASCII)
```

The use is what the window itself knows it is linking, never what the other end says: `local`, `ssh`, `rdp`, `wss`
(a connection with a binding value), `wss authority=<SHA-256 of the pinned authority's DER, base64url>` (behind a
proxy), `wss pairing shown=<digest>` (behind a proxy, to pair; "Pairing" below), or empty when the window's code does not name the stream (since v0.3.2 none of PartnerIT's own links; a window up to v0.3.1 leaves it
empty over RDP). The core
builds the same text from its own side: the transport it knows and the authority it gives a pairing window to pin. It
accepts the empty use on `local`, `ssh` and `rdp`, never on `wss`; `wss pairing …` only from a hello that pairs, whose
code it then checks even for a key it accepts.

**Ends before v0.3.0** speak the same protocol 1 and do not know the use. Their nonce is 32 random bytes, and the
message they sign and check has the context `PartnerIT link: window key proof\0` and ends with the binding value. A
window that finds the mark in the nonce signs only the message with the use; without the mark it signs the earlier one.
A core accepts both. Nobody between the ends can turn the use off: the mark is part of the nonce, so a challenge with
the mark taken away is another nonce, and its signature does not check at the core that sent the challenge. What stays
possible with an end before v0.3.0: over WSS behind a proxy (`behind_proxy`), where the binding value is empty, such a
window's signature opens a link to another core when a core that window links passes that other core's challenge on;
and a core before v0.3.0 behind a proxy accepts such a signature from any window. Both ends at v0.3.0 close it. Two cores
behind proxies that give windows the same authority to pin (one company authority for both) are not told apart by the
use.

The binding value is the TLS exporter value of the connection on WSS, computed by each end from its own TLS session,
and empty on the other transports, whose own authentication (the socket's owner, `sshd`, the RDP logon) carries the
link. A signature therefore opens no other handshake: not one with another nonce, not one of another core instance,
not one over another TLS connection, not one for another use. The core checks it strictly (Ed25519 without malleable or non-canonical
signatures, no weak keys), and only then asks its program whether it accepts the key (`WindowKeys`: the keys in
`authorized_windows`). A key that is not accepted is refused with `window_key_not_accepted`; the key store is never
asked about a key whose holder has not proved it.

**The welcome.** `core` names the core: its instance id, host, account and version, its `protocol` and
`min_protocol`, `build` (the commit it was built from; absent when the build was not stamped; a window of the same
version and another build says so and links all the same), and `capabilities`: the name of every command, request and stream the core serves (the `ui.call`
commands, the core's own `core_*` and `auth.*` commands, and the link methods `terminal.attach`, `view.open`,
`files.put`, `files.get` and `relay.open`). A window marks a feature whose command the core does not list as needing
a newer core instead of calling it; a call of an unlisted command still gets `unknown_command`. `transport` is the one the
accepting side stated. `window_session` is the window session the link is attached to: the resumed one, or a new one.
`resume_token` is a fresh token for that session. `generation` is the link's generation, which grows with every link to
the core. `outlives_logout` says whether the core will outlive the account's logout; on Windows it is always false,
because signing out of the session ends the core (a disconnected RDP session does not). `interactive_session` says whether
the core runs where programs with a graphical interface can be shown: on Windows, whether it runs in an interactive
session of its account (not in session 0); always true on the other systems. `transports` lists the transports
the core offers. `key_changes` (left out when empty) lists the pairings and revocations of window keys that no other
window has seen yet, oldest first, at most 50: `{event, key, at, window?, label?, transport?, by}`, where `event` is
`window_key_paired` or `window_key_revoked` (the kind of the change's audit record), `at` is in Unix seconds and `by`
is `pairing` (no window was attached), `confirmed` (the attached window confirmed it), `command` (`partnerit-core
windows revoke`) or `window` (the window revoked its own key with `core_window_unpair`, section 5.1). A change leaves the list once a window with another key than the one it is about has been welcomed
with it. The window checks that `core.instance` is the one it signed and that the core's protocols are compatible with its own
(`version_mismatch` otherwise); `core.version` may be another version. The
link's frames (section 3) start with the next byte in both directions; a window may send its first call right behind
its proof, and the core reads it once the welcome has gone out. The core attaches the link before it sends the welcome:
a window that has read it is the attached one, so what it does next (a call, or a step that asks its person) counts as
the attached window's.

The core's program may still refuse a proved window (`Verified::refuse`) with a code and a message of its own.

**The window session.** A core keeps one window session: its id, the window key it belongs to, the resume token of its
last welcome, and the numbers of its events (section 5.2). A hello's `resume` resumes it when it names the session's id
and carries that token, and the window proved the key the session belongs to; any other hello (no `resume`, a wrong or
used token, another key) gets a new session, which replaces the old one. Every welcome carries a fresh token, so a
token resumes at most once, and a token the window did not receive (the link broke during the welcome) resumes nothing.
The core keeps the token in memory only; a core that starts again has no session. The window keeps it in memory for the
core it links. The core's program writes one audit record per link: `core_link_opened` for a new session,
`core_link_resumed`, and `core_link_closed` when the link ends, with the reason (`ended`, `taken_over`, `replaced`,
`superseded`, `window_key_revoked`, `core_stopping`); each names the window (`{key, id, transport}`), the session and the generation.

**Generations.** Every link gets the next generation. Values that belong to a link, the hello's `desktop` and the
statement's `x11`, are given to programs only while that link is the current one: a newer link replaces them, and when
the current link ends the core gives none of them any more (`CurrentLink::detach`). The forwarded X11 display goes to
the terminals the person opens from that link and to nothing else: a request of a link carries the link's generation, and
a terminal opened from a link that is not the current one gets no display (display numbers are reused, so a stale
`DISPLAY` could reach the next link's screen). An agent launch never gets it. A link whose handshake finished after a
newer link attached is closed at once (`superseded`).

**One window per core.** A link that attaches while another is attached becomes the current one. When it resumed the
attached link's own session (the same window came back before the core saw its old link end) the old link is closed
(`replaced`). Otherwise the core writes `core_link_taken_over` (the new window and the one before it) and tells the old
window why before it closes that link: the notification `closing {reason: "taken_over", data: {window, transport}}`
(section 4). A window that was taken over does not link again by itself, forgets its token, and shows that another
window has the core; when the person links it again it takes the core back the same way.

**Linking again.** A window whose link broke (no `closing` came) links the same core again after 1, 2, 4, 8, 16 and then
every 30 s, presenting its token. It does not pair on such a link, so a key revoked meanwhile stays revoked, and it stops
on a refusal that another try cannot fix (the key, the version, the certificate, the work mode). With the session
resumed it subscribes with the number of the last event it saw (`ui.subscribe {since}`, section 5.2). It attaches its
terminals again (each with a paint that carries the history, section 5.3) and opens its desktop views again (each starts
with its size and a whole picture). A welcome with another core instance means the core was started again: the window's
terminals and views of the old instance are gone.

**Compression.** The hello's `compression` lists the compressions the window can read; `zstd` is the only one. The
core answers `compression: "zstd"` in the welcome when it offers it too (`Options::compression`, on by default), and
then both ends may send ZSTD frames (section 3); without it in both messages neither end sends one, and a ZSTD frame
that arrives anyway is ignored. A sender compresses, each frame on its own at zstd level 1 and only when the result is
smaller: the DATA frames of channel 0, event lines, and DATA frames of a terminal of at least 256 bytes. It never
compresses the frames of a frame stream (JPEG does not shrink), of a relay (the relayed bytes are TLS or a login
form), or an `answer` that carries a value (it may be a secret, section 5.5). Each frame is compressed alone, so no
text of another sender shares a compressed frame with a reply of the core.

**Pairing.** A core accepts a window key only after a pairing, which runs inside the handshake. `partnerit-core pair`
issues a one-time code: 16 characters of Crockford's base32 (`0-9`, `A-Z` without `I`, `L`, `O`, `U`), 80 random bits,
valid 10 minutes and for one pairing; a new code replaces the previous one. On the account's own transports (local, SSH, RDP)
the fifth wrong proof spends the code. Over WSS anybody who reaches the port can send a proof, so a wrong one leaves the
code as it is and counts against its source, like every failed handshake. It is kept in the code file
`pairing_code` (mode 0600) in the core's private runtime directory, the directory of its socket. A person types it
grouped as `ABCD-EFGH-JKMN-PQRS`; case, dashes and spaces do not matter, and `I`, `L` are read as `1`, `O` as `0`.

An automatic pairing (the local transport, `stdio --pair-for`, `pair --for`) never takes that code: it has its own, kept in
`pairing_code_automatic` with the same rules, issued on demand and reused while valid. The core checks a proof against
both codes; a match spends only the code it matched, so a person typing their code into a WSS window and an automatic
pairing at the same moment both succeed. A proof that arrives over WSS is checked against the person's code alone and does
not count against the automatic one.

```
window -> core   {"type":"hello", …, "pair":{"nonce":"<32 random bytes of the window>"}}
core -> window   {"type":"challenge", …}
window -> core   {"type":"proof","signature":"…","pairing_proof":"<32 bytes>"}
core -> window   {"type":"paired","proof":"<32 bytes>"}          (then the welcome, or a refusal)
```

Both proofs are HMAC-SHA256 keyed with the code's 16 canonical characters (ASCII) over:

```
"PartnerIT link: pairing code proof\0"
|| u32 LE length || the role: "window" or "core"
|| u32 LE length || the window's public key (32 bytes)
|| u32 LE length || the core's nonce (32 bytes)
|| u32 LE length || the window's nonce (32 bytes)
|| u32 LE length || the core's instance id (UTF-8)
|| u32 LE length || the transport's binding value
```

The core checks the signature first, as for every hello. When it already accepts the key, the window is welcomed
without `paired`, and the code is not spent. Otherwise it checks the window's proof against the code file: each check
counts one attempt (written before the comparison, under a lock), a match spends the code, and the fifth wrong attempt
spends it too. A wrong proof is refused with `wrong_pairing_code`; no valid code with `no_pairing_code`. A matching
proof leaves the decision to the core's program: while a paired window is attached, the program asks it to confirm
(question kind `pairing`, section 5.5) outside the handshake's 10-second limit, for at most 2 minutes, and refuses with
`pairing_declined` unless the answer is `confirm`. It then adds the key to `authorized_windows`, writes the audit
record `window_key_paired`, and sends `paired` with its own proof before the welcome; the window checks it
(`bad_pairing_proof` otherwise) and so knows the core holds the code. On WSS `paired` also carries `authority`, the
certificate (DER, URL-safe base64) of the authority the window pins for this core (section 1, "WSS"); `proof` does
not cover it, `authority_proof` does: HMAC-SHA256 keyed with the code over the context
`PartnerIT link: pairing authority proof\0`, the 32 bytes of `proof` and the certificate. The window checks it when it is
there, and behind a proxy it must be there (`bad_pairing_proof` otherwise). A core before v0.3.0 does not send it; without
a proxy the authority travels inside the TLS connection whose exporter value `proof` covers. On WSS a pairing hello is
checked against the code even when the core already accepts the key, so a window that lost its pinned authority can pin
it again; elsewhere such a window is simply welcomed and its code is not spent. A pairing window waits up to 150
seconds for the welcome (`PAIRING_TIME_LIMIT`).

**Pairing behind a proxy.** The binding value is empty there, so the window also says where its TLS ended: its `proof`
message carries `shown {name, chain}`, the server name it asked for and the certificates (DER, URL-safe base64, the
server's own first) it was shown. The digest in the use it signs is SHA-256 (URL-safe base64) over the name, then each
certificate preceded by its length (u32 LE). Once the code matched, the core verifies that chain for that name against
its own authority and refuses with `untrusted_certificate` when it does not verify: the key is not added and no link
opens. The proxy's certificate must therefore be of the authority the core gives (the last certificate of `tls_cert`), as
the window has always required. An end before v0.3.0 does not do this, so a pairing behind a proxy needs both ends at
v0.3.0 and is refused with `version_mismatch` and the end to update otherwise. A window that paired earlier keeps its
link and the authority it pinned.

Who carries the code: on the local transport the window reads it from the code file (or issues one there, as `pair`
does) after the socket's owner checked out, and the person types nothing (`link_local`); over SSH `partnerit-core stdio
--pair-for` sends it in the link's own login ("Over SSH" above); over RDP the PowerShell worker the window starts in
the link's own RDP connection runs `partnerit-core pair --for <window key>` and the window reads the code from the
worker's result ("Over RDP" below); over WSS the person types it.

**The window key.** One Ed25519 key pair per window installation, made at first use; its secret half stays in the
workstation's key store (`WindowKeyPair::load_or_create` over a `WindowKeyStore`), and only the public half leaves the
workstation.

**Resume tokens are secrets.** Neither end logs or formats them (`Debug` shows `Secret(hidden)`). Each end builds the
hello and the welcome in a buffer reserved in advance that never grows, and zeroes it once written; received handshake
messages are zeroed after parsing.

**Limits.** The core counts handshakes per source (the peer's address on WSS, the transport elsewhere; the program
names it):

- a handshake must reach a checked signature within 10 seconds (`CoreConfig::time_limit`); a slower one is refused with
  `handshake_timeout` and closed;
- a message longer than 64 KiB is refused from its header, before its payload is read;
- after 10 failed handshakes of a source within 60 seconds, only a window key the core accepts gets a link from it;
  every other handshake is refused with `too_many_attempts` until the oldest failure is 60 seconds old, and does not
  extend the wait. The failures of others at an address the window shares with them (a proxy, a network behind one
  address) therefore do not keep it out;
- at most 8 handshakes of a source are open at a time (`AttemptLimits`); an IPv6 source on WSS is its /64 network. One
  more is refused with `too_many_attempts` before its hello is read. A window that proved its key early is a source of its
  own (below).

**The early proof.** The 8 open handshakes, and on WSS the front's limits on connections
(`partnerit-core/packaging/jumphost.md`, "Limits"), come before the handshake has proved a key, so someone at the same
address who keeps using them up would keep a paired window at that address out. A window that links over WSS therefore proves
its key in the TLS ClientHello already, which both the front and the core read without answering anything
(`early.rs`). The proof is the first entry of the hello's list of application protocols (ALPN, RFC 7301; `http/1.1`
follows): `partnerit-early/1/` and, in URL-safe base64 without padding,

```
u64 LE  the time, in seconds since 1970
|| 16 random bytes, the nonce
|| the key's name: the first 16 bytes of SHA-256("PartnerIT link: the key of an early proof\0" || the public key (32 bytes) || time || nonce)
|| 64 bytes, the window key's signature over "PartnerIT link: early proof of a window key\0" || time || nonce || the server name (lower case)
```

It counts when the name is that of a key the core accepts, the signature checks for the server name of the same hello, the time
is at most 10 minutes off the reader's clock, and the nonce was not used with that key before. It then gives the connection
a place in the share of that key: at the front 30 connections a minute and 8 waiting for the core (32 for all keys of an
account), at the core the 8 open handshakes and 10 failures counted for the address with that key. The front uses the
share only when the ordinary limits refuse the connection. It opens nothing: the handshake follows as for every window.

- *Nobody else can use the share up*: it takes the secret half of the key. A proof copied from the network was used by the
  window that made it; the front and the core each check every proof they see, needed or not, so none is left over.
- *Nobody learns which keys are known*: a connection over a limit is closed without a word whatever its hello holds, and one
  signature is checked whether the name fits a key or not. The hello travels in the clear, so it carries the name, which is
  different in every proof, and not the key.
- *Reading the hello costs a place too*: the front reads the hellos of connections over a limit in 64 places of their
  own, in which a new connection takes the place of the oldest. Holding them open therefore keeps nobody out; a
  stranger would have to open 64 connections in the time between a window's connection and its hello, one round trip.
- *Where it does not help*: a window whose clock is more than 10 minutes off, a window before v0.3.2, a first
  link (a pairing) and a connection through a TLS-terminating proxy (no proof is sent there) count for their address as
  before; so does a paired window until the core has told the front its keys, which it does when it links itself to the front and
  when a link authenticates over WSS. A flood that fills the network or the processor is not what these limits are
  for.

A core tells the front the keys it accepts (their public halves, at most 64, the ones accepted last) over the hand-off
link, once the front has said that it takes them; either end may be older. The front keeps them in memory. An older core or
front ignores the entry.

The window gives up after 30 seconds by default (the accepting side may have to start the core first).

**Refusals.** After a refusal the core shuts the stream down.

| `code` | when |
|---|---|
| `malformed_handshake` | a message is not the one due, has the wrong shape, or is too long |
| `transport_refused` | `wss` was stated on a stream |
| `version_mismatch` | the two ends' link protocols are not compatible; `versions` names both versions, both protocols and the end to update |
| `bad_signature` | the signature does not check |
| `window_key_not_accepted` | the signature checks, but the core does not accept the key |
| `too_many_attempts` | the source is over its limit |
| `handshake_timeout` | the time limit passed |
| `wrong_pairing_code` | the window's proof of the pairing code does not check |
| `no_pairing_code` | the window asked to pair, and the core has no valid code |
| `pairing_unavailable` | the core could not read or write its code file or `authorized_windows` |
| `pairing_declined` | the attached window did not confirm the pairing |
| any other | the core's program refused the proved window |

## 3. Frames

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
| 9 | PING | Channel 0, core to window: u64 LE, the core's clock in nanoseconds. Every 2 s, the first at once. Also behind the last piece of a binary message once the binary messages since the last such PING are at least 16 KiB together: u64 LE, the message's number, then the byte 1; its PONG says when the message, and those of its channel before it, were there. |
| 10 | PONG | Channel 0, window to core: the payload of the PING it answers, at once (control tier, section 6). |
| 11 | ZSTD | Any channel, only when both ends offered `zstd` (section 2): u8 the kind of the frame it stands for, then that frame's payload as one zstd frame that states its size (at most 16 MiB). Never nested. |

A ZSTD frame that does not decompress, states no size, a size above 16 MiB or a size other than its content's, ends the
link.

## 4. Channel 0

Requests carry an `id` and get exactly one reply with the same `id`, with `result` or `error`. Replies may come in
another order than the requests. Notifications carry no `id` and get no reply.

The window's requests: `ui.call`, `ui.subscribe`, `terminal.attach`, `relay.open`, `view.open`, `files.put`, `files.get`. Its notification:
`answer`. The core's notifications: `question`, `withdrawn` (section 5.5) and `closing`.

When the core ends a link (it closes it on purpose, with or without `closing`), the link has ended for the core at that
moment, whatever the window does: nothing the window sends after it, and nothing it sent before that the core had not
taken yet, is carried out; its channels end with the reason "lost"; a command that was already running goes on, and its
answer is dropped. The core then writes what was queued, for at most 5 seconds (`CLOSE_TIME_LIMIT`), and closes the
stream, whether the window has read it or not.

`closing {reason, data}` comes right before the core ends the link on purpose, so the window learns why:

```json
{"jsonrpc":"2.0","method":"closing","params":{"reason":"taken_over","data":{"window":"w-…","transport":"wss"}}}
```

`reason` `taken_over`: another window took the core over (`data` names it); `window_key_revoked`: the window's key was
revoked (`partnerit-core windows revoke`, or the window's own `core_window_unpair`); `core_stopping`: the core stops
(`partnerit-core stop`, a signal, the Windows stop event, a change of the work mode, `core_end_all_and_stop`), and
every linked window gets it before its link ends. A window that gets it shows that the core stopped and does not link
it again by itself. The exception is `data` `{"restart":"upgrade"}`: the upgrade of the core's package stops it to run the
new program, and the window links it again by itself, as after a broken link. The field is optional: a core without it
(also one of a version before the field) stopped, a window that does not know it shows the core as stopped, and a window
ignores other values. A link that ends without a `closing` broke, or the window closed it.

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

## 5. The five classes

### 5.1 Commands

```json
{"jsonrpc":"2.0","id":3,"method":"ui.call","params":{"command":"ssh_connect","args":{...}}}
```

`command` names one command of `crates/services` or an `auth.*` command; `args` are its arguments. The reply's `result`
is the command's result. Arguments and results pass through the link as the JSON text the sender wrote: neither end
parses or rewrites them, so the page keeps its contracts. A failed command answers with the `api` error above, and so
does one whose answer is larger than a frame carries (`core_error`).

The core's own commands, answered by the core and never by the services, so no agent's MCP call reaches them:
`core_end_all`, `core_refused_steps`, `core_refused_steps_clear`, `core_work_mode`, `core_work_mode_set`, and
`core_window_unpair`. The last revokes the key of the window on this link, when the window removes the core from its
list: the key leaves `authorized_windows`, the revocation is an audit record (`window_key_revoked` with `by` `window`)
and is listed for the next window that attaches, and the core closes the link at its next sweep (within seconds). It
answers `{revoked}`, false when the key was no longer accepted; `unpair_failed` when `authorized_windows` could not be
written. A next link with that key must pair again.

The **clipboard** text of RDP, VNC and display sessions travels as commands in both directions:
`rdp_clipboard_set`, `vnc_clipboard_set` and `display_clipboard_set` (`{name, text}`, answering `{replaced}`: the
characters the session could not take, which RFB cut text, being Latin-1, gets as `?`) put the person's text on the
session's clipboard, and `rdp_clipboard_get`, `vnc_clipboard_get` and `display_clipboard_get` (`{name}`, answering
`{text}`, `null` when the session has copied none) read what it last copied. Text going to a session passes secret
detection like every other text that reaches a session: a secret refuses it with `clipboard_secret` (`data.rule`; an
incident and an audit record `clipboard_blocked`, without the text). An RDP or VNC session takes it only while the agents
are paused (`session_failed`, `data.kind` `not_paused`); a text above the session's limit is refused with
`clipboard_too_large` (`data.limit`). The audit records `clipboard_set`, `clipboard_blocked` and `clipboard_read` carry the
text's length, never the text; the text is in these commands' arguments and results and nowhere else. The RDP worker's
drive is not a clipboard and is not reachable.

A **web** session has `web_clipboard_get` (`{name}`, answering `{text}`, once; `null` when there is none), which gives
what the person copied in the page. The core's control message `copied` on the view's stream says when, without the text:
only for a copy that follows the person's own press, one a press. The person's paste is the view's input event
`{"type":"paste","text":...}` (at most 1 MiB), so it keeps its place among the keys. It does not pass secret detection: a
person pastes passwords into a page's login form, and what they enter is withheld from the agents.

The **PowerShell of an RDP session** for the person: `rdp_powershell_view` (`{name, after?, limit?}`: its state and its
commands with their redacted output, all or those that changed since `after`), `rdp_powershell_start` (`{name}`),
`rdp_powershell_run` (`{name, command}`, answering `{job}`) and `rdp_powershell_password` (`{name, variable, account?,
value}`; the core encrypts `value` for the PowerShell of the session before it writes anything). They are a window's
commands (`window_only` for any other caller), and all but the view need the person's control of the session. The event
`rdp-powershell` (`{name, revision}`) says that there is something new to ask for. A core that does not name these
commands in its `capabilities` has none of this, and its session rows have no `powershell`. Shapes and refusals:
`crates/services/src/rdp_powershell.rs`.

### 5.2 Events

`ui.subscribe {since?}` answers `{"channel":N,"seq":S}`: the events channel and the sequence number of the last event
before it. `since` is the number of the last event the window saw of the same window session on an earlier link; when
it differs from `S` (the core emitted events the window did not get, also while no window was attached), the channel's
first line is `missed` with `S`. Then the channel carries JSON lines, each ending with `\n`, in DATA frames (a line may
be split across frames):

```json
{"type":"event","seq":12,"event":"kb_changed","payload":{...}}
{"type":"missed","seq":40}
```

`seq` grows by one for every event the core emits in the window session, whether or not a subscription is open and
whether or not a link is attached: a resumed session's events go on from its last number. `event` and
`payload` are the name and the JSON payload the services emitted (`approvals`, `kb_changed`, session rows, the sync
status), passed through. Flow control is CREDIT by whole lines (section 7): with more than 1 MiB of lines waiting, the
waiting lines are dropped, and once the window returns credit it gets one `missed` line with the `seq` of the last event
dropped; it should then load its state again. CLOSE from the window ends the subscription.

The core's program emits `link_quality` every 2 s while the link lasts (`CoreEnd::quality`): `{"rtt_ms":R,
"frames_per_second":F,"kbit_per_second":K,"picture_level":L,"coarse":C}`. `rtt_ms` is the last round trip of PING and PONG (`null` before the first),
`frames_per_second` the updates of all desktop views the window acknowledged a second and `kbit_per_second` their
bytes, both over the last 2 s. `picture_level` is the lowest level any desktop view is at now (section 5.4: an index into
its levels, 0 the best; `null` when no view has levels) and `coarse` is true when some view is at a level in the lower
half of its levels (3 or 4 of the 5 JPEG levels), so the page can say the picture is reduced.

### 5.3 Byte streams

`terminal.attach` and `relay.open` take parameters the core's program interprets and answer
`{"channel":N,"result":{...}}`. Both directions carry DATA, metered by CREDIT (section 7).

A **terminal** (`terminal.attach {terminal, history?}`): the core queues, in this order, the reply on channel 0, then
exactly one DATA frame with the paint (a paint above 8 MiB, which only a huge terminal has, goes on in further DATA
frames), then the terminal's bytes from the moment of the paint on. With `history` (rows,
at most 10000) the paint starts with up to that many rows of the terminal's history, pushed into the receiver's
scrollback (`partnerit-core/PROTOCOL.md`, section 5.2), and so does every later paint of the stream; such an attach only
watches, and the terminal's size stays the one its typing claims. The window sends typed input as DATA, input on the person's behalf
as AUTOMATIC_INPUT, and RESIZE and FOCUS. When more than 4 MiB of output waits beyond the window's credit, the core
drops it; once the window returns credit the core sends one new paint (one DATA frame) and the bytes after it. When the
program ends, the core sends what remains and CLOSE with `{"exit_code","finished_ms","reason","signal"}`. CLOSE from the
window leaves the terminal; the program goes on.

A **relay** (`relay.open {target:"server"}` for the login view, section 5.7; `{target:"cdp", ...}` and
`{target:"web", ...}` for a web session whose browser runs on the window's computer, section 5.9; the core's program
refuses every other target): relayed bytes in both directions. Nothing is dropped: a sender that is ahead of the
receiver's credit waits.

### 5.4 Frame streams

`view.open {session, kind}` answers `{"channel":N,"result":{...}}` (the result of `crates/services/src/desktop_view.rs`:
view, size, control). `kind` is `rdp`, `vnc`, `web` or `display` (a display session of the core: `display-person`, or
`display-<conversation>` from the `display_sessions` command and event, followed by `-2`, `-3` and so on while the
programs of an ended agent hold that name); without it the core tries them in that order
and opens the first that has a session of that name. A display session's view opens with control `user`. The core sends the messages of `desktop_view.rs` unchanged: its JSON control messages (`size`,
`pointer`, `copied`, `closed`) as TEXT, its binary messages (below) as DATA, or, when longer than 4 KiB, as PART frames and a
final DATA frame that the window joins. The window sends its input events as TEXT and ACK after it has drawn binary
messages. CLOSE from the core carries a JSON reason; CLOSE from the window leaves the view.

**Binary messages** (`crates/picture`, `partnerit-picture`). The core keeps each view's previous picture and sends only
what changed, reusing the pixels the window already has. Each message is a 16-byte header, little-endian: format u8,
flags u8 (bit 0 the last message of its update, bit 1 the first message of a key update), x, y, width, height (u16,
the rectangle drawn; 0 for REF and STORE), desktop width and height (u16), the view's message number (u16, from 0,
wrapping). Formats:

| Format | Payload | The window |
|---|---|---|
| 1 JPEG | a baseline JPEG | draws it (a rectangle of more than 256 colours) |
| 2 PALETTE | `n - 1` (u8), `n` RGB colours, then a zlib stream of `width * height` index bytes | inflates the indices (`DecompressionStream("deflate")`) and puts the colours (a rectangle of at most 256 colours: user interfaces, losslessly) |
| 3 COPY | source x, source y (u16) | copies the `width` x `height` rectangle of its picture at the source to the header's rectangle, as through a separate copy (a scroll) |
| 4 REF | entries of slot, x, y (u16) | draws the 32 x 32 block it holds in the slot at x, y |
| 5 STORE | entries of slot, x, y, count (u16) | keeps the blocks at `(x + 32 i, y)`, `i < count`, as its picture is now, in the slots `slot + i` |

An update is COPY (at most one), REF, the pictures, STORE, in that order, and the window applies them in order. The
block cache has 8192 slots (32 MB of RGBA per view in the window); the core chooses the slots, mirrors what the window
holds and keeps only the blocks' hashes, so a reference never misses. A key update draws the whole desktop without
using anything held before: the core sends one first, after a `size` message and when the window asks with the input
event `{"type":"refresh"}` (taken whoever has control). A message number that does not follow the last one is fine on
a key; otherwise the window lost messages, asks for a key and draws nothing until it comes. The web view's browser
sends lossless pictures (PNG) that the core decodes and codes the same way.

At most three **updates** are unacknowledged on a channel: an update is the binary messages up to the one flagged as
the last of its update (a VNC update is often several rectangles). The window acknowledges binary messages; an update
is acknowledged with its last message. The rest wait in the core. A binary message that is a **whole picture** (one
rectangle at 0,0 the size of the desktop, flagged as the last of its update) replaces every binary message of its
channel that has not started to go out; TEXT messages stay, in order. The core sends such a message only as a key and
starts its cache again after it, and COPY, REF and STORE never have that shape, so what is dropped is never needed.
When the update in flight has messages still waiting, the picture ends it: the update is acknowledged with the last
message that went out. The core's program learns
how many updates it may send again (`ViewEvent::Released`): one for each acknowledged by the window and one for each
replaced, so the window of `desktop_view.rs` and the link's window agree.

The link also bounds the bytes: a binary message starts only while the bytes of binary messages started and not
acknowledged, all channels together, are below the **byte window**, or when its own channel has none in flight (each
view may always have one message going). The byte window is the measured delivery rate times the round trip plus
30 ms, at least 64 KiB (`pace.rs`). The rate is the highest of the last 4 s, each sample at least 16 KiB acknowledged; a
message acknowledged more than 500 ms after the PONG behind it counts as delivered at that PONG (a hidden view
acknowledges what it holds when it is shown), and one of less than 16 KiB acknowledged that late with no PONG gives no sample. What the
window has held for more than 500 ms is not on its way: it does not count against the byte window. Beyond the byte window
the pieces of a message are paced by the rate, at most 250 ms after each piece.

**Levels.** A view may give the link the relative sizes of its updates at each of its levels, the best first, and the
level to start at (`FrameSender::adapt`); the link then chooses the level (`FrameSender::level`), which the view reads
before each update. The view may give new sizes later (`FrameSender::level_sizes`); the level and the measurements
stay. The link predicts the time of an update at each level (the mean bytes of the last updates scaled by
the sizes, divided by the rate, plus the round trip) and aims at 250 ms: when the current level is predicted above it,
the link goes down to the best level predicted within 200 ms (or the lowest); when the next better level is predicted
within 150 ms, it goes up to the best level predicted within 150 ms. A change needs four
updates at the current level; a step up also needs 4 s since the last change, a step down (and the first change) 1 s.
The levels of every view are the JPEG
qualities 85, 75, 65, 55 and 45 of its rectangles of many colours, starting at 65. Only the JPEG part of an update
follows the level, so the view gives the sizes of its recent mix: with a JPEG share `f` of the bytes, the size at a
level is `1 - f + f * q`, `q` the quality's relative JPEG size (`crates/services/src/desktop_view.rs`).

### 5.5 Questions

```json
{"jsonrpc":"2.0","method":"question","params":{"id":"q4","kind":"ssh_password","core":"...","session":"s1","payload":{...}}}
{"jsonrpc":"2.0","method":"answer","params":{"id":"q4","choice":"ok","value":"..."}}
{"jsonrpc":"2.0","method":"withdrawn","params":{"id":"q4"}}
```

The core asks; `id` is unique on the link, `kind` is one of `ssh_password`, `host_key`, `su_password`,
`rdp_certificate`, `rdp_password`, `rdp_entra` (sign in to Microsoft for a remote desktop: the window opens Microsoft's page and
sends the result itself, as the `value` of the choice `text`), `vnc_password`, `console_password`, the web kinds, `session_handover` (an agent's `session_request`
for a session the person opened: the payload is the question of the services' `sessions-prompts` queue, the choices
are `grant` and `refuse`; a grant that lets the agent see earlier terminal lines is sent as the `ui.call` command
`sessions_prompt_answer {id, choice, shareLines}` instead, since an answer carries no number), `workspace_connect` (an
agent that works in a workspace connects to a host outside it: the payload is a question of the same `sessions-prompts`
queue, `ConnectQuestionView` of `crates/services/src/workspace_gate.rs`, and the choices are `allow` and `refuse`), `approval`, `pairing` (another window proved a
pairing code while this one is attached; the payload is `{key, window, transport}` and the choices are `confirm` and
`decline`), `refresh_token` (section 5.6) and `web_browser` (section 5.9; the window answers it itself and never shows
it); `payload` is what the window shows. The
window answers with a `choice` and, for a credential, a `value`. The core sends `withdrawn` when it no longer waits (the
question was dropped, answered elsewhere, timed out, or its session ended); an answer to a question that is not open is
ignored. With no window attached the core does not ask.

**A `value` is a secret.** Neither end logs or formats it. The window writes it straight into the frame's buffer,
reserved large enough that it never grows, and zeroes the buffer once it is written (or dropped unwritten). The core
reads channel 0 without a buffering layer, parses the value straight into the `Secret` of `crates/credentials` (no
`Debug` output, zeroed when dropped) and zeroes the frame's buffer after parsing. Copies made outside the crate (the
TLS layer, the kernel) and serde_json's scratch buffer for a string with escapes are not zeroed.

### 5.6 The login (`auth.*`)

A core in the server mode is the OAuth client of its device; its login is driven by `ui.call` commands that the core's
program serves itself. The services' command table has no such name, so an agent's MCP call never reaches them; they
are accepted only from the window's authenticated link. A core in the standalone mode answers each with `standalone`.

| command | arguments | result |
|---|---|---|
| `auth.status` | - | the status (below) |
| `auth.begin` | - | `{url}`: the authorization request (PKCE, `state`, a loopback redirect nothing serves); the core registers its device first when it has none (named `<host> (<account>)`, with the host and the account as labels) |
| `auth.complete` | `{callback}`: the address the login view was redirected to | the status; errors `no_login_in_progress`, `not_this_login` (another address or `state`; the login stays open), `owner_mismatch` (another user than the device's owner; nothing is stored), `authorization_denied`, `issuer_mismatch`, `login_timeout`, `rejected`, `device_refused` (the server no longer knows the device), `network`, `certificate` (the server's TLS certificate was not accepted) |
| `auth.challenge` | - | `{device_id, code_challenge}`: the target of a delegation registers its device first when it has none and keeps a fresh PKCE verifier (S256); a later `auth.challenge` replaces it |
| `auth.delegate` | `{client_id, code_challenge, window_key, signed_at, signature}`: the window's signed request (below) | `{code, expires_in}`: a one-time code for the target core; the core renews its own ticket first and passes the request on unchanged; errors `not_logged_in`, the server's refusals `signature_required`, `invalid_window_key`, `unknown_window_key`, `window_key_revoked`, `stale_signature`, `invalid_signature`, `stale_ticket`, `invalid_target`, `rate_limited`, `device_revoked` (`delegation_refused` for another answer), and the network errors of `auth.complete` |
| `auth.complete_delegated` | `{code, user?}`: the code `auth.delegate` answered on the delegating core, and the user id of the person the window signs in when the target has no owner (a core up to v0.2.11 takes `code` only and answers `invalid_arguments`) | the status; a code for another person than `user` is `owner_mismatch`: nothing is stored, and the device is forgotten; the target redeems the code with its verifier (no `redirect_uri`); errors `no_login_in_progress` (no `auth.challenge`), `login_timeout`, `owner_mismatch`, `rejected` (a spent code, or one for an earlier challenge), `device_refused`, `network`, `certificate` |
| `auth.logout` | - | `{server_revoked}`; everything the core runs ends, its last audit records are uploaded (best effort, a few seconds), and its refresh token is revoked |
| `auth.refresh_token` | - | `{device_id, rotation, refresh_token}`; only a core that keeps its refresh token in memory (else `refresh_token_in_key_store`) |

The status, also the payload of the event `auth` at every change:

```json
{"mode":"server","server":"https://…","state":"valid","refusal":null,"device_id":"partnerit_dev_…","owner":"<user id>",
 "account":{"user_id":"…","name":"…","roles":["operator"],"expires_at":1800000000},"login_waiting":false,"ended":null,
 "renewal_failed":null,"refresh_token":{"place":"window","held":true,"rotation":3}}
```

`state` is `logged_out`, `valid`, `expired_renewing` or `login_required`; `refusal` is the login gate's code while new
work is refused (`not_logged_in`, `ticket_expired`, `login_required`). An expired ticket that cannot be renewed ends no
session; a revoked device or a disabled user ends everything on the core. `ended` says why the last login ended
everything (`revoked`: the server refused the device or the user; `logout`), until the next `auth.begin` or login, and
is null otherwise; the window's login screen says why from it. `login_code` is there while a login waits (`login_waiting`): the
short code of its authorization request, which the server's login page shows too. `renewal_failed` is the error code of the last failed
renewal of the ticket (`network`, `server_status`, `storage`, or another code of the login) while the core retries it,
and null once a renewal or a login succeeds and after a logout or a revocation; the window's status bar says it quietly.
It is `server_url_insecure` for as long as the core runs with a configured server address that starts with `http://`
and is not a loopback address: the core then sends nothing to the server, and `auth.begin`, `auth.challenge` and the
relay are refused.

**The refresh token's place** is the core's setting (`partnerit-core serve --refresh-token`), not the transport of a
link: a transport label is claimed by the accepting side and says nothing about where the core runs. `key_store` (the
window's local core): the workstation's key store; the token never travels. `window` (a core on another computer, the
default; also a core whose key store cannot be used): memory only, with the copy in the window. Every token the server
issues raises `rotation` and is announced by the event `auth`, which carries no token; the window then fetches it with
`auth.refresh_token` and keeps it with that rotation. The window also compares the rotation at every link. After a
restart the core holds no token: when a window attaches it asks the question `refresh_token` (payload `{server,
device_id}`, choices `provide` with the token as the answer's `value`, and `none`). The window answers with the copy
that came over the links of this core, and only for the device it was issued to; another core's device gets `none`. The
core takes a copy only while it holds none and renews with it at once; a copy the server refuses as out of date is
dropped and ends nothing (the core is then signed in again by delegation or a new login).

When a window key is revoked, the copy its window may hold must not outlive it. The core closes the revoked key's links,
then calls the server's `POST /api/auth/device/retire-tokens` with its access token, the refresh token it holds and a
replacement it made: the grant goes on under the replacement, and the server deletes the device's other refresh tokens of
the user. `rotation` rises as after a renewal, so the attached window fetches the new token. A revocation made while the
core is stopped or the server cannot be reached is remembered in the data directory (`refresh_token_copies`). A core
that holds no token after a restart waits about two minutes for a window's copy and then has every token deleted; its
ticket stays valid until it runs out. That call needs an access token, so a core with neither a refresh token nor a valid
ticket cannot make it: the copy stays valid until the core is signed in again, or an administrator revokes its device on the
server. Until the copies are gone the status has `revoked_copy`: `needs_login`, or the code of the error of the last attempt.

**Single sign-on by delegation.** One interactive login signs in every core the window uses. For a core that is not
signed in (the target), the window asks it for `auth.challenge`, signs the delegation with its window key, and sends
the signed request to a signed-in core of the same server and user (`auth.delegate`). The signature is Ed25519 over the
UTF-8 bytes of five lines joined by `\n`, with no trailing newline: `partnerit-delegation-v1`, the delegating core's
device id, the target's device id, the target's `code_challenge`, and `signed_at` (seconds since the epoch, at most 60
seconds old when the server checks it). `window_key` is the window's public key and `signature` the 64 bytes, both
base64url without padding (`partnerit_link::WindowKeyPair::sign_delegation`). The server accepts a window key only when
it was registered at an interactive login (the window adds `window_key` to the authorization request in its login
view). The window then hands the code to the target (`auth.complete_delegated`), which gets its own tokens and refresh
family; the delegating core never sees them. These three commands, like every `auth.*` command, are window commands
only: an agent's MCP call cannot reach them.

What the window checks before it signs (`src-tauri/src/logins.rs`; it keeps the device and the owner of every core of its
list, from the logins it saw on that core's link):
- the target names no device of another core of the list, linked or not, and the device it had before; a core that names
  another one is logged in interactively once, which records it;
- the target's last login did not end with `ended` `revoked` (it then waits for an interactive login through itself) or
  `logout` (for an interactive login through any core of the window). The window keeps the reason, because `ended` is gone
  when the core restarts;
- a target without an owner is signed in only as a person the window knows from its own computer's core, or from a second
  core of the list that agrees with the delegating one. The window names that person in `auth.complete_delegated`.

### 5.7 The relay to the server

`relay.open {"target":"server"}` opens a TCP connection to the host and port of the core's configured server, and
answers `{"target":"server"}`. The login view's TLS runs through it to the server; the core sees ciphertext only. Any
other parameter is refused with `relay_refused`, a core in the standalone mode refuses it, and a server that does not
answer gives `relay_failed`. The targets of section 5.9 are the only others.

The window's side of it is `RelayProxy` (`src/relay_proxy.rs`): an HTTP proxy on `127.0.0.1` that the login view gets as
its `proxy_url`. It accepts `CONNECT` and absolute-form plain-http requests for the server's authority only, opens one
relay per connection, and answers everything else `403` (`502` when the core cannot open the relay) with a small HTML page
in the window's language that holds no text of the request.

### 5.8 Files

`files.put` and `files.get` open a byte stream (section 5.3) that carries one file, in DATA frames of at most 64 KiB,
metered by CREDIT (section 7): a slow link slows the sender and neither end holds a file in memory. The file's size is
stated when the stream opens, and the receiver takes exactly that many bytes. Files cross for a web session of the core
(the web file chooser and web downloads); the core's RDP worker drive is never reachable by these requests.

**`files.put {session, name, size}`**: a file of the window's computer goes to the core. `name` is a plain file name
(no path separator, no control character, at most 255 bytes, not `.` or `..`), `size` the number of bytes. The core
answers `{"channel":N,"result":{"id":"u1"}}`, `id` naming the upload; the window then sends exactly `size` bytes as DATA
and waits. The core ends the stream with CLOSE and its verdict: `{"ok":true,"id","name","size"}` when every byte arrived
(the upload then answers the web session's file chooser, `web_files_answer`), or `{"ok":false,"error":"<code>"}` when
the transfer did not finish. The core writes the file as `<name>.part` and renames it only when it is whole, so an
interrupted transfer (the window sends CLOSE, the link ends, more bytes arrive than stated, a disk error) leaves no file.

**`files.get {session, id}`**: the window fetches a download the person kept in the web session (`web_downloads` lists
them; the event `web-download` announces a finished one). The core answers `{"channel":N,"result":{"name","size"}}`,
sends exactly `size` bytes as DATA and ends the stream with CLOSE `{"ok":true}`, or `{"ok":false,"error":"<code>"}` when
the file could not be read to its end. The window writes `<destination>.part` and renames it when the file is whole,
marked as a download from the internet where the system has such a mark (`Zone.Identifier` on Windows,
`com.apple.quarantine` on macOS).

**Refusals.** A refused request is answered with an `api` error (section 4) and opens no channel: `file_too_large`
(`data.limit` 268435456 bytes, 256 MiB, and `data.size`), `file_name_invalid`, `too_many_uploads` (16 at once for one
session), `file_not_found` (no such download, or the file is gone), `session_failed` with `data.kind` `no_session`, and
the login gate's refusals. The window checks the size and the name itself before it asks. Failures after the stream
opened are the verdict's `error`: `transfer_interrupted`, `transfer_size_mismatch`, `transfer_local_error`.

**Audit.** The core writes one record `file_transfer` for every file, completed or not: `direction` (`to_core`,
`from_core`), `name`, `size`, the session and the `outcome` (`completed`, `interrupted`, `refused`) with a `code` for the
last two. Never the content. The window logs no name or content either (section 8).

### 5.9 The local-browser mode

A web session opened with `placement: local` (or on a core whose local-browser switch is on: the window's choice for
that core, else its own `web_local` setting) runs its browser on the window's computer; the core stays the DevTools client and opens every connection of the page
(`partnerit-web-tools/src/local.rs`, `partnerit-web/src/local/`).

- **The switch.** The person turns the mode on or off per core in the window (`core_set_web_local`, kept in the
  window's list of cores, off by default). The window tells the core its choice with the core's own command
  `core_web_local_set {core, web_local}` (a `ui.call`; `core` is the window's name for the core, used only in the audit
  record), right after every link is up and at once when the person changes it while linked. The window's choice
  decides: the core's `web_local` setting (`PARTNERIT_CORE_WEB_LOCAL`, `--web-local`) applies only to a core no window
  has linked yet, so that a core started by hand keeps working. The window sends nothing for its own local core, whose
  setting stays. The core answers `{web_local, changed}`; a change is the audit record `web_local_set` with
  `{core, web_local}`. It applies to the sessions opened from then on, and an explicit `placement` of `tmux_web_open`
  still wins. The command is not in the services' command table, so an agent cannot reach it; a request with another
  shape is refused with `invalid_arguments`. A core in the server mode that has not started its services yet (no login)
  keeps the value and applies it when they start; it writes no record then.
- **Start.** The core asks the window's own question `web_browser` with the payload `{session, token}`. The window
  starts the browser (`--remote-debugging-pipe`, a fresh profile, its HTTP proxy on `127.0.0.1` with a credential of
  the session) and answers `opened`, or an error code (`no_browser`, `launch_failed`, `proxy_bypassed`, `unsupported_platform`,
  `io_error`). With no
  window attached the open is refused at once (`web_window_detached`).
- **DevTools.** The window opens `relay.open {target:"cdp", session, token, browser}` (`browser`: `chromium`, `chrome`,
  `edge`, `other`); the core answers `{"target":"cdp"}`. Both directions carry the browser's records, JSON each ended by
  a NUL. The window's gate passes a command of the core only when its method is on the allow-list and its parameters
  keep to the rules (navigations http and https only, new targets `about:blank` only, downloads into the session's own
  directory, files for a file chooser only from its staging directory, no proxy credential forwarded); a refused command
  gets an error answer with its `id`. The window answers its proxy's challenge itself and never passes it on, and closes
  a page target the session did not open. A record `{"partnerit": {...}}` from the core is the window's (today
  `{"remove_download": <id>}`), never the browser's. The core closes the stream with `{"ended": true}` when the session
  ends (the window then closes the browser); the window closes it with `{"browser_ended": true}` when the browser
  ended. When the stream breaks with the link, the session's calls are refused at once with `web_window_detached`; the
  window keeps the browser and opens the stream again on its next link, and the session continues. A link that does
  not bring it back within 15 s ends the session.
- **Connections.** Each connection of the browser's proxy is `relay.open {target:"web", session, token, host, port}`;
  the core answers `{"target":"web"}` and relays bytes (TLS stays end to end). The core decides with its relay rule
  (`partnerit-web-tools/src/relay_rule.rs`) and connects only to an address it checked; a refusal is `relay_refused`
  with `{"reason": ...}`, a host that does not answer `relay_failed`. A host the rule asks about holds the open until
  the person answers the web question `host` (link kind `web_host`).
- **Files** of such a session stay on the window's computer: `files.put` and `files.get` refuse it (`web_files_local`).

## 6. Scheduling

Each end writes its frames in three tiers; a tier is served only when the tiers above it have nothing ready:

1. **control**: every frame on channel 0, and CREDIT and ACK of every channel;
2. **streams**: terminal bytes and paints, relay bytes, file bytes, event lines, input on a view, and the CLOSE of those channels;
3. **frames**: the messages of desktop views, channel by channel in turn.

Within a tier frames keep the order in which they were queued. So the reply that opens a channel always precedes the
channel's first frame, a question or an answer is never behind a picture, and a terminal's bytes are never behind a
picture. Binary messages longer than 4 KiB go out in 4 KiB parts and the tiers above are looked at again between two
parts: on a slow transport a picture delays a question by one part, not by the picture. A frame channel never holds more
than the latest whole picture behind the ones in flight, and the byte window keeps the pictures in flight to about one
round trip of the link (section 5.4).

The frames tier is **paced** beyond the byte window: once a delivery rate is measured, while the frame bytes in flight
are beyond the window the parts of pictures leave at most at twice that rate (a faster link then shows in the next
samples), so a picture that may start beyond the byte window does not fill the slowest hop's queue at once in front of
a keystroke's echo. Within the window parts are not paced. A writer that wakes less than 10 ms late keeps its
schedule. The tiers above are not paced.

The tiers order only what has not reached the socket. On TCP (WSS) each end limits the bytes the kernel
holds unsent to 8 KiB (`TCP_NOTSENT_LOWAT`, `tune_tcp`, Linux) and turns off Nagle's delay, so a keystroke's echo waits
behind at most a few parts. Between the WebSocket and the link's end of a WSS connection a buffer of 16 KiB stays. Over
SSH the channel's own window lies below the tiers and is not limited by the link.

The receiving end never waits on its program: it hands every frame to the channel's queue at once, so a window that is
slow to draw a view does not hold up the terminal bytes, events or answers that follow on the link. The queues stay
bounded by the credit (byte streams, events) and by the window of three (frame streams).

## 7. Flow control

A sender may have at most 256 KiB of DATA (and AUTOMATIC_INPUT) on a byte stream or events channel that the receiver
has not returned as CREDIT. The receiver returns CREDIT when its program takes the bytes, not when they arrive. What
does not fit waits on the channel:

- a terminal's output: over 4 MiB waiting, everything waiting is dropped and a paint replaces it (5.3); the paint is
  sent whatever the credit;
- relayed bytes: the sender waits while one window of bytes is waiting;
- event lines: whole lines only; a line goes out whole once any credit is left (the credit may go below zero by one
  line), over 1 MiB waiting the waiting lines are dropped and `missed` follows (5.2).

Frame streams are metered by ACK instead (5.4).

## 8. Logging

Each end may be given a log function. A log line names channels, kinds, lengths, methods, numeric request ids and
question ids. It never holds a payload, terminal content, command arguments, an answer's value or the text of a parse
error (which can quote the input). `Debug` of the crate's types follows the same rule.

The handshake logs, through `CoreConfig::log`, each refusal with its source and code, and each verified window with its
source, transport and public key. The secret half of a window key never appears in `Debug` output (`WindowKeyPair`
shows its public half), and neither do resume tokens or the hello's desktop and X11 values (shown by length).
