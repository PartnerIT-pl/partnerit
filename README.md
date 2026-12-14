<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/partnerit-lockup-dark.svg">
    <img alt="PartnerIT" src="branding/partnerit-lockup-light.svg" height="56">
  </picture>
</h1>

A desktop application in which AI coding agents that run in a terminal (today Claude Code and GitHub Copilot CLI;
more will follow) work on your servers in sessions you can see. You type the passwords, you approve the risky
commands, and every step goes into an audit log. Built for IT administrators and DevOps engineers: a Linux desktop
window, and an optional server where the team signs in and a manager reads the audit, the incidents, the issues and
the knowledge base.

[![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-blue)](LICENSE)
![Status: pre-release, built from source](https://img.shields.io/badge/status-pre--release-orange)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-agent-approval-dark.png">
  <img alt="The window with a Claude Code tab and the approvals panel: a held rm -rf on web-01.example.test with its measured impact, 1284 files to delete, and the buttons Cancel and Approve" src="branding/screenshot-agent-approval-light.png" width="720">
</picture>

## Try it on one workstation

```bash
(cd partnerit-server && npm install && npm run preview:pages)  # terminal 1
(cd partnerit-server && npm run preview:pages -- code operatorA)  # sign-in details
cd partnerit-app && sidecars/fetch.sh && ../scripts/run-limited.sh sidecars/build-core.sh && (cd ui && npm install && npm run build)
../scripts/run-limited.sh -m 6G cargo build -p partnerit-app --features custom-protocol
target/debug/partnerit-app   # "Multi-user (server)", http://127.0.0.1:38493
```

You need Linux with Rust, Node.js and Docker, and the `webkit2gtk-4.1`, `gtk3` and `libsoup3` libraries. The first
command starts a server with made-up data on `127.0.0.1:38493` and keeps running; run the rest in a second terminal,
from the repository root. The second command prints the e-mail, the made-up password and the current code of a
preview account. In the window choose "Multi-user (server)" and the address `http://127.0.0.1:38493`.

## Status

PartnerIT is in pre-release: v0.2.0 is published on GitHub Releases (Linux packages for x86_64 and arm64, the PartnerIT
core for Windows as a `.zip`, and the server's container image; the window's Windows installer is built by the release workflow and appears with the next release), and it can be built from source. On Linux, SSH work, approvals, secret redaction and the
audit log work in the window, with the server or without it. Remote desktops (RDP, VNC) and the built-in browser are
in progress: built and tested against local test containers, never run against a real Windows or macOS server or a
real web panel. Until v0.2.2 the release's Windows file was the core alone; the window's installer follows (see [Installing on Windows](#installing-on-windows)). The PartnerIT core runs on Windows (tested on a
Windows 11 virtual machine): it starts on demand, listens on a named pipe only the account can open, runs its terminals
on ConPTY, and its SSH password prompt works over a named pipe too. The agents' connection to the core is built on
named pipes there as well, but launching an agent on Windows is not implemented yet and is refused with that reason. The window built on Windows links its local core or starts it, and the core's SSH
sessions work: on the test machine the core connected to an SSH server, ran a command and the audit log recorded it.
A window on another computer can link a core on Windows over RDP, with nothing installed there beyond the core (in
progress: the window's link code is tested against the Windows 11 virtual machine; the page's form that registers an
RDP core is checked in the page's preview only). The window's Windows installer is built by the release workflow and was tested on a clean Windows 11 on 2026-12-14 (its Polish texts not yet). macOS builds are not published yet: the window and the core have not
been tested on a Mac.

## What it does

- **Credentials stay with you.** An agent reaches a server through the application's SSH tools, in a terminal you can
  watch. The window asks you for the password, the one-time code and the host key; they go only to `ssh`, never
  through the agent or the model.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-sessions-dark.png">
    <img alt="The window with a shell tab and the Sessions panel: web-01.example.test is busy and held by Claude Code, with the background job tail -f /var/log/demo-app/access.log and its last command systemctl status demo-app; db-01.example.test is paused because you have the keyboard, with the button Hand back to the agent" src="branding/screenshot-sessions-light.png" width="720">
  </picture>

- **Risky commands wait for you, with their measured impact.** A destructive command such as `rm -r`,
  `git reset --hard` or a migration is held, whether the agent sends it to a server or runs it in its own shell. The
  application measures what it would touch without changing anything, for example "Files to delete: 1284, about
  312.0 MB". Only your Approve lets it run, and only once; no answer within 10 minutes refuses it.
- **Secrets are redacted, and every step is recorded.** A secret in a tool's output is replaced with a marker before
  it reaches the model, and each case becomes an incident that you confirm or dismiss. Tool calls, held commands and
  agent launches go into a local audit log whose records are linked by hashes, so a changed record shows as a break.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-audit-dark.png">
    <img alt="The Audit view, verified: 160 records. Among the newest: a session opened, an agent stopped, a failed su to root on web-01.example.test, a secret detected by the rule github_token whose text is not recorded, and a command held for approval, rm -rf /srv/demo-app/releases/2026-11-*, unfolded to show its fields" src="branding/screenshot-audit-light.png" width="720">
  </picture>

- **Agents remember the systems they work on.** Read-only collectors gather facts about each Linux host (over SSH) and
  Windows host (over RDP) into a knowledge base with a generated architecture description; whatever an agent notices
  about the environment while it works, in a terminal, on a remote desktop or in a web administration panel, it
  records there as well, also when its task was about something else. Each system
  has its own [Beads](https://github.com/gastownhall/beads) issue database that the agents read and write.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-systems-dark.png">
    <img alt="The Systems view: the systems Billing and Shop with their hosts, and two hosts without a system. Shop is selected and shows its generated ARCHITECTURE.md, with a Nodes table for web01.example.test (Debian 12) and db01.example.test (Rocky Linux 9.5) and a note that one detected secret is shown as a marker" src="branding/screenshot-systems-light.png" width="720">
  </picture>

- **A server for the team (optional).** Sign-in with password and TOTP, roles (`admin`, `manager`, `operator`), and
  shared views of the audit logs, incidents, issues and knowledge base that the desktop windows upload. Or run the
  window "Standalone": no login, no server, nothing uploaded.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-server-system-dark.png">
    <img alt="The server's page of the system Billing, marked with a prefix collision: its prefix, area and first and last seen times, links to its incidents, issues and audit records, and a table of four hosts with their addresses, SSH host keys or RDP certificate and the number of current facts" src="branding/screenshot-server-system-light.png" width="720">
  </picture>

**Agents.** PartnerIT starts the agent's own CLI in one of its terminals and gives it the application's tools through
an MCP server, hooks and instructions generated for that launch. Supported today: Claude Code and GitHub Copilot CLI
(installed and logged in on the core's computer, not bundled). The application has no agent loop of its own.

## Features

| Feature | What it is | Status |
|---|---|---|
| Work mode | "Standalone" (no login, no server, its own data) or "server", chosen at the first start, changeable in the settings | works on Linux |
| Several cores | the window's list of cores: the local core, found at every start, and remote cores registered over WSS (pairing with a typed code, the core's authority pinned) SSH (the system `ssh`, pairing by itself over the login) or RDP (a core on a Windows computer, linked over a channel of an RDP connection to the account's session, pairing by itself inside that connection); removing a core revokes the window's key on it | in progress: the list, pairing, linking over WSS and over SSH, several cores linked at once with every command, terminal, view, question and event routed by its core, the work-mode rule and the revocation work and are tested; the registration (with linking a core at every start), the list in the settings with each core's link, start and login, the menu of cores in the status bar, the core's name on tabs, questions, holds and the lists of the core in use, a tab of a core that is not in use showing that core's own agent and session state (an agent's guard, warnings and end, the person's control of a desktop), and the dialog for `ssh`'s questions while a core links over SSH are built and checked in the page's preview, not yet in a window test with two linked cores; the forwarding of an SSH core (X11 off, untrusted or trusted, and the SSH agent) is chosen in the registration and changed from the core's row ("Forwarding…", applied at the next link, with "Link again now"); the local core is named "This computer" everywhere; "End all and stop…" on the row of a core the window is linked to asks first (what ends: agents, terminals and SSH sessions, RDP, VNC and web sessions, display sessions, and the held commands, which are refused), then has the core end everything and stop (the core's command `core_end_all_and_stop`, refused unless this window is the core's current one); a core that stops tells every window (`closing`, reason `core_stopping`), and the window shows it as stopped, on its row and on the screen of a failed link, and links it again only on "Try again"; a switch on a registered core's row sets whether the window links it at every start (`core_set_connect_at_start`, applied from the window's next start); a core on a Windows computer is registered from the page's form "On a Windows computer, over RDP" (computer, Windows account, port), which says before it is sent that linking takes over the account's Windows session, and the computer's certificate and the account's password are asked in the window's RDP question dialog; the RDP link is tested against a Windows 11 virtual machine; the stop, the switch and the RDP form are checked in the page's preview, not yet in a window test, and the window gives no signal of its own before an RDP link takes the session from a person signed in at the computer: Windows 11 takes the account's console session over silently and tells the RDP client nothing (checked on the test virtual machine), so the form's notice is static; the RDP questions of a core's own RDP tools and of the window's logon for that core are shown together in one list; when the SSH or RDP step finds no `partnerit-core` of the window's version on the computer, the registration offers to install it (see "Installing the core on another computer"), checked in the page's preview |
| Login | the core is the OAuth 2.0 client (PKCE) of its device; the person signs in on the server's own page in the window's login view, whose only route to the server is the core's relay; one login signs in every further core by delegation (single sign-on), each delegation signed with the window's key | in progress: works on Linux with the local core; single sign-on is tested between two local cores and against the test server, and over a real SSH link to a jumphost core (the jumphost core's audit records its login with the method `delegated`), not over a WSS link; its state (signing in through which core, signed in, or why it failed) is shown on the login screen and on the core's row of the list of cores; Windows and macOS are not tested |
| Agents in terminals | the agent's CLI started by the application, with the application's tools | works on Linux |
| `tmux_ssh_*` | SSH in a visible session: session lease, prompt detection, background jobs, `su` with a password window | works on Linux (Unix only); a takeover of the lease by the user is not built |
| `tmux_rdp_*` | RDP compiled into the application: screenshots with a grid, mouse and keyboard, PowerShell with text results | in progress: tested against xrdp and a Windows 11 virtual machine (local account); not against Windows Server or domain accounts |
| `tmux_vnc_*` | VNC compiled into the application, directly or through an SSH tunnel | in progress: tested against TigerVNC, never against a macOS or Windows VNC server |
| `tmux_web_*` | a browser in the window for a system's web panels, driven by the agents with the same guards; by opt-in, the browser runs on your own computer with every connection going through the core | in progress: tested against local test pages only; the local-browser mode has its logic, a per-core switch the window keeps and tells the core, and its end-to-end case; the switch is under each core in Settings → PartnerIT cores, a web tab whose browser is local is marked "local", and the page asks before a page reaches another host; not yet tried in a real window against a real core |
| Files and clipboard over the link | a file of your computer goes to a web session of the core for its file chooser, a kept web download comes to your computer, and the clipboard text of RDP, VNC and display sessions goes both ways; text going to a session passes secret detection, and a file or a clipboard text is recorded by its name and size or its length, never its content; a clipboard text that holds a secret is refused with an audit record and an incident that names the rule, never the text; a `.part` file that a crashed window left is removed by the next transfer to the same destination | in progress: the link's `files.put` and `files.get` (in pieces with the link's credit, 256 MiB at most, an interrupted transfer leaves no partial file), the core's side, the window's commands (`files_put`, `files_get`, `files_cancel` and the event `file-transfer`) and the clipboard commands are built and tested without a browser; the window's dialogs for the file chooser, the download question and saving a kept download show the progress and the refusal texts, and choose files through the system's file dialogs or by dropping them on the window; the clipboard has no buttons in the desktop views yet, and the transfer was not run through a real web session and a link between two computers |
| Display sessions | programs with a graphical interface that an agent or the person starts on a core the window reaches over SSH, WSS or RDP appear in a desktop the core owns (TigerVNC `Xvnc` on Linux), read by the core's own VNC client | in progress: the core's side works on Linux (tested with Xvnc on this workstation) and on Windows over an RDP link and over a WSS link (the account's desktop captured inside the core: the RDP session, or the console session of a WSS core; checked on the win11 test VM); on Windows Pro the window can open a WSS core's locked or disconnected session over RDP, from the display session's line (the logic checked on the win11 VM, the page in its preview); the window lists them in the sessions panel and shows one in a tab or a separate window (checked in the page's preview, not yet against a real core); on Windows not yet tried: native `.exe` programs under the PowerShell wrapper, several monitors, elevated programs, a computer without a monitor, Windows Home, and the window's display view against a real Windows core; nothing tells the window before an RDP link takes a signed-in console session |
| `tmux_display_*` | an agent starts a program with a window in its conversation's display session, sees it in screenshots with a grid and operates it, with the same lease, guards, approval gate and audit as the RDP and VNC tools | in progress: works on Linux against `Xvnc` in the core's tests; not yet run by an agent CLI, and the window does not list the programs' terminals yet |
| Sessions panel | who holds which session, the last command, background jobs, pausing the agents to take the keyboard | works for SSH, RDP, VNC and web sessions |
| Approval gate | holds a risky command, measures its impact read-only, Cancel or Approve | works on Linux for the SSH tools and the agent's own shell |
| Audit view | what the agents and the application did on this workstation, with the integrity of the log | works on Linux; local file only, no export |
| Secret-leak control | detection, redaction, an incident to confirm or dismiss, a report for the manager | works on Linux; some Copilot CLI routes are only detected, not blocked |
| System identity | hosts recognised by their SSH host key (or RDP certificate), grouped into named systems, shared through the server | in progress |
| Knowledge base | collected facts, facts agents record during any work, and a generated architecture description per system, as agent memory | in progress: Linux collectors verified, Windows collectors over RDP verified on Windows 11 without an administrator's rights (the privileged one not yet); Systems view built; the server keeps the agents' facts and its system page shows them beside the collected ones |
| Open issues | Beads, one database per system, synchronised with the server | in progress: agents have the `bd` tool; the issue panel in the window is not built |
| Server | users, roles, views of issues, incidents, audit and the knowledge base | works; pages checked in headless Chromium only |
| Omarchy theme | on an Omarchy desktop the window takes the colours and the light or dark mode of the current theme and changes with it; colours too close to read are made lighter or darker (WCAG 2.2 limits); "Follow the Omarchy theme" in Settings turns it off | in progress: checked in the page preview with copies of four Omarchy themes, not yet in a window run on Omarchy |
| Interface language | English, or Polish when the system language (app) is Polish; the server's pages follow the browser's `Accept-Language` or a language chosen per user | works on Linux (app); server: works, the choice is in the account panel |

<details>
<summary><b>Agents in terminals</b>: launch, your own configuration, what stays out</summary>

"Start agent" (Ctrl+Shift+N) starts the CLI in a new tab, in a working directory you choose, with the application's
MCP server on a private socket (the SSH, RDP, VNC, web, knowledge and `bd` tools, `approval_wait`, `partnerit_status`)
and a launch directory with hooks, instructions and deny rules. Each agent tab shows whether the launch is guarded and
says plainly when it is not. Closing the tab and logging out end the launch and its process; closing the window does not, because the agent runs in the core, which keeps running. When
the CLI ends by itself, the audit log records how; after a clean exit the tab closes, otherwise it stays with the last
screen. The launch follows the working directory the CLI reports (for example after Copilot CLI's `/cd`).

When the preparation of a launch works around something (a project settings file it cannot read, a project that turns
hooks off, an MCP server named like one of the application's), the agent still starts, its tab carries a warning mark
and a "Launch warnings" button, and the audit log keeps one record, "Agent started with warnings".

**Installed and logged in, per core.** The agent CLIs run on the core's computer under its account and log in there
themselves. The core reports for each CLI whether it is installed (on the core's search path: the `PATH` of the
account's login shell, see below) and whether it is logged in, without a model call
and without reading a credential: Claude Code answers its own `claude auth status`; Copilot CLI counts as logged in
when `COPILOT_GITHUB_TOKEN`, `GH_TOKEN` or `GITHUB_TOKEN` is set or its `config.json` names a logged-in account. A
launch of a CLI that is not logged in is refused with that reason and the command to run on that computer
(`claude auth login`, `copilot login`), instead of starting a CLI that would stop at its own login prompt. A CLI
installed only outside the search path (nvm, a per-user npm prefix, Homebrew) is reported as not installed, with the
place it was found. The window shows each CLI's state in the start dialog and in the settings' list of cores, and
under a refused launch it says what to run or install on the core's computer.

Copilot CLI starts without its "Do you trust the files in this folder?" question: the launch trusts the working
directory in its own copy of Copilot's `config.json` (your file is not changed). Copilot runs its session-start hook
only with your first prompt, so the guard check of a Copilot tab waits for that prompt.

**Your own configuration.** An agent started from the window works as when you start the CLI yourself, with your
plugins, hooks, permissions, skills and MCP servers; the application adds its own on top.

- Claude Code reads your user, project and local settings (`--setting-sources user,project,local`) and loads your MCP
  servers next to the application's. Your global `~/.claude/CLAUDE.md` and auto memory stay out.
- Copilot CLI keeps the application's own `COPILOT_HOME`. The launch copies your `settings.json`, `mcp-config.json` and
  `permissions-config.json` into it, links your hooks and `agents/`, reads your skills in place and loads the plugins
  you left on. Nothing is written into `~/.copilot`.

What a *project* brings and you did not choose stays out, because the agent may work in a repository you do not
control: plugins enabled by the project's `.claude/settings*.json` and the servers of its `.mcp.json` are switched off
by name unless you enable them in your own settings, and a project's `disableAllHooks: true` is overridden for Claude
Code. Copilot CLI has no setting a launch could use against a repository's `disableAllHooks`: the tab then shows the
launch as not guarded and names the file. Broad permissions and `bypassPermissions` mode do not weaken the guards.
Plugins enabled by an organisation's managed settings cannot be switched off this way. The tests run without your
configuration.

The agent's own shell may not reach around the application's browser: the pre-tool hook refuses browsers, browser
automation (Playwright, Puppeteer, Selenium, WebDriver and others), debugging ports, DevTools endpoints and opening a
web address in your own browser. `curl` and `wget` stay allowed. A browser MCP server you installed yourself still
loads; the instructions tell the agent to use the application's browser, but nothing enforces that.

Tested on Linux in the window (a stand-in CLI and one real run per CLI over SSH) and without the window with both real
CLIs.
</details>

<details>
<summary><b>SSH, approvals, sessions and the audit view</b>: what is built and tested</summary>

**`tmux_ssh_*`.** `ssh` runs in a terminal of the application's pseudo-terminals; the questions of `ssh` and `su`
(password, code, host key) go to the window: `ssh` runs `partnerit-core` itself in its askpass mode (`SSH_ASKPASS`), which asks the core's endpoint.
The question appears on the tab of the session that caused it (the agent's tab, or the tab that shows that SSH session),
over its terminal, and names who asks; when that tab is not in view, the tab is marked and a notification offers "Show
the question", and nothing else is covered. A question with no tab appears in a dialog for the whole window. One conversation holds a
session at a time (others get a twin session or wait); destructive or risky commands are held for approval; commands
with secrets are refused before they are sent; every call is audited. The terminal protocol is tested on bash, zsh
(including two-line and right-hand prompts), dash, mksh, ksh93 and BusyBox ash; fish and tcsh are refused with a
request to switch to bash. Tested against local sshd containers, including a differential test against the original
`tmux.sh` driver.

**Approval gate.** A command held from `tmux_ssh_run`, `_start`, `_keys`, `_send_raw` or from the agent's own shell
(caught by the pre-tool hook) has its impact measured read-only, on the server in the same session or in the agent's
working directory. Only your approval lets the repeated call through, once, for exactly that command, conversation and
session. The repeated call is checked against the session as it was measured and sent in one step: an agent's calls
that type into one SSH, RDP, VNC or web session run one at a time, so a second call waits until the first is checked and
sent, and a session that changed since the measurement withdraws the approval (`session_changed`). Plain `_keys` and
`_send_raw` with nothing to hold do not wait, so they can still interrupt a command that hangs. In the window the
approval panel lists the held commands with their origin, measured impact and time left; Cancel is the default.

**Sessions panel.** Every SSH, RDP, VNC and web session with its host, system, account, holder, lease, background jobs
and last command (not its output). Per session: Watch (read-only while agents may use it), Pause agents (every tool
that sends something refuses with `paused_by_user` and the tab takes your keys), Hand back, Disconnect.

**Audit view.** A full-width table of this workstation's audit records, newest first, with filters (agent, session,
kind, outcome, text, time), paging that stays fast on a large log, live updates, the raw JSON of each record and the
verification of the hash chain. A detected secret is shown by its rule and route, never with text. Every session has a key that
is unique to it (`ssh-<id>`, `rdp-<id>`, `vnc-<id>`, `web-<id>` with a random part), so the session filter keeps a session's records
together across its rename and later logins. The records of every
device are on the server's `/audit` pages.
</details>

<details>
<summary><b>Remote desktops and the browser</b>: what is built and tested</summary>

**RDP** (`partnerit-rdp` on IronRDP): certificate decided by fingerprint, credentials asked only after the certificate
is trusted, screenshots with a coordinate grid, mouse, keys, text, clipboard, a private per-session drive, and
PowerShell through a worker (`agent.ps1`) with text results. Tested against an xrdp container and a Windows 11 virtual
machine with a local account and NLA: the certificate questions, the drive, the PowerShell worker (results, exit
codes, its log) and the desktop view in the window. Not tested: Windows Server, domain accounts (Kerberos), a server
whose policy refuses the drive.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-rdp-dark.png">
  <img alt="The window with the Windows 11 desktop of the RDP session ai-192-168-122-232 in a tab, view only: the bar says the agents have control, with the button Take control. The Sessions panel shows the session's card: desktop 1280 × 800, account User, the badge Agents have control, held by the window self-test, and the buttons View desktop, Audit, Take control and Disconnect" src="branding/screenshot-rdp-light.png" width="720">
</picture>

**VNC** (`partnerit-vnc` on `vnc-rs`): VNC authentication or none, screenshots (as with RDP), pointer, keys, text, clipboard. It
refuses a non-loopback address unless told otherwise, because VNC is not encrypted; for a remote server the
application opens an SSH tunnel whose local end is a private Unix socket. VeNCrypt and TLS servers are not supported.
Tested against TigerVNC containers, directly and through a tunnel.

In the window both have their certificate and password questions, rows in the sessions panel and a desktop view in
which you watch, take and give back control (see "Remote desktops" under "How to use it").

**Web** (`tmux_web_*`): the application starts an installed Chrome, Chromium or Edge headless with a fresh profile
that is removed when the session ends. Every site new to a session, a certificate, a password, a one-time code and an
HTTP login are questions in the window, and their answers never reach the agent. The agents read the page as text and
click, type, select and answer dialogs; a click on Delete and the like waits for the approval panel with a picture of
the element; secrets on a page are redacted and recorded. "Show page" opens the page in a tab where you can take
control (Ctrl+Shift+D). A page's file chooser and a download are questions. For the file chooser, "Choose files…" opens the
system's file dialog (or drop files from your file manager onto the window); Upload sends them over the link to the
core one by one with their progress (up to 256 MiB each, in pieces, one audit record per file, never its content), and a
refused file says why (too large, with the limit; not a file; not found). A download you keep waits on the core and is
listed in the page's tab under "Downloads kept on the core"; "Save to this computer" opens the system's save dialog
(in the folder used last, with the file's name), which asks before it replaces a file; the row shows the progress with
Stop, and offers Replace when a file appeared there meanwhile. In progress: the system's dialogs were checked in the
page's preview only, not yet opened in a running window, and the transfers were not run through a real web session and
a link between two computers. Tested on Linux against local test pages only.

**The local-browser mode** (in progress: the logic is built and tested, including a per-core switch that the window keeps and tells the core on every link; the switch is "Open web pages on this computer" under each core in Settings → PartnerIT cores; checked in the page's preview, not yet in a real window against a real core). By
default a web session's browser runs on the core's computer. A session opened with `placement: "local"`
(`tmux_web_open`), or every new session of a core whose `web_local` setting is on (`PARTNERIT_CORE_WEB_LOCAL=1`,
`--web-local`; off by default; an explicit `placement: "core"` still wins; the window's switch for a core, once a window has linked it, replaces that setting), runs it on the computer of the window
instead. The core stays in charge: it drives the browser over its DevTools records, which travel over the link, and it
opens every connection the page makes, so the page reaches only what the core reaches. The window starts Chromium
with a fresh profile and its own HTTP proxy on `127.0.0.1` (a credential of the session, answered by the window and
never passed to the core); WebRTC sends nothing outside that proxy (`--webrtc-ip-handling-policy=disable_non_proxied_udp`
and the matching profile setting) and QUIC is off. The window passes the core's commands through a gate: an allow-list
of DevTools methods, navigations to http and https only, new tabs only blank, downloads only into the session's own
directory, files for a file chooser only from the session's staging directory; a tab the session did not open is
closed. Which connections the core opens (its relay rule): a host of a site approved in the session passes; a host of
the same site (the same registrable domain by the public-suffix list) passes too, by the owner's decision of
2026-12-13, so with `example.com` approved `static.example.com` passes, while with `a.github.io` approved `b.github.io`
does not; Chromium's own automatic connections are switched off where it is started, and the background hosts that still get through are refused without a question; a host whose address is loopback, private,
link-local or carrier-grade NAT is refused, judged on the address the core resolved, even for a same-site name; every
other host waits for your answer (the web question "host", once per host and session). When the window's link breaks,
the session's calls are refused at once (`web_window_detached`); it never moves to the core's computer. The browser
keeps running and the session continues when the window links again; a link that does not bring it back within 15 s
ends the session. The session's files stay on your computer: an upload is copied into the browser's staging directory
and a kept download is saved from the browser's download directory. These guards protect against mistakes; they are not
a security boundary against a hostile page or agent.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-browser-dark.png">
  <img alt="A browser tab of the window, view only while the agents drive it: the users page of a demo admin console at admin.example.test lists four operator accounts, with the button Take control above it" src="branding/screenshot-browser-light.png" width="720">
</picture>
</details>

<details>
<summary><b>Secret-leak control</b>: what is built and tested</summary>

`partnerit-secrets` has 42 rules for keys, tokens, passwords in configuration, URLs and command lines, and Kubernetes
`Secret` objects. It redacts whole texts and terminal streams with numbered markers (`[REDACTED:<type>:<n>]`) and
writes incidents that never hold the secret.

- Everything the `tmux_ssh_*` tools return is redacted, also a secret split across two reads of a job's log; a command
  with a secret is refused by rule name.
- The agents' reads of credential files (private keys, `.env`, cloud credentials, `.netrc`, `.pgpass`, kube configs)
  are denied by the pre-tool hook, and their own tools' output is redacted by the post-tool hook (verified for Claude
  Code `Read` and Copilot CLI `view`; other Copilot CLI tools are only detected).
- A Claude Code prompt with a secret is blocked; a Copilot CLI one is only detected.
- A tool output over 4 MiB is withheld from the model and recorded as "unchecked: too large".

The visible terminal shows output unredacted. The window's Incidents view lists every incident of the device; you
Confirm (a real leak) or Dismiss (not a secret) each one, which is audited and sent to the server. The manager's
report is the server's page `/incidents/report`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-incidents-dark.png">
  <img alt="The Incidents view with All selected, three shown: an output of Copilot CLI too large to check, open; the rule aws_access_key in a tmux_ssh_run result on web-01.example.test, which reached the host, seen twice, open with Confirm and Dismiss; and the rule github_token, confirmed" src="branding/screenshot-incidents-light.png" width="720">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-server-report-dark.png">
  <img alt="The server's incidents report: 70 incidents (67 detections, 2 outputs too large to check, 1 refused by the server), 90 occurrences, and bar tables by state (41 confirmed, 19 dismissed, 9 open, 1 refused) and by route" src="branding/screenshot-server-report-light.png" width="720">
</picture>
</details>

<details>
<summary><b>Systems, knowledge base and issues</b>: what is built and tested</summary>

The application starts without any system. The first connection to a host records it by the fingerprint of its SSH
host key and announces it with a notification and a count on the Systems tool, never with a dialog that interrupts
work. From there, or from the Systems view (Ctrl+Shift+K), you name a new system (name, issue prefix, area), assign the
host to an existing one, attach it to a system another station already named (the window asks the server about the
host), or decide later. A host may be in several systems. The registry is shared through the server.

Clones (hosts that share an SSH host key or an RDP certificate under different machine names, for example copies of
one image) stay separate hosts. Each of them is marked with a copy icon after its name. In the window's Systems view
the row's hint names the hosts and the keys they share ("Duplicate keys. The SSH host key is the same as on web02 and
web03."), and the host's detail says the same under "Duplicate keys", each other host a link to it. The server's
registry list and system page show the mark with the same words as its hover title and as a line under the host; a
host the viewer may not read is counted ("and 1 other host") but not named.

A Windows machine reached over both SSH and RDP is first two hosts, because an SSH host key and an RDP certificate are
separate evidence. When `kb_collect` runs over its RDP session, the Windows collector `windows.ssh_host_keys` reads the
fingerprints of the public host keys the machine's own OpenSSH server presents (`ssh-keyscan` on the loopback address; no
key file is opened). If the registry already
holds one of them on another record whose machine name agrees (or has none), the two records are joined into the older
one: it keeps both channels' fingerprints and addresses, the systems and the cores it is reached from, the facts, the
agents' facts and the notes of both; the collect report says so. If no record holds the keys they are added to the host,
so a later SSH connection is that host. The same key under another machine name is a clone and stays a separate host; two
records of the same name that cannot be told apart are left as they are. A machine is never joined by its name and
address alone. Without the keys (no OpenSSH server, files the account cannot read, the collector switched off, or
nobody running `kb_collect` over the RDP session) the machine stays two hosts. This is in progress: the collector was
written from the Windows documentation and has not been run on a real Windows host.

The knowledge layer runs read-only collectors (`kb_collect`) through the host's guarded SSH session, visible in the
terminal and audited command by command, and on a Windows host through the PowerShell worker of its RDP session,
audited job by job. `kb_system`, `kb_search`, `kb_note` and `kb_fact` read and annotate the knowledge base for a session
of any protocol: the host of an RDP session is found by its certificate and computer name, the host of a VNC session by
the SSH host key of its tunnel's host (or the VNC server's address), the host of a web session by the page's origin.
When that does not name exactly one host, nothing is recorded until you tell the agent which host it is.

Whatever an agent notices about a host's or a system's architecture while it works, over any channel (a terminal, a
remote desktop, a web administration panel that shows interfaces, enabled services or the hosts it manages), it
records at once with `kb_fact`, also when its task was about something else: kept beside the collected facts with the
date, the conversation, the session and channel it came from, and the basis. The channel is an open name (`ssh`,
`rdp`, `vnc`, `web`, `local`, ...), so a new kind of console records facts without a change to the stored ones. A
fact seen in a web panel lands on the host that serves the panel. A collected value of the same key wins, and the
document and the digest mark a different agent's value as a conflict. Agents' facts are audited as `kb_fact_added`, and a
fact with a secret is refused. `tmux_ssh_connect` returns a digest with the open issues of the host's systems.

Every host names the cores it is reached from: the core whose terminals or tools connected to it, with the time of the
last connection. A core records itself when one of its sessions reaches a host (an SSH, RDP, VNC or web session of
any agent or of the window), at most once in ten minutes per host. Through the server the registry gives every core of the
organisation the cores of the others: attaching a host to a system downloads the cores of the matching host records, and the core repeats that download every ten minutes while a person is logged in (see below). A
core in the standalone mode knows only itself. A core the server no longer lists for a host is dropped from the host's list at the next
download (this core's own entry stays). `kb_system` (per host, and per host of a system), `kb_search` and the
digest of `tmux_ssh_connect` return `reachable_from` (the core's name, computer, account and last connection, and
`this_core` for the core the tool runs on), and the agents' instructions say: connect from this core when it is
listed; when only other cores are, tell the person which core to use instead of trying a connection this core never made.
The window's registry commands carry the same list in each host row.

The Linux collectors are verified in Debian and Rocky Linux containers; the FreeBSD ones were not run on a real host,
and the Windows ones over RDP were run on Windows 11 with an account without an administrator's rights, so the one that
needs those rights (`windows.features`) was not run on a real host yet. The Systems view shows each system's generated
`ARCHITECTURE.md` (with the agents' facts), its facts as data, its notes and the collection settings. The Facts tab
lists, per host, what agents recorded (what it is about, source, channel and session, date, basis), with any fact that disagrees with a
collected value first and marked as a conflict, its tab counting the conflicts; "Show the collected fact" moves to the
collector's value, which wins. The collected facts follow as a table of item, value, collector with its exact command,
and the date. A value with detected secrets shows their markers and says how many. The agents' facts travel to the
server with the other knowledge-base changes. The server keeps them (`kb_agent_fact`) and lists them with each system's facts, with source, channel, basis, author and date, beside the collected facts: a collector's fact of the same key wins for display and a differing agent's value is marked as a conflict. The system page (`/knowledge/<system>`) shows them the same way: "Recorded by an agent" with the channel and session, the basis, author, date and uploading core behind "Basis and author", and a "Values differ" mark with the collected and the agent's value. Its counts of facts (per system and per host) count the collected facts only.

What agents learned on one core is known to the agents of the others. The download of a system, made when a host is attached to it, carries the agents' facts of the matching host records: the host's own facts and those recorded in that system. They are merged into the core's knowledge base, so `kb_system` and `kb_search` show them with their source, channel, session, author and date, marked "on another core". A collector's fact of the same key still wins for display and a differing value is shown as a conflict; a newer fact of the core's own agents is kept. What is downloaded is never uploaded again. The download happens when a host is attached to a system and then again every ten minutes for each system that has a host of this core in it, so a connection or a fact from another core arrives within minutes. The first repeat comes two to three minutes after the login, not at once, and the systems of one round are asked two seconds apart. When the server cannot be reached the wait doubles up to an hour and returns to ten minutes after the first success. The repeat runs only in the server mode, while a person is logged in; the standalone mode and a logged-out core never ask the server. A repeated download is not added to the managers' list of downloads again.

Issues: the agents' `bd` tool works on a bundled, pinned `bd` 1.3.4, with one database per system, a write queue across
conversations, allowed commands only and secrets refused. The agents plan their work on a system in it: before they
start they read its open issues and continue a matching one; work of more than one quick step gets an issue that they
claim, note while working and close with what was done and how it was checked; what they leave unfinished stays open
with a note for the next conversation. The window uploads the journals to the server, which shows
the issues on `/issues`; the issue panel in the window is not built yet.
</details>

<details>
<summary><b>Synchronisation and the server</b>: what is built and tested</summary>

The login server works: password and TOTP, roles, devices, ticket lifetime, revocation. After the login the window
uploads its audit log, Beads journals, incidents, knowledge-base changes and registry through a queue on the
workstation that survives a restart and an outage of the server. The status bar shows the state (up to date, sending,
offline, stopped by the server, problem) with the number of items waiting. The server's pages are listed under
"Pages of the server" below.
</details>

## How to use it

A step-by-step walk through one session is not written yet; the parts below describe each piece.

<details>
<summary><b>Work mode, server address and login</b></summary>

**Work mode.** At the first start the window asks for the work mode: "Standalone" or "Multi-user (server)". Later
change it in Settings (account menu, or under the login form). The window sends the change to its local core, which
writes `work_mode_changed` to the audit log, ends every terminal, session and agent it runs, saves the setting in its
`~/.config/partnerit-core/core.toml` and stops; the window then restarts and starts the core in the new mode.
Standalone needs no server: no login, no request to any server, and its data (audit log, incidents, knowledge base,
registry, Beads databases) lives in the `standalone/` subdirectory of the core's data directory and is never uploaded.
The environment variable `PARTNERIT_WORK_MODE` (`standalone` or `server`) pins the window's mode, and a server set
with `lock = true` in `/etc/partnerit-core/core.toml` pins the core's; the settings then show the mode read-only.

**Server address.** The login screen has a field for it: `https://…`, or `http://` only for `localhost`,
`127.0.0.0/8` and `::1`. The window saves it in `settings.json` (on Linux `~/.config/pl.partnerit.app/`) and hands it
to its local core at the first link; `PARTNERIT_SERVER_URL` overrides it. Without an address the window starts no core
and shows the login screen.

**Cores.** At every start the window looks for a core on this computer (a core that already runs, or the installed
`partnerit-core` program: the window carries no core, so it needs the `partnerit-core` package of its own version; it
looks next to its own executable, then at the fixed places of an installed core (`/usr/bin/partnerit-core` on Linux,
`/usr/local/bin/partnerit-core` on macOS, `%LOCALAPPDATA%\Programs\PartnerIT\partnerit-core.exe` and then
`%ProgramFiles%\PartnerIT\partnerit-core.exe` on Windows; the Windows installer puts the core beside the window), then on `PATH`, and when it finds none it says to install the `partnerit-core` package of the window's version) and puts it on
its list of cores. Remote cores are registered in the window: over WSS with the
jumphost, the core's account and the one-time code that `partnerit-core pair` prints there (the window pins the core's
certificate authority from that pairing; after `untrusted_certificate` register the same core again to pair anew), or
over SSH with the destination and `ssh_config` options (the window runs the system `ssh -T <destination>
partnerit-core stdio` through `sh`, looking for `partnerit-core` on the path of the account's non-interactive logins on
the jumphost, then in `~/.local/bin`, `/usr/local/bin` and `/usr/bin`, and
the first link pairs by itself in that same SSH login, so you type no code and answer `ssh`'s password or passphrase
question once; agent forwarding and X11 forwarding are per-core settings, both off
unless you turn them on in the registration; "Forwarding…" on the core's row in the settings changes them for a
registered core and they apply at the next link of that core, see "X11 forwarding" below). `ssh`'s questions (the jumphost's host key with its fingerprint, the password, a key's
passphrase, a one-time code, a confirmation) open as a dialog on whatever screen is shown, also over the workspace while
a broken link is linked again; Escape cancels, and the answer goes only to `ssh`. A security key waiting for a touch is
said under the line that tells the link is being made. When a link over SSH fails, the window says why (the login or
the host key refused, the jumphost unreachable, `partnerit-core` missing on the jumphost, the core's SSH switch off) and
what to do.
The list is kept in `cores.json` next to `settings.json`,
without any password, token or code. The window links several cores at once: the local core and the active core at
the start; a core you make active is linked then, and the cores linked before stay linked, each linked again by itself
after a break. The registration form offers to link a core at every start (`connect_at_start` in `cores.json`); the
list of cores says it for each core, with the state of its link and its login. The active core (the one you chose, else
the local core, else the first registered one) is the one whose sessions, agents, systems and knowledge base the window
shows; choose it in the menu of the core button at the end of the status bar (F6 to the status bar, then Enter or the
arrow keys), or with "Use" in the list of cores. The other links stay up, and every tab stays on the core it was opened
on: a tab of a core that is not in use says so and offers to use that core. The questions of every linked core
(passwords, host keys, approvals) are shown whichever core is active, and each answer goes to the core that asked. While
more than one core is linked, tabs, questions, holds and the sessions panel name their core (the local core as "This
computer"). A remote core is used
only when it works in the window's work mode and with its server; otherwise its link state says why. Removing a core first revokes the window's key on that core over the
link (`window_key_revoked` in its audit log); a core that cannot be reached is removed only when you force it, and its
key then stays accepted there until `partnerit-core windows revoke` runs on it. With no core at all the window says so
instead of starting. Status: in progress; see the row "Several cores" under "Features" for what is checked and what is not.

**Installing the core on another computer.** Status: built. The window's side
(`partnerit-app/src-tauri/src/core_install`) is tested against containers; the screens of the registration are checked
in the page's preview, not yet in a run of the real window. When you send the step "On another computer, over SSH"
or "On a Windows computer, over RDP" of "Add a core" (on the first start or in Settings → PartnerIT cores), the window
first checks the computer without asking anything: whether its SSH and RDP ports answer (SSH as your `~/.ssh/config`
resolves the host), then an SSH login with your keys, agent and config only (`BatchMode`) that reads the system, the
architecture, the package manager, glibc, whether `partnerit-core` is there, how root is reached (root, or `sudo` with
or without a password) and whether the computer reaches github.com. The check uses the host, the account and `Port=`
of the step; other `ssh` options of the step apply to the link only. When the core of the window's version is there, the
core is added at once, as before. Otherwise the step shows what the check found and leads to the installation. When
the quiet login was refused, it offers "Log in and check": a login that may ask, whose password and host-key questions
open in the window's ssh dialog. Over RDP nothing can be checked without signing in, so it offers "Sign in and check"
(one sign-in whose password the RDP dialog asks for). "Add without installing" always adds the core as before. The
installation shows a plan: numbered steps, each with where it runs and its exact commands (folded under "Commands"),
run only after you choose Install, with their state and output shown as they come and a Cancel button. The plan takes
the first route that fits, and you may choose another under "Where the file comes from":

1. the project's package repository (apt, dnf, pacman, set up as in the sections below) and `partnerit-core` of the
   window's own version, or that version's release file when the repository no longer has it;
2. the release file of the window's version downloaded by the computer and checked against `SHA256SUMS-<system>`;
3. a computer without internet: the window downloads the file and the checksum file, checks them and sends the file
   over the same SSH login, and the computer installs it with `dpkg -i`, `rpm -Uvh` or `pacman -U`;
4. neither side online: you pick the file (and, if you have it, the checksum file) in the system's file dialog, which
   suggests the exact file name; a file whose name or version differs is refused, and a file without a checksum shows
   its SHA-256 and needs your confirmation;
5. a system with no published build (not x86_64 or aarch64, glibc older than 2.35, no dpkg, rpm or pacman):
   instructions only.

When the account you log in with has no administrator rights (it is not root and not in the `sudo`, `wheel` or `admin`
group), the window does not choose for you: it asks how to install, with no way chosen in advance. Elevated, for the whole
computer, through a second SSH login as an administrator's account you name (it becomes root itself or through
`sudo`, which asks for that account's password), through `su -` with root's password over your own login (offered
when the computer has `su` and `script`), or through `sudo` as your own account when sudo is there but the window
cannot tell whether it allows you. Or for your account only, without root: the release package is extracted in your
home (`dpkg-deb -x`, `rpm2cpio`/`rpm2archive` or `bsdtar`), the programs go to `~/.local/bin` and the core's own files
(its `bd`) to `~/.local/lib/partnerit-core`, where the core finds them by itself, with the installed version recorded
in `~/.local/lib/partnerit-core/version`. A core installed that way is updated the same way when its version differs
from the window's. The window finds the core of an SSH link on the `PATH` of the account's non-interactive logins,
then in `~/.local/bin`, `/usr/local/bin` and `/usr/bin`, so `~/.local/bin` need not be on that `PATH`.

A Windows computer over RDP gets the core `.zip` of the window's version (downloaded by the window, or the one you
pick), which the RDP link's PowerShell worker checks and extracts into `%LOCALAPPDATA%\Programs\PartnerIT`, without
administrator's rights; its output appears when each step ends. Before that the window can log on once to read whether
the account is an administrator and its session elevated; when the session is not elevated, it asks the same question.
An installation for all users goes into `%ProgramFiles%\PartnerIT`. The window offers first to raise it through the
UAC prompt in your own session (in progress: the backend and its checks on the win11 test VM are done, the wizard's
page is being built): the worker starts the installation elevated (the `runas` verb), Windows shows the UAC
prompt in that session, and the window shows you the session so that you answer the prompt yourself: Yes for an
administrator's account, or an administrator's name and password for a standard account (that administrator needs no
RDP right). The window never presses a key in the prompt and never sees the password: what you type goes through the
window's RDP client into Windows only. No, or closing the prompt, ends the run with nothing installed; so does no
answer within five minutes, and a Yes given later installs nothing. The other ways stay: for your account only, or a
logon as an administrator's account, which works only when that session is elevated (the built-in Administrator, or
UAC off); with UAC on such a run stops before it copies anything and says so. The RDP worker runs a per-user core
before the one in Program Files. After "partnerit-core … is installed", "Add the core" adds and pairs it as before. Root steps run through one `sudo` (or `su`); the window asks for the password
only when sudo or su asks for it, in the run's own view, and sends it over the SSH session to `sudo -S` (or to `su` through `script`'s
terminal). It is never put in a command line, the environment, a file, a log, an event or an audit record. Cancel
ends the SSH login. A package manager already running on the computer may still finish its transaction there.
`partnerit-app/tests/e2e-core-install.sh` installs a published version into fresh Debian, Fedora and Arch containers
and into an offline Debian container, for an account without administrator rights into its home (Debian, Fedora,
Arch), and system-wide through a second login and through `su -`.

**Logging in.** "Log in" opens the login view: a separate window with the server's own page, where you type the
password and the TOTP code; the core never sees them. The view keeps nothing after it closes (no cookie, no storage)
and reaches the server only through the core: its network goes to a proxy in the window, which forwards only to the
server's address over the core's relay; when it cannot, the view shows a short page in the window's language instead of a blank one. When the server redirects to the core's loopback address, the view hands the
address to the core instead of loading it, the core exchanges the code, and the view closes. The window adds its own
public key to the login (`window_key`), so the server knows the key for single sign-on. Closing the view or
"Cancel" cancels the login. "Log out" logs out every linked core of the server mode, and each ends what it runs. The local core keeps its refresh token in the workstation's
key store (Secret Service, Credential Manager, Keychain); for a core that keeps its token in memory the window keeps
the copy there and gives it back when that core restarts. Status: in progress. It works on Linux against the local
core; Windows and macOS were not tested.

**Single sign-on.** You log in once. When the window links a core that is not signed in, or a remote core that
restarted and refused the window's copy of its refresh token, it signs that core in without typing: it asks another
linked core that is signed in with the same server and user (the local core first) for a one-time code, signed
with the window's key, and hands the code to the new core, which gets its own device and refresh token. Both cores are
reached over the window's own links to them, so no core is taken over and no `ssh` question is raised for it. A core
no linked core could sign in is tried again as soon as another core is signed in. The login screen stays only when no
linked core could sign it in. A core alone cannot do this: the server takes a delegation
only with the window's signature, by a key the window sent at an interactive login, and every delegation is recorded on
the server (`device_delegated`, listed by `GET /api/manager/delegations`). While the window signs a core in this way the
login screen says through which core; when no core could, it says why above the form. Each core's login, and through
which core it was signed in, and its single sign-on while it runs or when it failed, is on its row of the list of
cores; the menu of cores in the status bar says each linked core's single sign-on in a few words. Status: in progress.

**While you work.** The core renews the ticket in the background, also with no window attached. A renewal that fails
(the server cannot be reached, it reports a problem) is retried, and the status bar says so quietly. An expired ticket that
cannot be renewed refuses new work and ends nothing: the workspace stays, and the status bar says new terminals cannot be
opened until the login is renewed; an administrator's revocation and "Log out" end everything the
core runs. Closing the window ends nothing: the core keeps its terminals, sessions and agents.
</details>

<details>
<summary><b>A core on a jumphost</b>: installing it, linking it, pairing</summary>

A *core* (`partnerit-core`) is the program that holds the work: the terminals, the agents, the SSH, RDP, VNC and web
sessions, the guards, the audit log and the knowledge base. A core on a jumphost makes every connection to the managed
systems from the jumphost, so an operator who reaches only the jumphost can work, and the window holds none of the
work. One core runs per operator account, under that account, so agents, `ssh` and browsers run as the person they act
for. The core is not a service: a link starts it on demand and it keeps running after the window and the connection
end.

**Install** the package on the jumphost (for the repositories see "Installing from the package repositories"; until
they are published use the `.deb` or `.rpm` of the release):

```bash
sudo apt install partnerit-core      # Debian, Ubuntu; dnf install partnerit-core on Fedora, RHEL, Rocky, Alma
partnerit-core --version
partnerit-core config show           # every effective setting and where it comes from
```

The package installs `/usr/bin/partnerit-core`, `bd`, `/etc/partnerit-core/core.toml` (SSH links on, WSS
links off) and the front listener's units, disabled: it enables and starts nothing, and the operator accounts need no
`sudo`. Install `tigervnc-standalone-server` (Debian, Ubuntu) or `tigervnc-server` (Fedora) for display sessions. The
agent CLIs you want to use are installed and logged in on the jumphost, under each operator's account.

**Starting on demand, and lingering.** Nothing has to be started by hand: the window's link starts the account's core.
From a shell on the jumphost the same is:

```bash
partnerit-core start                 # attaches to the account's core or starts it detached; prints its pid and socket
partnerit-core stop                  # ends every program the core started, tells the windows, exits
```

Where the system's login manager kills a login's processes at logout (`KillUserProcesses=yes`) the core ends with the
SSH login that started it unless an administrator enables lingering for the account: `sudo loginctl enable-linger
<account>`. The window is told whether the core outlives the logout.

**Transports.** A core on Linux is reached over SSH, which is on by default, or over WSS, which is off until an
administrator switches it on (see "The front listener" under "Architecture"). The window chooses among what a core
offers: register it in Settings → PartnerIT cores. An SSH core needs only a login to the jumphost and `partnerit-core` on
the path of the account's non-interactive logins or in `~/.local/bin`, `/usr/local/bin` or `/usr/bin`; the window runs
`ssh -T <destination>` with a short `sh -c` command that finds the core there and runs `partnerit-core stdio`, which
attaches to the account's core or starts it. Switch SSH links off for the whole computer with `ssh = false` in
`/etc/partnerit-core/core.toml`.

**Pairing.** A core accepts only a window whose key it has paired. An SSH core pairs by itself in the first SSH login.
For WSS, run `partnerit-core pair` as the operator on the jumphost (an administrator: `sudo -u <account>
partnerit-core pair`) and type the one-time code into the window's registration form:

```bash
partnerit-core pair                  # a one-time code: 16 characters, 10 minutes, 5 attempts
partnerit-core windows list          # the paired window keys
partnerit-core windows revoke <key>  # the key or its first 8 characters; the core closes that window's link within seconds
```

**The front listener (WSS), disabled by default.** An administrator names the accounts it serves, each of those accounts
sets `wss = true` in `~/.config/partnerit-core/core.toml`, and the administrator enables the service. Keep port 7443
behind the VPN.

```bash
# /etc/partnerit-core/core.toml
#   [front]
#   group = "partnerit"
sudo systemctl enable --now partnerit-core-front.service
```

On Windows the front is the service `PartnerITFront`. An administrator registers it in an elevated prompt; it serves the
members of an existing local group, and adds the firewall rule "PartnerIT front listener" for TCP 7443. Each served
account sets `wss = true` in `%APPDATA%\PartnerIT\core\core.toml` and runs its core once. `partnerit-core front
uninstall` removes the service, the rule and the program.

```powershell
partnerit-core front install --group "PartnerIT users"   # an existing local group, by name or SID; --listen <address>
Set-Service PartnerITFront -StartupType Automatic; Start-Service PartnerITFront
```

Status: the SSH and WSS links, pairing, starting on demand, lingering and the front are tested on a systemd jumphost
container (`tests/e2e-jumphost.sh`) with the window's headless test client. Not yet tried: a window run against a
real jumphost, a company certificate for WSS, and the packages from a published repository.
</details>

<details>
<summary><b>The window</b></summary>

The terminal is the content; the rest is a thin frame around it. Checked on Linux (WebKitGTK 2.54); not yet in
WebView2 (Windows), WKWebView (macOS) or with a screen reader.

- **Top bar:** the tabs (shells, agents, views of SSH sessions, remote desktops, web pages), the tools (New terminal,
  Start agent; Approvals, Sessions, Audit, Incidents and Systems, each with a count) and the account menu.
- **Work area:** the terminal of the selected tab. A bar above an agent's terminal says whether the launch is guarded
  and in which directory the agent works. Audit, Incidents and Systems open as a full view; Approvals, Sessions and
  Synchronisation as a side panel.
- **Status bar:** a line when there is something to know, the synchronisation state (server mode only) and the
  shortcuts.

A question of `ssh` or `su` is a dialog that says what is asked and for which server; what you type is masked and goes
only to `ssh`. A host-key question has exactly two buttons, Refuse and Accept the host key, with the keyboard on
Refuse. A held command shows as a notification and a count on Approvals; it never opens the panel by itself, and in
the panel the keyboard starts on Cancel.

The window follows the system's light or dark appearance and forced colours, takes its text size from the WebView,
and holds its layout from 800 × 600 and at twice the default text size. Dates and times follow the interface
language. In the terminal, a colour a program prints that would be hard to read on the current background (a green
chosen for a dark terminal, shown on a light one) is lightened or darkened to at least 4.5:1, or 7:1 under forced
colours or a request for more contrast. The page runs under a strict
Content-Security-Policy: only its own scripts and styles, no `style` attributes, no remote content, no `eval`.
</details>

<details>
<summary><b>Remote desktops (RDP and VNC)</b></summary>

When an agent connects to a remote desktop, the window asks you, never the agent. A new RDP certificate shows its
fingerprint with Reject and Trust the certificate, the keyboard on Reject; a changed one shows both fingerprints and
makes Reject the main button. A certificate that a public authority vouches for is trusted without a question, unless
you trusted another certificate for that host before: then it is a changed certificate too. The password goes only to
the RDP or VNC client. A VNC question warns when the
connection is direct and unencrypted, and names the SSH end for a tunnelled one.

When Windows holds an agent's RDP logon because another account is signed in at the computer, the RDP tools tell the
agent why (`logon_notice` in the connection's result and in its status) and that answering Windows' dialog in the
picture can sign that person out, so the agent asks you first. Untested against a real second account.

Each session has a row in the Sessions panel with these actions:

- **View desktop** opens it in a tab, scaled down to fit. While the agents have control, nothing you type is sent.
  Only what changed travels: text and flat areas exactly and compressed (finely tinted text of very many colours nearly exactly), a scrolled area as a copy of what the tab
  already shows plus the new lines, a closed menu or a window brought back from the pictures the tab keeps. Photos and
  video go as JPEG, coarser on a slow link so that typing and scrolling stay quick; they sharpen again with the next
  changes once the link allows. On a slow link text and flat areas get coarser too (close shades drawn as one, about
  half the bytes); once the link holds a better level they are sent again exactly, also where nothing changed. The tab's foot line shows the link's measurement (round trip, pictures a second,
  throughput), and "Coarser picture" while the link holds a view's picture at a coarse level.
- **Take control** (Ctrl+Shift+D in the desktop's tab) pauses the agents; your mouse and keyboard go to the session.
  Keys the local system would catch are sent as in Microsoft's Remote Desktop client: Ctrl+Alt+End for
  Ctrl+Alt+Del, Alt+Home for the Start menu, Alt+Page Up and Alt+Page Down to switch programs.
- **Give back control** lets the agents go on.
- **Hand to an agent** gives the session to another agent of the window.
- **Disconnect** asks first, then ends the session (and its SSH tunnel).
</details>

<details>
<summary><b>Keyboard in the window</b></summary>

A terminal keeps its own keys: Tab, Escape, the function keys and every Ctrl or Alt combination go to the program in
it. The window takes only Ctrl+Shift with a letter, Ctrl+Page Up or Page Down and Ctrl+F6.

| Keys | What it does |
|---|---|
| Ctrl+Shift+T | New terminal |
| Ctrl+Shift+N | Start an agent |
| Ctrl+Shift+W | Close the shown tab |
| Ctrl+Page Down, Ctrl+Page Up | Next tab, previous tab |
| Ctrl+Shift+A | Open or close the approvals |
| Ctrl+Shift+S | Open or close the sessions |
| Ctrl+Shift+L | Open or close the audit |
| Ctrl+Shift+X | Open or close the incidents |
| Ctrl+Shift+Y | Open or close the synchronisation (server mode only) |
| Ctrl+Shift+K | Open or close the systems |
| Ctrl+Shift+D | In the tab of a remote desktop or web page: take control, or give it back to the agents |
| Ctrl+Alt+End, Alt+Home, Alt+Page Up, Alt+Page Down | While you control a remote desktop: Ctrl+Alt+Del, the Start menu, switch programs |
| Ctrl+F6, Ctrl+Shift+F6 | Next or previous part of the window |
| F6, Shift+F6 | The same, when the keyboard is not in a terminal |
| Ctrl+Shift+C, Ctrl+Shift+V | Copy and paste in a terminal |
| Ctrl+Shift+? | The list of shortcuts |
| Escape | Close the panel, view, menu or dialog that has the keyboard |

The tab strip and the toolbar are one Tab stop each; inside them the arrow keys, Home and End move. When a panel or
dialog closes, the keyboard goes back to where it was. No key decides an approval from outside the panel: Approve has
to be reached and pressed on purpose.
</details>

## Protection limits

The guards protect against a mistake of a cooperating agent, against typing a command into the wrong prompt, against
conversations interfering with each other, and against credentials passing through the model. They are not a security
boundary against a hostile agent with its own shell or against the user: the agent runs under your account, like
the core and its pseudo-terminals. A launch without working guards is visible in the application and to
the manager.

An agent started from the window also runs with your own plugins, hooks, skills and MCP servers. The application does
not check what they do, and one of them can reach a server or a browser past the application's tools, leases and
audit.

An interactive Claude Code launch keeps its session where Claude Code always does: the transcript under
`~/.claude/projects/`, `~/.claude/history.jsonl` and `~/.claude.json`. These files are outside the application's
redaction and audit, so a secret the agent saw before it was redacted for the model can stay there. Headless launches
use `--no-session-persistence`. Copilot CLI writes its session log, with tool output as the tool returned it, into a
launch directory under `$XDG_RUNTIME_DIR/partnerit/launches/` that only you can read and that is removed when the
launch ends; it is started with `--sync-session=off`. Export commands such as `/share` write wherever you tell them,
outside the redaction.

Secret detection reads text only. When a tool hands the agent an image, a secret visible in that image reaches the
model unchecked and is not recorded as an incident. That includes the application's own `tmux_rdp_screenshot`,
`tmux_vnc_screenshot` and `tmux_display_screenshot`: whatever the remote desktop shows goes to the agent as it is, and the audit's size of an RDP
command's output (`output_bytes`) counts its text only. `tmux_web_screenshot` is refused while the page's text holds a
secret and covers the fields you edited, but text drawn inside a picture or a canvas on the page is not read either.
The same goes for a PDF page that Claude Code's Read tool returns as a picture, or a screenshot from another tool.
Hand text to the agent where you can: `tmux_rdp_exec` output and web page snapshots are text and are redacted.

**Remote cores and a jumphost.** A core on another computer, such as a jumphost, changes what the limits mean:

- A remote core is an access boundary, unlike the guards. A link gives the person who holds a paired window key the
  operator's account on the jumphost and its network position. Every link is encrypted and proves a window key that
  was paired with that core (an SSH link also passes the jumphost's `sshd`). The front listener and the TLS code behind
  it are reachable before authentication: keep port 7443 behind the VPN, or leave the front disabled and use SSH.
- The guards are still not a security boundary. An agent on the jumphost has a shell on the machine that reaches the
  managed systems. The deny rules hinder `ssh`, browsers and `partnerit-core` in its shell and do not stop a hostile
  agent. The window key keeps an agent from acting as the window by mistake (answering its own approvals, taking the link,
  receiving a refresh token). A hostile agent with the account can still run `partnerit-core pair` or read the core's
  files; every pairing is recorded and shown to the next window.
- With no window attached nothing that needs the person happens: such steps are refused, not queued.
- Whoever controls the operator's account on the jumphost, and the jumphost's administrators, can read the core's data and
  can see passwords pass through the core's memory, as they could if you typed them into `ssh` there. The core marks
  itself non-dumpable on Linux (`PR_SET_DUMPABLE`), which keeps other programs of the account out, not an administrator.
- On a Windows jumphost, programs with a graphical interface need the core in the account's interactive session (the
  one an RDP link opened, or a logon at the computer). While that session exists, whoever reaches the computer's console
  (for a virtual machine, its hypervisor's console) can see it once it is reconnected there.
- Single sign-on lets a signed-in core of the user ask the server for a code for another core of the same user. The code
  is bound to the other core's PKCE challenge and the request is a window command, so an agent on a core cannot sign in
  another core, and the server records every delegation. A ticket read from a core is not enough to delegate: the server
  also needs the window's signature, and the window key never leaves the workstation.
- Trusted X11 forwarding (`ssh -Y`) lets programs on the jumphost read your keyboard and screen; agent launches never get
  the display. Agent forwarding (`-A`) lets the tools use your keys for as long as the link lasts. Both are off unless you
  switch them on for a core.
- In the local-browser mode the pages of the managed network run in a browser on your workstation; only the network
  connections originate from the core.
- The model traffic of the agents leaves from the jumphost: it needs a route to the model provider and the agents'
  own login there.

## Architecture

PartnerIT has three parts:

- **The window** (`partnerit-app`, Tauri 2 with a Vue 3 interface) is the interface only: terminals, remote desktop
  views, the sessions, approval and incident panels, and the systems. It runs no session, agent or service itself and
  reaches everything over a link to a core.
- **The core** (`partnerit-core`, a separate package) is one Rust program per account, started on demand. It holds the
  pseudo-terminals, the SSH, RDP, VNC and web sessions, the MCP server, the approval gate, the audit log, the leases,
  secret detection and the knowledge base.
- **The server** (`partnerit-server`, Nuxt 4 with PostgreSQL) is optional. It is the sign-in (OAuth 2.0), users and
  roles, the intake of what the windows upload, and the manager views.

The core runs on this computer, or on another computer, the jumphost. A window on the same computer links the local core
over a private socket (a named pipe on Windows). A window links a core on another computer over SSH or WSS, or, for a
Windows core, over RDP. A core on a jumphost makes every connection to the managed systems from the jumphost, so an
operator who reaches only the jumphost can work. The window can list several cores and link them at once.

An agent is an ordinary CLI (Claude Code or GitHub Copilot CLI) started in one of the core's terminals. It reaches the
application's tools through the core's MCP server, and the hooks and instructions generated for that launch. The CLI starts
`partnerit-core mcp-bridge` as its MCP server and `partnerit-core hook-bridge` as its hook command: the same program as the
core, so the core's socket answers only that executable. Every
tool call is recorded in the audit log. A command that could destroy data is held at the approval gate until you
approve it in the window.

Credentials go only from the window to `ssh`, the RDP client or the VNC client. When that client runs in a core on a
jumphost, they travel only over the encrypted, authenticated link between the window and the core, straight into the
client, and are not stored there. They do not pass through the agent or the model.

The guards are a port of working shell drivers and approval hooks. They protect against mistakes, not against a hostile
agent with its own shell (see [Protection limits](#protection-limits)).

## Building and testing

Required: Rust (cargo), Node.js with npm, Docker or Podman, and on Linux the `webkit2gtk-4.1`, `gtk3` and `libsoup3`
libraries.

```bash
cd partnerit-app
sidecars/fetch.sh                         # bd, downloaded and checked against sidecars/manifest.json
sidecars/build-core.sh                    # the PartnerIT core; the window's build needs it
(cd ui && npm install && npm run build)   # the page; the window embeds ui/dist
cargo build --workspace                   # window, the core, libraries in crates/
cargo test --workspace
(cd ui && npm run check:i18n)             # the English and Polish catalogues have the same keys
cargo run -p partnerit-picture --example fixtures -- /tmp/picture.bin
(cd ui && npm run check:desktop-picture -- /tmp/picture.bin)  # the page draws the core's picture messages exactly
```

For a development window in the standalone mode (it links a core of its own under the temporary directory): `cargo run -p partnerit-app --features dev-no-login` (it loads the page from
the Vite dev server, `npm --prefix ui run dev`; add `custom-protocol` to use the built page). A development build keeps
its files and its login under the temporary directory and leaves nothing in your home. A release build always asks
for the login; `scripts/check-release-has-no-test-driver.sh` (in `partnerit-app/`) fails when test-only features or
test programs reach a default build of the window or of the core.

A new checkout has no `sidecars/bin/` (it is ignored by git): run `sidecars/fetch.sh` and `sidecars/build-core.sh`
first, and `build-core.sh` again after a change in `partnerit-core/` or `partnerit-app/crates/pty/`. `fetch.sh` supports Linux and macOS. On Windows
`build-core.sh` runs in Git Bash with the MSVC toolchain and installs `partnerit-core-x86_64-pc-windows-msvc.exe`. The core's
own tests: `scripts/run-limited.sh -- cargo test --manifest-path partnerit-app/Cargo.toml -p partnerit-pty -p partnerit-core` from the repository root;
the SSH case of the whole core over its link (Docker, the test sshd container) needs the test feature:
`... -p partnerit-core --features test-driver --test ssh_audit`. The integration tests of the libraries
(`partnerit-core-client`, `partnerit-term-proto`, `partnerit-ssh`, `partnerit-kb-tools`) serve the pseudo-terminal
library in the test's own process and need no built core.

<details>
<summary><b>End-to-end tests</b> (<code>partnerit-app/tests/e2e-*.sh</code>)</summary>

Each script starts what it needs (containers on `127.0.0.1` with visibly fake passwords, removed at the end) and
prints one `PASS:` or `FAIL:` line per assertion. Cases with a real agent cost short model runs and need both CLIs
installed and logged in; the others are free. Agent cases assert on the application's audit log, not on the agent's
answer.

| Script | What it covers |
|---|---|
| `e2e-window.sh` | the window's self-test, one process per case: login (also `login-cancel`, `login-timeout`, `login-refused`, `login-address`, `login-grace`), terminals, `ssh`, `sessions`, `audit`, `agent` (also `agent-missing`, `agent-children`, `agent-revoke`), `incidents`, `sync`, `kb`, `rdp`, `vnc`, `web`, `display-window` (the separate windows of display sessions: title, size, move to a tab and back, closing) and the work-mode cases. The self-test's window gets a core built with the test driver in its own target directory; `sidecars/bin` keeps the plain core |
| `e2e-mode.sh` | the real restart after a change of the work mode, in both directions |
| `e2e-agents.sh` | Claude Code and Copilot CLI through the headless test driver, including reading a web panel unprompted |
| `e2e-ssh.sh`, `e2e-rdp.sh`, `e2e-vnc.sh`, `e2e-web.sh` | the session tools against sshd, xrdp, TigerVNC and test-page containers |
| `cargo test -p partnerit-rdp -p partnerit-rdp-tools --test windows -- --ignored` | not a script: the RDP client and tools against a Windows machine named in `PARTNERIT_RDP_WIN_HOST` (account and password in `PARTNERIT_RDP_WIN_USER`, `PARTNERIT_RDP_WIN_PASSWORD`); skipped in normal runs |
| `cargo test -p partnerit-rdp-tools --test windows_gate -- --ignored --nocapture` | not a script: `tmux_rdp_exec` through the approval gate on that Windows machine with the real PowerShell worker: a plain command runs; a held one is held with its measured impact and sends nothing; after Approve it runs once with the approval's id; a second use is refused; the audit log has the approval's records and no password; skipped in normal runs |
| `cargo test -p partnerit-app --features ui-selftest win11_rdp_link -- --ignored --nocapture` | not a script: the RDP link against the Windows machine at `PARTNERIT_RDP_WIN_HOST` (account `User`, the test password), with a core built with `test-driver` installed there per user: the first link pairs inside the RDP connection, a command reaches the SSH server at `PARTNERIT_RDP_WIN_SSHD` (`address:port` as the Windows machine sees it, for example the sshd test container published on the libvirt bridge), the RDP connection ends while the core keeps its SSH session, and a new link resumes the window session; the core's audit shows the gap; skipped in normal runs |
| `cargo test -p partnerit-app --features ui-selftest win11_rdp_display -- --ignored --nocapture` | not a script: display sessions on that Windows machine over an RDP link, with the same installed core: `tmux_display_run` starts a Windows Forms window, the window lists the display session with its program and its view gets pictures, the program is clicked through the tools and the clipboard goes both ways; while the RDP connection is ended, tool calls the core makes by itself answer `display_session_disconnected`; after a new link the display works again; the core's audit has the records; skipped in normal runs |
| `cargo test -p partnerit-app --features ui-selftest win11_wss -- --ignored --nocapture` | not a script: display sessions on that Windows machine over a WSS link, with the front installed (`front install`), the core built with `test-driver` installed per user with its WSS switch set, and `PARTNERIT_WSS_WIN_HOST` (the VM's address) and `PARTNERIT_WSS_WIN_KEY` (a file for the check's throwaway window key). `win11_wss_pair` pairs with the code of `partnerit-core pair` (`PARTNERIT_WSS_WIN_CODE`); with the account logged on at the VM's console, `win11_wss_display` links through the front (which starts the core in the console session), starts a Windows Forms window with `tmux_display_run`, gets pictures in the window's view and clicks it through the tools; locks the session (`LockWorkStation`, and with `PARTNERIT_WSS_WIN_VIRSH=win11` the password prompt by a key at the console) and sees `display_session_disconnected`; opens the session over RDP with the window's `windows_session_open` code, sees the display come back and clicks it again; closes the display session and sees the RDP connection end with it. `win11_wss_signed_out`, with the account signed out, expects `no_interactive_session`; skipped in normal runs |
| `cargo test -p partnerit-app core_install::tests::win11_uac -- --ignored --nocapture` | not a script: the core installation for all users through the UAC prompt on the Windows machine at `PARTNERIT_RDP_WIN_HOST` (it downloads the published v0.2.2): the RDP probe offers `elevated_uac` first, the run brings up the prompt, the page's view of the run's session shows it (the pictures are saved for a look), and the answer goes through the view's input as a person's would. `PIT_UAC_ACCOUNT=User` (an administrator: the consent prompt) or `pitstd` (a standard account: the credentials prompt, which offers the administrator `User`, answered with the test password); `PIT_UAC_ANSWER=yes` installs into Program Files and removes it again through a second prompt, `no` ends with `windows_uac_declined` |
| `cargo test -p partnerit-display --test windows` (on Windows) | the Windows capture source in the account's connected session: the desktop's picture through the owner-only pipe to the core's VNC client, the pipe's network path refused, the person and one conversation sharing the desktop and a second conversation refused; it skips outside an interactive session |
| `cargo test -p partnerit-core --lib` (on Windows) | with the front listener's Windows parts: the front's virtual-account SID as Windows derives it, accounts and local groups deciding what the front serves, a core granting the front and reporting whether it runs in an interactive session. The WSS link through the installed service was checked by hand on the win11 test VM (2026-12-13; no script yet): `front install` elevated, a pairing and a pinned link from the headless window client (`--connect <VM address>`), the front starting a stopped core through the account's task, the refusals `front_account_not_served` (Guest, an unknown account) and `front_no_core` (WSS switch off, with and without a running core), and `front uninstall` leaving no service, rule, directory or open port |
| `cargo test -p partnerit-rdp-tools --test windows_shell -- --ignored` | not a check: a command loop on that Windows machine for build work. It runs the PowerShell scripts dropped into `$PARTNERIT_RDP_WIN_SHELL_DIR/in` through the RDP tools and writes the results to `out/`, until a file `stop` appears; `.shot`, `.click` and `.key` files take a screenshot or send a click or keys, so a person-approved prompt can be answered (see the test's header) |
| `e2e-gate.sh` | hold, measured impact, Cancel, Approve, single use, time-out |
| `e2e-beads.sh`, `e2e-kb.sh`, `e2e-secrets.sh` | the `bd` tool, the knowledge tools, secret-leak control |
| `e2e-sync.sh`, `e2e-feed.sh`, `e2e-registry.sh` | synchronisation with a real server: exactly-once delivery, the producers, two stations sharing a registry |
| `e2e-auth.sh` | the application's login library against the real server: login, offline use, renewal, rotation, revocation, logout; the core's login (`core-login`: `auth.begin`, the login view's steps, `auth.complete`, the owner binding, the relay to the server only, an expiry that ends no session, the refresh token handed back after a restart and a stale copy refused, no `auth.*` over MCP, the logout); single sign-on (`core-sso`: two cores, one interactive login with the window's key, the second core signed in by delegation with its own device and refresh token, the server refusing a core's ticket without the window's signature and a key never sent at a login, the `device_delegated` record); login, refresh and refusal over HTTPS (a TLS terminator in a container, a throwaway CA given through `SSL_CERT_FILE`; the application has no other way to add a root) |
| `e2e-jumphost.sh` | a jumphost: a client container with no route to the targets and a jumphost container (systemd, the front listener installed from the core's package files) that has one. `no-route`; `client` (the headless window client on the jumphost attaches to or starts the account's core, pairs by itself and reads a terminal's output); `wss` (pairing with the code `partnerit-core pair` prints, the front starting the account's core through the template unit and polkit, a link with the pinned authority; refused: an unpaired key, a wrong code five times, an account outside the front's group, an unknown account, a core without the WSS switch, the front stopped); `wss-accounts` (two accounts behind one front, each link reaching its own account's core); `ssh` (the headless window client over the system `ssh` by key: pairing by itself in the link's own login, a terminal's output, linking again without pairing, a window that may not pair refused, the core detached and surviving the login, no `stdio` process left, simultaneous first starts making one core, the SSH switch off refusing the link, agent forwarding off in the command, a terminal of the core logging in to the SSH target with a key that lives on the jumphost); `x11` (X11 forwarding over the SSH link: an X program started in the person's terminal of the jumphost is listed on a test X server of the client, with untrusted and with trusted forwarding; nothing forwarded when it is off; an X server without the SECURITY extension brings no display for untrusted forwarding and the window is told; the account's core keeps no `DISPLAY`); `ssh-password` (the same by a fake password through the headless window client's own askpass mode, with no core on the client: the first pairing asks the password once, and the password is in no report, file or journal); `sso` (single sign-on over the real SSH link: the window's own core signed in interactively against a test server built from the working tree, the account's core on the jumphost signed in by delegation through a second link of the headless window client, its audit recording the login with the method `delegated`, the server's `device_delegated` record, and no password, code, refresh token or ticket outside the core's own ticket file in any report, file or journal; over WSS: not covered); `no-window` (a stand-in agent on the jumphost keeps working after the window's link broke: a held `rm -rf`, a password question and `tmux_web_ask_user` are refused at once with `no_operator_window`, the next window lists the refused steps and reads the terminal's history, "end all" ends the sessions and the launch while the services stay); `core-killed` (a SIGKILL of the core leaves no program it started); `display` (a display session over the SSH link: a GTK program in it, the view's frames reach the client and a click through `tmux_display_click` lands in the program); `web` (a web session in the jumphost's browser over the SSH link); `web-local` (a web session with `placement: "local"` whose browser runs in a client container with Chromium: the jumphost runs no browser, the snapshot reads the page, a capture of the client's network interface holds only the SSH link, and with the window gone a call is refused with `web_window_detached`); `negative` (an unpaired key refused on the local transport, over `ssh` and through `partnerit-core stdio` run from a shell on the jumphost; `PARTNERIT_CORE_SSH=0` refuses `stdio`; a hello of another version is refused with both versions); `agent` (one paid `claude -p` run with Haiku uses the jumphost core's tools to run `uptime` on the SSH target, and the case asserts on the core's audit records of its tool calls: no Claude Code login may go into a container, so the CLI runs on the workstation with the launch the core prepared, while the core's MCP and hook bridges run unchanged on the jumphost over `ssh`; skipped when `claude` is not installed). The `no-window` and `core-killed` cases use a core built with its `test-driver` feature and a stand-in agent that makes no model call. The programs are built from the working tree and must start in Debian stable |
| `e2e-keystore.sh` | the real key store: `KeyringTokenStore` against gnome-keyring in a private D-Bus session with throwaway directories (the owner's keyring is never reached), and the `storage` error without a Secret Service or without a session bus (the application then keeps the token in memory for the run). Linux only; Windows Credential Manager and macOS Keychain are not exercised yet |

Useful variables: `PARTNERIT_E2E_ONLY="<case>"` runs only the named cases; `PARTNERIT_E2E_CLIS=` runs no agent case;
`PARTNERIT_E2E_FRESH=1` ignores saved agent outputs; `FIXTURE_PG_WAIT=<seconds>` (default 90) is how long the server fixture waits for PostgreSQL to answer a query. `PARTNERIT_E2E_NESTED=1` makes `e2e-window.sh` and `e2e-mode.sh` open their windows on a private Xvnc display (`tests/e2e_nested.sh`) instead of the desktop, so no window appears and no keyboard focus is taken; unset, the windows open on the current desktop. A window on a desktop whose screen is off is not drawn and gets no animation frames, so steps that wait for one fail: the scripts warn when every Hyprland screen is off, and a failed step says when the page got no frame; use `PARTNERIT_E2E_NESTED=1` then. `PARTNERIT_E2E_KEEP_WORK=1` keeps the work directory of `e2e-window.sh` (each case's window log `<case>.err`, its report, and its core's directory with `core.log`, and `core.log.1`, the start before) and prints where it is. Saved outputs in `partnerit-app/tmp/e2e*/` are reused only when
the binaries and the case definition are unchanged (`tests/e2e_cache.sh`). The test driver and the headless window
client (`tests/window-client`, the window side of `crates/link` driven by its command line) are behind a compile-time
feature that release builds do not contain.
</details>

<details>
<summary><b>Checks of the window's interface</b> (no window needed)</summary>

```bash
cd partnerit-app/ui
npm run preview:ui                               # every view in its states with fake data, http://127.0.0.1:5174/preview.html
npm run check:contrast                           # colour pairs of both schemes and of the Omarchy theme fixtures against WCAG 2.2
../../scripts/run-limited.sh npm run screenshots # screenshots, layout lint and keyboard checks of every view
```

The preview takes the state from the address (for example `?view=audit`, `?panel=approvals&holds=2`, `lang=pl`,
`fallback=1` to force the CSS and script fallbacks); the picture at the top of this file is
`?tab=2&panel=approvals`, and the other pictures of the window are `?tab=1&panel=sessions`, `?view=audit`,
`?view=incidents`, `?view=kb&kbsel=shop` and `?desktop=web-agent`. `npm run build` fails when anything of the preview reaches `dist/` or the bundle writes a `style` attribute, which
the window's policy blocks. `npm run screenshots` renders every view in light, dark, 800 × 600, 2560 × 1080, twice the
text size, fallbacks, forced colours and Polish under the window's style policy, looks for clipped or covered controls,
low contrast and policy violations, runs the keyboard checks, and exits 1 on any finding.
</details>

### Server

```bash
cd partnerit-server
npm install
cp .env.example .env                  # development only; in production set the values in the process environment
docker compose up -d db               # development PostgreSQL
npm run migrate                       # brings the schema up to date; the server never migrates by itself
npm run create-admin                  # first administrator: asks for e-mail and password, prints the TOTP key
npm run build                         # Nuxt 4, output in .output/
npm run typecheck && npm run check:i18n && npm run check:contrast
npm run test:e2e                      # PostgreSQL container + production build + login, sync, manager API (needs Docker)
bash tests/e2e-delegation.sh          # single sign-on by delegation on its own server fixture (needs Docker)
NITRO_HOST=127.0.0.1 NITRO_PORT=3000 node .output/server/index.mjs   # GET /api/health reports database and schema
```

Configuration (environment): `DATABASE_URL`, `AUTH_SECRET` (at least 32 random characters; keep it stable, it
encrypts the signing keys), `BASE_URL`, and optionally `TRUST_PROXY`, and `REFRESH_REUSE_SECONDS` (default 60).
The built server does not read `.env`, and refuses to start when the secret is missing or a placeholder or the schema
differs from the build. Behind a reverse proxy set `TRUST_PROXY=true` and make the proxy overwrite `X-Forwarded-For`
with the client address, or the rate limiter sees the proxy's address for every client.

Administrators create users under `/admin/users`; each user gets a one-time invitation link (valid 72 hours) to choose
a password and enrol the authenticator. The desktop application registers once per installation
(`POST /api/auth/device/register`) and then uses the authorization code flow with PKCE; every authorization shows the
login page and needs the password and TOTP code, so a device can only be enrolled by the user typing them. The registration
may also carry `host` and `account`: labels the device (a core) reports about itself, the computer it runs on and the
account it runs as. The route is public, so the server treats them as untrusted text: it refuses over-long values,
control and markup characters and anything that looks like a secret, and the device list (`GET /api/admin/devices`;
`q` also matches the host and the account) and the audit views return them as "reported by the device". Every device
is a PartnerIT core, on a workstation or on a jumphost. The device page shows the host and account each core reported,
under a header that says whose word they are; an audit record names the core that wrote it (host, account, instance)
in the list and on the record's page.

One sign-in signs in every core of a user: a signed-in core asks `POST /api/auth/device/delegate` (bearer access token;
body `client_id` of the target core, `code_challenge`, `code_challenge_method` `S256`, and the window's signature:
`window_key`, `signed_at`, `signature`) for a one-time authorization code
for another core, and that core redeems it at the standard token endpoint (`/api/auth/oauth2/token`, no `redirect_uri`,
`resource=urn:partnerit:api`) with its own PKCE verifier. The answer carries only `{code, expires_in, resource}`; no
token ever goes to the delegating core. The code lives 60 seconds and works for one client only. The target must be a
core that is not revoked, is not the caller and either has no user yet or belongs to the caller's user; every other case
is the same `403 invalid_target`. The delegating core's access token must be at most two minutes old (`401 stale_ticket`:
the core renews it first, which needs its refresh token), and a core may delegate 10 times a minute and 100 times a
day (`429`); the address limit is 10 requests a minute as well. Every delegation is recorded (from, to, user, time of
issue, time of redemption). The device list says `signedInThrough` (`{id, name, redeemedAt}`) for a core that signed in this
way, and `GET /api/manager/delegations` lists the records as `device_delegated` events (filters `device`, `from_device`,
`to_device`, `user`, `state`, `from`, `to`; managers and administrators see all, an operator the delegations of their own
user). The list is separate from the audit records, which are the hash-chained streams the devices upload. Redeeming a delegated code
revokes the target's older refresh tokens, so a core keeps one live refresh family. A core belongs to the first user who
signs in on it for good; revoking the issuing core, the target or the user withdraws the codes that are still open.
`DELEGATION_MAX_TICKET_AGE_SECONDS` (default 120)
changes the age limit; the end-to-end test shortens it.

The window's key makes a ticket read from a core useless for delegating. The window holds an Ed25519 key pair that never
leaves the workstation. At the interactive login it adds its public key (`window_key`, 32 bytes as base64url) to the
authorization request; the server keeps the key with the code, and registers it for the user when the code is exchanged
for tokens, so neither the login page nor the core that exchanges the code can name another key. A delegation must carry
a registered key of the caller's user, a `signed_at` (seconds since the epoch, at most 60 seconds old) and the Ed25519
signature (base64url) over the five lines `partnerit-delegation-v1`, caller device, target device, code challenge and
`signed_at`, joined by `\n`. Every other case is `401` with `signature_required`, `invalid_window_key`,
`unknown_window_key`, `window_key_revoked`, `stale_signature` or `invalid_signature`. `GET /api/admin/users/<id>/window-keys`
lists a user's keys (first login with its core, last use, revocation with the name of who revoked it) and `POST /api/admin/window-keys/<id>/revoke` revokes
one for good; a window whose key was revoked makes a new key and signs in again.

`npm run preview:pages` shows the pages with made-up data without a deployment (on `:38493`; `-- code <account>` prints a sign-in, `-- rebuild` and `-- stop` manage it). `npm run shots`, with the
preview running, screenshots every page and state and checks headings, landmarks, labels, clipped text and target
sizes.

<details>
<summary><b>Pages of the server</b></summary>

The pages are in English or Polish, light or dark by the system's setting, usable with the
keyboard alone; times are in UTC. The language comes from the browser's `Accept-Language` (Polish when its first
language is Polish, English otherwise). A signed-in user chooses their own language in the account panel (the button
with their name at the top right): Automatic (follow the browser), Polski or English, then Save; the open page switches
at once. The choice is kept on the server per user (`PUT /api/me/language`, `GET` reads it) and also written to a plain
`partnerit_lang` cookie, so that the sign-in page follows it too.

| Address | Who | What it shows |
|---|---|---|
| `/login` | everybody | sign-in: e-mail and password, then the authenticator code; names the device that asks |
| `/setup` | everybody | first-login setup from the invitation link: the password, then the authenticator by QR code or by key |
| `/incidents`, `/incidents/<device>/<id>` | all roles | incidents of the secret-leak control; one incident with the history of its states |
| `/incidents/report` | all roles | the incidents of a period as a printable report |
| `/audit`, `/audit/<device>/<number>` | all roles | the uploaded audit records; one record with its place in the device's chain |
| `/audit/chains` | all roles | the state of each device's chain: intact, or broken at which record and why |
| `/audit/delegations` | all roles | the delegated sign-ins: which core signed which other core of the same user in, when the code was issued and when it was used; kept apart from the cores' audit logs and linked from the audit records of a core and from the list of devices |
| `/issues`, `/issues/<device>/<database>/<id>` | all roles | the Beads issues of every database; one issue with its events |
| `/knowledge`, `/knowledge/<system>` | all roles | systems with their hosts, collected and agents' facts, and documents |
| `/knowledge/documents/<document>`, `…/versions/<n>` | all roles | the versions of a generated description (hash and size) and the notes |
| `/knowledge/registry`, `/knowledge/downloads` | all roles | the registry of every station, prefix collisions, who downloaded which description |
| `/flags` | all roles | what the synchronisation intake flagged, by page; an operator sees the flags of their own uploads |
| `/admin/users`, `/admin/users/<id>` | `admin` | accounts, roles, invitations, sessions, bans with their reason; the keys of the PartnerIT application the user signed in with (first sign-in and its core, last use, who revoked it), revoking one |
| `/admin/devices` | `admin`, `manager` | the PartnerIT cores that signed in, with the host and account they reported and, for a core signed in by delegation, the core it was signed in through and when; revoking one |
| `/admin/devices/user/<id>` | `admin`, `manager` | one user's cores and the keys of the PartnerIT application the user signed in with, with who revoked a key; revoking one. A manager opens it from the user's name in the list of devices (the user's account page is the administrator's) |
| `/admin/settings` | `admin`, `manager` | the lifetime of the offline ticket |

An `operator` opens the same views as a manager, limited to what the operator's own devices uploaded. The server checks
the role on every request. Filters, sorting and the page of a list are in the address, so a filtered list can be
bookmarked and shared.
</details>

<details>
<summary><b>Manager API and read models</b></summary>

The pages read only the API under `/api/manager/`. It is built on two things the synchronisation intake keeps: the raw
items (`sync_item`, untouched) and **read models**, tables folded from those items in the same transaction for
filtering, sorting and paging. Every model can be dropped and rebuilt from `sync_item` alone with
`npm run rebuild-models`; `npm run migrate` does the same when the models are missing or built by other rules.

| Stream | Model (tables) | Folding rule |
|---|---|---|
| `incidents` | `incident` | the newest item decides the state (`open`, `confirmed`, `dismissed`) |
| `audit` | `audit_record` | the fields a manager filters by; the chain state per device comes from `sync_stream` and the `chain_break` flags |
| `beads` | `beads_database`, `beads_issue` | events merge the issue's fields; a complete export replaces every issue of the database |
| `kb` | `kb_system`, `kb_host`, `kb_fact`, `kb_agent_fact` (the agents' facts: per host, system and key the latest wins), `kb_note`, `kb_document_version` and others | facts kept in every version; a host is in every system it has a current placement in |
| `registry` | `registry_system`, `registry_host`, `registry_placement`, `registry_fingerprint`, `registry_address`, `registry_reach` (the cores each host record is reached from) | every rule compares (time, item), so the order of uploads does not matter; nothing is merged, collisions are reported |

All routes are `GET`, JSON, version `"v":1`, and need a signed-in user with the second factor; `admin` and `manager`
see everything, an `operator` only their own devices' data. Lists take `page`, `limit` (1 to 200), `sort`, `order`
and their filters, and answer `{v, items, page, limit, total, sort, order}`; a bad or unknown parameter is `400`.
Routes: `incidents` (with `/summary` and one incident), `audit` (with `/chains` and one record), `issues`,
`knowledge/systems`, `knowledge/registry`, `knowledge/downloads`, `knowledge/documents`, and
`settings/ticket-lifetime` (`GET` and `PUT`). The comment at the top of each handler under
`partnerit-server/server/api/manager/` has the full description, and those under `server/api/sync/registry/` the
wire format of the two routes the application uses to look up and download a system.

The application does not upload the text of a generated knowledge document, only its hash and size.
</details>

## Installing from the package repositories

Status: the APT and DNF repositories are published: APT since v0.2.1, DNF (served by GitHub Pages) since v0.2.2, the
first version whose window package `dnf` can resolve.

Once published, one small package per system sets the repository up; after that the system's updater keeps `partnerit`
(the window) and `partnerit-core` (the PartnerIT core alone) current, for x86_64 / amd64 and aarch64 / arm64. The window
recommends the core: `dnf` and `apt` install it with the window by default. For a window whose cores are all on other
computers (a jumphost), leave it out with `--setopt=install_weak_deps=False` (dnf) or `--no-install-recommends` (apt). The
window needs no core package for an SSH link to a jumphost: `ssh` runs the window's own executable in its askpass mode, so
the password, passphrase and host-key questions are answered in the window as with the core installed.

```bash
# Fedora, RHEL, Rocky, Alma (dnf)
sudo dnf install https://partnerit-pl.github.io/partnerit/partnerit-release.rpm
sudo dnf install partnerit            # the window and, recommended, the core; or partnerit-core alone
sudo dnf upgrade                      # later: new versions arrive with the other updates

# Debian, Ubuntu, Raspberry Pi OS (apt)
curl -fsSLO https://partnerit-pl.github.io/partnerit/partnerit-release.deb
sudo apt install ./partnerit-release.deb
sudo apt install partnerit            # the window and, recommended, the core; or partnerit-core alone
sudo apt upgrade
```

Both repositories are signed with one project key (`packaging/partnerit.gpg.asc`, installed by the release package):
`dnf` checks the signature of every package and of the repository metadata (`gpgcheck=1`, `repo_gpgcheck=1`), `apt` checks
the signed `InRelease` file and the hashes it lists. The first `dnf` command asks you to confirm the key.

The key's fingerprint is `BE95 BD2F E561 FCF3 B985  80D3 5E04 87A3 C99A 2DA3` (RSA 4096, valid until 2029-12-10).
Compare it with the one `dnf` shows, or with `gpg --show-keys packaging/partnerit.gpg.asc`.

How it is hosted (everything on GitHub, nothing to run):

- **DNF**: the metadata is on GitHub Pages (`https://partnerit-pl.github.io/partnerit/rpm/<arch>/`, the branch `gh-pages`);
  every package entry points at the file on its GitHub release, which `dnf` follows.
- **APT**: a flat repository whose index is the set of assets of one rolling GitHub release (`apt`) and whose packages are
  the assets of the version releases (`https://github.com/PartnerIT-pl/partnerit/releases/download/`, suite `apt/`). The index
  cannot be on Pages: `apt` resolves a package path against the index's own host and cannot leave it.
- The release workflow signs the rpm files before they are uploaded and, once every build is done, runs
  `.github/workflows/repos.yml` in the same run, which adds the version to both repositories (for `scripts/release.sh
  --publish` and for a tag pushed by hand alike; with `--publish --local` the script starts it after its own uploads). `scripts/repos.sh` does the work inside a Debian container (`scripts/repos/Dockerfile`), so only Docker
  is needed. Pre-releases (`v0.2.0-rc.1`) are not added.
- `scripts/e2e-repos.sh` proves it with real `dnf` (Fedora, Rocky) and `apt` (Debian) in containers and a throwaway key:
  install, upgrade to a newer version, refusal of a tampered index, packages fetched from the real v0.1.1 GitHub assets.
  Run it with `scripts/run-limited.sh bash scripts/e2e-repos.sh`.

**One-time setup by the owner** (the scripts and the workflows fail with a message that names what is missing). Steps 1-3
are done (2026-12-11); steps 4 and 5 follow with the first release made with the key:

1. Generate the signing key on a trusted machine (RSA 4096 works with every `dnf` and `apt` in use; a validity of 3 years
   needs a reminder to extend it, `gpg --edit-key <fingerprint> expire`):
   `gpg --quick-generate-key "PartnerIT Packages <address>" rsa4096 sign 3y`, then set a passphrase.
2. Commit the public key: `gpg --armor --export <fingerprint> > packaging/partnerit.gpg.asc`.
3. Store the private key and its passphrase as repository secrets (the variables are `PARTNERIT_GPG_PRIVATE_KEY` and
   `PARTNERIT_GPG_PASSPHRASE`): `gpg --armor --export-secret-keys <fingerprint> | gh secret set PARTNERIT_GPG_PRIVATE_KEY`
   and `gh secret set PARTNERIT_GPG_PASSPHRASE`. Keep an offline copy of the private key. To publish from a workstation, export the
   same two variables in the shell that runs `scripts/release.sh --publish`.
4. Publish the first release made with the key (`scripts/release.sh v0.2.0 --publish`): the workflow `Repositories`
   creates the branch `gh-pages` and the release `apt`. (The rpm files of v0.1.1 are unsigned and cannot be added.)
5. Then, in the repository settings, Pages: source "Deploy from a branch", branch `gh-pages`, folder `/ (root)`. The
   `partnerit-release` packages and the DNF index answer from the Pages address after its first build.

## Installing on Arch Linux

Status: the pacman repository is published since v0.2.1, for x86_64 and aarch64. The AUR packages are **in progress**:
their files are made and tested with `makepkg`, but they are not on the AUR until the owner's step below.

Two ways, for x86_64 and for aarch64 (Arch Linux ARM):

```bash
# 1. PartnerIT's own pacman repository (signed; pacman checks the database and every package)
curl -fsSL https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/packaging/partnerit.gpg.asc | sudo pacman-key --add -
sudo pacman-key --finger BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3   # compare with the fingerprint in the section above
sudo pacman-key --lsign-key BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3
printf '\n[partnerit]\nSigLevel = Required\nServer = https://github.com/PartnerIT-pl/partnerit/releases/download/arch-$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu partnerit partnerit-core   # the window and the core; partnerit alone for cores on other computers

# 2. The AUR (built on your machine from the release files): partnerit-bin and partnerit-core-bin
yay -S partnerit-bin partnerit-core-bin   # or any other AUR helper
```

`partnerit` installs `/usr/bin/partnerit-app`, the desktop entry (`Name=PartnerIT`, window class `partnerit-app`, the
class a Hyprland rule matches) and the icons. `partnerit-core` is an optional dependency of it (pacman installs it only when you name it): it
installs `/usr/bin/partnerit-core` and `bd` and enables no service (`tigervnc` for display
sessions and `polkit` for the front listener are its optional dependencies). The `-bin` AUR packages provide and conflict with the
repository packages of the same name, so use one source.

How it is hosted: the packages repackage the release's `.deb` files (nothing is compiled), `scripts/arch.sh` does it in an
`archlinux` container (`packaging/arch/*/PKGBUILD`), signs each package and builds the database with `repo-add --sign`.
`pacman` reads the database, the packages and their signatures from one directory and the database holds file names only, so
the repository is a flat set of GitHub release assets: one rolling release per architecture (`arch-x86_64`, `arch-aarch64`,
one database holds one version of a package name) that keeps only the current packages; the workflow
`.github/workflows/repos.yml` adds the version after every release and deletes what it supersedes. The packages are
also assets of the version release (`pacman -U` takes them). The official `archlinux` image has no arm64 build, so the
aarch64 packages are repackaged on the x86_64 runner with `CARCH=aarch64` (the workflow job `arch-aarch64`): the content is
a prebuilt arm64 binary, so nothing needs to run for the target. The key is the project key of the section above; a
`partnerit-keyring` package is not made (the three commands above are the setup; a rotated key needs the same three again).
`scripts/e2e-arch.sh` proves it with real `pacman` (archlinux container, `SigLevel = Required`, files served through
redirects like GitHub's): install, upgrade, refusal of a tampered database or package, and builds the AUR package from the real
v0.1.1 asset. Run it with `scripts/run-limited.sh bash scripts/e2e-arch.sh`.

**AUR publishing is the owner's step** (it needs an AUR account; `scripts/aur.sh` only prepares the files):

1. Once: create an account on https://aur.archlinux.org, add an SSH public key to it, and register the two packages by
   pushing to them: `git clone ssh://aur@aur.archlinux.org/partnerit-bin.git` (it creates an empty package) and the same for
   `partnerit-core-bin`.
2. After each release: `scripts/aur.sh prepare v0.2.0 --out /tmp/aur` (downloads the release's `.deb` files, writes the
   `PKGBUILD` with the version and the sha256 sums and the `.SRCINFO`), copy `PKGBUILD` and `.SRCINFO` of each directory into
   its clone, then `git add PKGBUILD .SRCINFO && git commit -m "v0.2.0" && git push` there. Check a build first with
   `makepkg -s` in the directory.

## Installing on Windows

Status: tested on a clean Windows 11 on 2026-12-14 (installing with and without the core, starting the window, uninstalling,
the core `.zip`); the Polish installer texts are not yet checked. Releases up to v0.2.2 carry only the core as a `.zip`. Windows on x86_64 only (the pinned `bd` has no
Windows on ARM build).

The window is one installer, `PartnerIT_<version>_x64-setup.exe` (NSIS, English or Polish by the system language), made for the
account that runs it (no administrator's rights): the folder is `%LOCALAPPDATA%\Programs\PartnerIT`. It needs WebView2, which
the installer downloads when Windows lacks it. The installer's components page has one optional component, **PartnerIT core**
(**Rdzeń PartnerIT** in Polish), ticked by default, the Windows counterpart of the Linux packages that only recommend the core (a window's
cores can be on other computers, for example a jumphost):

| Folder | Files | Installed |
|---|---|---|
| `%LOCALAPPDATA%\Programs\PartnerIT` | `partnerit-app.exe`, `uninstall.exe` | always |
| the same folder | `partnerit-core.exe` | with the core component |
| `...\PartnerIT\sidecars\bin\x86_64-pc-windows-msvc` | `bd.exe` (the pinned `bd`) | with the core component |

Untick the component when the window only connects to cores on other computers: the window still starts, finds no local
core and opens the core wizard. The window looks for the core beside its own executable first, so the files above need no
registration. The uninstaller (Settings, Apps, or `uninstall.exe`) removes all the files in the table; it does not remove the core's
data (its audit log and settings), which are outside the install folder, and it removes the installer's registry key
`HKCU\Software\PartnerIT`. A silent installation (`/S`) installs the core too; `/NOCORE` leaves it out, in a silent or an interactive
installation (`PartnerIT_<version>_x64-setup.exe /S /NOCORE`); `/D=<folder>` sets the folder. The installer has no `.msi`: Tauri's WiX installer has no feature selection page, so an optional core there
needs its own dialog sequence, which could not be tried before a Windows run.

For a Windows jumphost, or a computer that only needs the core, use `partnerit-core-<version>-x86_64-pc-windows-msvc.zip`
from the release: it holds one folder with the same tree (`partnerit-core.exe`, `sidecars\bin\x86_64-pc-windows-msvc\bd.exe`,
`LICENSE`). Extract its contents into `%LOCALAPPDATA%\Programs\PartnerIT`, where a window linking the core over RDP looks for it.
Launching an agent on a Windows core is not implemented yet.

## Releases

`scripts/release.sh <version>` makes a release; versions are `vMAJOR.MINOR.PATCH`. Every build of a release runs in the GitHub
Actions workflow `.github/workflows/release.yml`: the window and the core of each system (Linux x86_64 and arm64, the Arch
packages, Windows) and the server's container image. With `--publish` the maintainer's workstation builds nothing: the script
checks (clean tree, the commit is on `origin/main`, the version is greater than the last tag), tags, creates the GitHub
release, starts the workflow for every requested system and the image, waits for it and reports each system, and writes the
notes. The workflow run also adds the version to the package repositories, so a workstation that goes off after the start
does not leave them behind. Without `--publish` it is a development build: the host's system and the image are built on
this machine, and the other systems by the workflow (its files are downloaded as run artifacts, nothing is published).

```bash
scripts/release.sh v0.1.0 --dry-run                     # print the plan, run nothing
scripts/release.sh v0.1.0 --only app --os linux         # the window's .deb, .rpm and .AppImage
scripts/release.sh v0.1.0 --only server                 # the server's container image
scripts/release.sh v0.1.0 --publish                     # tag, release, and every build by the workflow
scripts/release.sh v0.1.0 --publish --local             # as above, but this machine's system is built here
```

| Option | Meaning |
|---|---|
| `--only app,core,server` | what to build; default all three |
| `--os linux,linux-arm64,windows,macos` | for which systems; default all four. `linux` is x86_64, `linux-arm64` is aarch64 (Raspberry Pi 4/5). v0.2.0 is published for `linux`, `linux-arm64` and `windows` only (`windows` is the core alone up to v0.2.2, then the window's installer and the core); macOS builds are not published yet because they are untested |
| `--publish` | tag, GitHub release, the build of every requested system and of the image by the workflow (files, `SHA256SUMS-<system>`, the image on GHCR), and the DNF and APT repositories (see [Installing from the package repositories](#installing-from-the-package-repositories)) |
| `--local` | build the host's system here (the files are signed here and uploaded with the release when combined with `--publish`; `SHA256SUMS` covers them); without `--publish` this is already the default |
| `--dry-run` | print what would be done |

Linux also gets Arch Linux packages (`partnerit-<version>-1-x86_64.pkg.tar.zst`, `partnerit-core-...`, and the aarch64 ones, each with a
`.sig`), repackaged from the `.deb` files by `scripts/arch.sh` (see [Installing on Arch Linux](#installing-on-arch-linux)); the `.deb` and
`.rpm` of the window carry the desktop entry `packaging/desktop/partnerit.desktop.template` (the release overlay passes it to Tauri).
Files go to `dist/release/<version>/`. The window's installers carry only the window: Linux gives `.deb`, `.rpm` and
`.AppImage`, macOS a `.dmg` (not published yet). The PartnerIT core is its own package, which the window recommends and does not require,
because the window's cores can be on other computers (the window's `.deb` recommends `partnerit-core` of the same version,
its `.rpm` `partnerit-core` with no version, because Tauri's rpm bundler cannot state one; a window refuses a core of
another version, `version_mismatch`): on Linux
`partnerit-core_<version>_amd64.deb` and `partnerit-core-<version>-1.x86_64.rpm` (and `_arm64.deb` and `-1.aarch64.rpm`
for the Raspberry Pi), built with `cargo-deb` and `cargo-generate-rpm` (`cargo install cargo-deb cargo-generate-rpm
--locked`; the metadata is in `partnerit-core/Cargo.toml`). It installs `/usr/bin/partnerit-core` (one program: `ssh`'s password questions and the agents' MCP and hook bridges are its askpass mode and its
`mcp-bridge` and `hook-bridge` subcommands, so there are no helper files), the pinned `bd` in
`/usr/lib/partnerit-core/sidecars/bin/<target>/`, `/etc/partnerit-core/core.toml` (SSH on, WSS off; kept when you edit
it) and the jumphost notes (`/usr/share/doc/partnerit-core/jumphost.md`: lingering for operator accounts, the front
listener), and the front listener's units, which stay disabled: installing the package enables and starts no service.
On macOS (not published yet; untested) the core is an archive laid out as a tree (`usr/local/bin`, `usr/local/lib/partnerit-core`, `etc`): extract it
below `/` (`sudo tar -xzf partnerit-core-<version>-<target>.tar.gz -C / --strip-components=1`). Build the window and the
core together (`--only app,core`); a window built alone depends on a package that is not in the release.
**Raspberry Pi (Linux aarch64)**: `--os linux-arm64` builds the window (`.deb`, `.rpm`, `.AppImage`) and the core (`.deb`,
`.rpm`) for 64-bit Raspberry Pi OS or Ubuntu on a Pi 4 or 5. The build runs natively in the workflow on GitHub's arm64
runner `ubuntu-22.04-arm` (an AppImage cannot be cross-compiled), with the `bd` for aarch64 from `sidecars/manifest.json`.
Status: in progress until the first workflow run and a test of the `.deb` on a real Pi or an arm64 machine are done.
32-bit Raspberry Pi OS (armv7) is not built: the pinned `bd` has no armv7 build and the window needs WebKitGTK 4.1, which
32-bit systems do not carry reliably. The Linux x86_64 build runs on `ubuntu-22.04`, the same old Ubuntu as the arm64 one, so the
`.deb`, `.rpm` and `.AppImage` need glibc 2.35 or newer (a build on Ubuntu 24.04 would need 2.39). The commit must be on
`origin/main` for the workflow to build it. The Tauri CLI (`cargo install tauri-cli
--version '^2' --locked`) is needed for the window only when you build it here (`--local` or a build without `--publish`). The Windows job of the workflow (Git Bash, MSVC toolchain, `windows-latest`) builds the window as one NSIS installer with the optional core component (see [Installing on Windows](#installing-on-windows); the template is `packaging/windows/installer.nsi`, a copy of the bundler's own with the component added, so the Tauri CLI is pinned to 2.13.0 in the workflow and the template changes together with it) and the core as `partnerit-core-<version>-x86_64-pc-windows-msvc.zip` (the program, its helpers and `bd`). The installer was tested on a clean Windows 11 on 2026-12-14.
macOS installers (not published yet) are not signed. `--publish` refuses to run when the working tree is dirty, the commit is not on
`origin/main` or the version is not greater than the last tag.
**Signed packages and repositories**: the workflow signs the `.rpm` files and the Arch packages it builds, on every Linux
system, with the project's GPG key (the repository secrets `PARTNERIT_GPG_PRIVATE_KEY` and `PARTNERIT_GPG_PASSPHRASE`) before
they are uploaded, so their checksums in `SHA256SUMS-<system>` are final. With `--publish --local` the script signs the ones it built
here the same way (the same names in its environment). When the release is complete, `.github/workflows/repos.yml` adds the
version to the DNF and APT repositories: as the job `repositories` of the release run, or, with `--local`, started and
watched by the script. Without the key in the environment, files built here stay
unsigned and the result table reports `repositories` as a known blocker (exit code 4); without the secrets the workflow
publishes unsigned files with a warning and `repos.yml` refuses them. Pre-releases (`v0.2.0-rc.1`) do not enter the repositories.
`scripts/repos.sh` (`sign-rpms`, `update`, `check-key`) can be run by hand; it needs Docker and nothing else.

**The server image** is built and pushed by the workflow with its own `GITHUB_TOKEN`: `linux/amd64` and `linux/arm64`, each on a native
runner, joined into one manifest `ghcr.io/partnerit-pl/partnerit-server:<version>`; `:latest` moves only for a version without a
pre-release part. A workflow run with `publish` off builds the image without pushing it. It is `ghcr.io/partnerit-pl/partnerit-server:<version>` (Node on Debian, runs as the unprivileged
`node` user, answers `/api/health` for its health check). `partnerit-server/docker-compose.release.yml` (attached to a release as
`partnerit-server-compose-<version>.yml`, with the image tag pinned to that version) runs it with PostgreSQL and
carries its whole configuration: the `x-partnerit-environment` block lists every variable the server reads, with
comments and defaults. Edit the three values marked `CHANGE THIS` (`POSTGRES_PASSWORD`, `AUTH_SECRET`, `BASE_URL`;
`docker compose` refuses to start with a clear message until they are set), run
`docker compose -f partnerit-server-compose-<version>.yml up -d` (the schema is migrated before every start) and create
the first administrator with `docker compose -f partnerit-server-compose-<version>.yml run --rm server node
scripts/create-admin.mjs`. A `.env` file next to the compose file is optional: a variable set there or in the shell
overrides the value in the file. `partnerit-server/.env.example` is for development.

## Tips & Tricks

- A core on a computer whose logind kills a login's processes at logout (`KillUserProcesses=yes`) ends with the login
  that started it. `loginctl enable-linger <account>` (run by an administrator) lets it outlive the logout; the window
  is told by `outlives_logout`. `partnerit-core stop` ends the account's core and every program it started.

- The search path of a core (and of its terminals and agent CLIs) is the `PATH` your login shell sets, as an SSH
  session of the account gets it: at its start the core runs the shell from the account database as a non-interactive
  login shell (`-l -c`, a clean environment, 5 s limit) and reads `PATH` only; what a profile prints is ignored, and no
  other variable is taken. An agent CLI installed with nvm or into a per-user npm prefix is found when the login
  profile (`~/.profile`, `~/.bash_profile`, `~/.zprofile`) puts it on `PATH`; a line that only an interactive shell reads
  (`~/.bashrc` behind its interactive guard) does not count. When the shell fails or hangs, the core uses
  `~/.local/bin` (when it exists), `/usr/local/bin`, `/usr/bin` and `/bin` and logs the reason. The `path` setting
  (`--path`, `PARTNERIT_CORE_PATH`, `path = "..."` in `core.toml`; the system file's `lock = true` binds it) replaces the
  shell's `PATH`. Log each CLI in once on that computer under the core's account (`claude auth login`, `copilot login`).
- On a shared jumphost every operator has a core of their own, under their own account: `partnerit-core config show`
  and `partnerit-core windows list` show that account's core only. Take a core over from a second window by linking it
  there; the first window says another window has it and does not link again by itself.
- A core with no window attached keeps its agents working but refuses what needs you (passwords, host keys,
  approvals) with `no_operator_window`. Reconnect, read the refused steps in the band over the workspace, and answer what
  they need. To stop everything, use "End all and stop…" on the core's row in Settings → PartnerIT cores.
- A link that fails over SSH says why (host key, login, `partnerit-core` missing from the path of non-interactive
  logins, SSH switched off on the core). Test it from a shell: `ssh -T <destination> partnerit-core --version`.
- Keep the front listener's port 7443 behind the VPN. Check what the front serves with `systemctl status
  partnerit-core-front.service` and `partnerit-core config show`.
- Run builds, tests and benchmarks through `scripts/run-limited.sh` (memory cap 4 GiB by default, `-m 6G` for a
  release build of the window): a runaway process is killed alone, with exit code 137, instead of taking the whole
  terminal session down.
- Heavy builds (the window, the Nuxt server) run one after another: `scripts/run-limited.sh --heavy <command>` waits
  for a lock shared by every checkout and worktree; a cap above the default implies it. A heavy command that runs the
  wrapper again with `--heavy` (for example `scripts/run-limited.sh --heavy bash partnerit-server/tests/e2e.sh`) does
  not wait for its own outer run.
- Force the interface language for one run: send `Accept-Language: pl` (or set the browser's language) for the server's
  pages, `LC_ALL=pl_PL.UTF-8 LANGUAGE= ./partnerit-app` for the window. Text for agents, audit records and logs stay in
  English.
- The bundled `bd` (1.3.4) and a `bd` you installed yourself may have different database schemas: do not open the
  application's Beads databases with another version.
- When an agent says it cannot tell which host a session is (`host_ambiguous`, `host_not_identified`), tell it the host
  (its name or short id from the Systems view): it then records the facts with `host`. A web panel that shows many hosts,
  such as a monitoring page, works the same way.
- The window's lockup is drawn inline by `BrandLockup.vue` (in `partnerit-app/ui/src/components/ui/` and
  `partnerit-server/app/components/`), which copies the paths of `branding/partnerit-lockup-light.svg`.

## Licence

PartnerIT is free software under the GNU Affero General Public License, version 3 (AGPL-3.0): see
[`LICENSE`](LICENSE). The source is at https://github.com/PartnerIT-pl/partnerit. Third-party components (for example
the bundled `bd`) keep their own licences. Every first-party Cargo and npm manifest declares `AGPL-3.0-only`.
