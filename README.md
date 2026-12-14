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
../scripts/run-limited.sh cargo build -p partnerit-askpass -p partnerit-mcp-bridge -p partnerit-hook-bridge
target/debug/partnerit-app   # "Multi-user (server)", http://127.0.0.1:38493
```

You need Linux with Rust, Node.js and Docker, and the `webkit2gtk-4.1`, `gtk3` and `libsoup3` libraries. The first
command starts a server with made-up data on `127.0.0.1:38493` and keeps running; run the rest in a second terminal,
from the repository root. The second command prints the e-mail, the made-up password and the current code of a
preview account. In the window choose "Multi-user (server)" and the address `http://127.0.0.1:38493`.

## Status

PartnerIT is in pre-release: v0.2.0 is published on GitHub Releases (Linux packages for x86_64 and arm64, the PartnerIT
core for Windows as a `.zip`, and the server's container image), and it can be built from source. On Linux, SSH work, approvals, secret redaction and the
audit log work in the window, with the server or without it. Remote desktops (RDP, VNC) and the built-in browser are
in progress: built and tested against local test containers, never run against a real Windows or macOS server or a
real web panel. The release's Windows file is the core alone: there is no Windows build of the window to install yet. The PartnerIT core runs on Windows (tested on a
Windows 11 virtual machine): it starts on demand, listens on a named pipe only the account can open, runs its terminals
on ConPTY, and its SSH password prompt works over a named pipe too. The agents' connection to the core is built on
named pipes there as well, but launching an agent on Windows is not implemented yet and is refused with that reason. The window built on Windows links its local core or starts it, and the core's SSH
sessions work: on the test machine the core connected to an SSH server, ran a command and the audit log recorded it.
A window on another computer can link a core on Windows over RDP, with nothing installed there beyond the core (in
progress: the window's link code is tested against the Windows 11 virtual machine; the page's form that registers an
RDP core is checked in the page's preview only). Packaging the window for Windows is in progress. macOS builds are not published yet: the window and the core have not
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
| Several cores | the window's list of cores: the local core, found at every start, and remote cores registered over WSS (pairing with a typed code, the core's authority pinned) SSH (the system `ssh`, pairing by itself over the login) or RDP (a core on a Windows computer, linked over a channel of an RDP connection to the account's session, pairing by itself inside that connection); removing a core revokes the window's key on it | in progress: the list, pairing, linking over WSS and over SSH, several cores linked at once with every command, terminal, view, question and event routed by its core, the work-mode rule and the revocation work and are tested; the registration (with linking a core at every start), the list in the settings with each core's link, start and login, the menu of cores in the status bar, the core's name on tabs, questions, holds and the lists of the core in use, a tab of a core that is not in use showing that core's own agent and session state (an agent's guard, warnings and end, the person's control of a desktop), and the dialog for `ssh`'s questions while a core links over SSH are built and checked in the page's preview, not yet in a window test with two linked cores; the forwarding of an SSH core (X11 off, untrusted or trusted, and the SSH agent) is chosen in the registration and changed from the core's row ("Forwarding…", applied at the next link, with "Link again now"); the local core is named "This computer" everywhere; "End all and stop…" on the row of a core the window is linked to asks first (what ends: agents, terminals and SSH sessions, RDP, VNC and web sessions, display sessions, and the held commands, which are refused), then has the core end everything and stop (the core's command `core_end_all_and_stop`, refused unless this window is the core's current one); a core that stops tells every window (`closing`, reason `core_stopping`), and the window shows it as stopped, on its row and on the screen of a failed link, and links it again only on "Try again"; a switch on a registered core's row sets whether the window links it at every start (`core_set_connect_at_start`, applied from the window's next start); a core on a Windows computer is registered from the page's form "On a Windows computer, over RDP" (computer, Windows account, port), which says before it is sent that linking takes over the account's Windows session, and the computer's certificate and the account's password are asked in the window's RDP question dialog; the RDP link is tested against a Windows 11 virtual machine; the stop, the switch and the RDP form are checked in the page's preview, not yet in a window test, and the window gives no signal of its own before an RDP link takes the session from a person signed in at the computer: Windows 11 takes the account's console session over silently and tells the RDP client nothing (checked on the test virtual machine), so the form's notice is static; the RDP questions of a core's own RDP tools and of the window's logon for that core are shown together in one list |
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
(password, code, host key) go to the window's password dialog through `partnerit-askpass`. One conversation holds a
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
conversations, allowed commands only and secrets refused. The window uploads the journals to the server, which shows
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
`%ProgramFiles%\PartnerIT\partnerit-core.exe` on Windows), then on `PATH`, and when it finds none it says to install the `partnerit-core` package of the window's version) and puts it on
its list of cores. Remote cores are registered in the window: over WSS with the
jumphost, the core's account and the one-time code that `partnerit-core pair` prints there (the window pins the core's
certificate authority from that pairing; after `untrusted_certificate` register the same core again to pair anew), or
over SSH with the destination and `ssh_config` options (the window runs the system `ssh -T <destination>
partnerit-core stdio`; `partnerit-core` must be on the path of the account's non-interactive logins on the jumphost, and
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

The package installs `/usr/bin/partnerit-core`, its helpers, `bd`, `/etc/partnerit-core/core.toml` (SSH links on, WSS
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
the path of the account's non-interactive logins; the window runs `ssh -T <destination> partnerit-core stdio`, which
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

```
partnerit-app  (Tauri 2: Rust + Vue 3)
├── window: the interface of the cores it links: terminals (xterm.js), RDP/VNC/web view, sessions panel, approval panel,
│   incidents, systems; it runs no session, agent or service itself and reaches everything over the link. It holds
│   the window key, the list of cores, the login view's proxy, the RDP client of an RDP link and the browser of a local web session
├── Rust libraries of the workspace, linked into `partnerit-core`: identity and leases · terminal protocol · command patterns
│   and classification · gate · audit · SSH / RDP (IronRDP) / VNC / web · MCP server · knowledge base · Beads · secrets ·
│   synchronisation · agent launches
└── the window carries no core: the local core is the installed `partnerit-core` package (same version)

partnerit-core package  (/usr/bin/partnerit-core and the programs it starts beside itself, installed as one package)
├── helper programs: mcp-bridge · askpass · hook-bridge
├── `bd` (Beads, pinned by version and checksum, in /usr/lib/partnerit-core/sidecars/bin/<target>/)
├── the system configuration /etc/partnerit-core/core.toml (SSH on, WSS off) and the jumphost notes
└── the front listener's units, installed disabled: the package enables and starts no service

partnerit-core  (Rust, one program: `partnerit-core serve`, one per account, started on demand)
├── pseudo-terminals · screen models (in the same process, over an in-process stream)
├── the services of partnerit-app/crates/services
└── the link to a window: one private Unix socket (a named pipe on Windows), window keys paired into authorized_windows

partnerit-server  (Nuxt 4 + Drizzle + PostgreSQL)
└── OAuth 2.0 authorization server · users and roles · synchronisation intake · manager views
```

An agent is an ordinary CLI in one of the application's terminals; it sees the application's tools the same way it
sees its built-in ones. The pseudo-terminals are the project's own (the library `partnerit-app/crates/pty`, terminal
protocol in [`partnerit-core/PROTOCOL.md`](partnerit-core/PROTOCOL.md)). The services reach them in their own process
over an in-process stream, and every program of the terminals ends when that process ends.

`partnerit-core serve` ([`partnerit-core/`](partnerit-core/README.md)) is the one program that does the work: the
pseudo-terminals, the services and the link to a window
([`partnerit-app/crates/link/PROTOCOL.md`](partnerit-app/crates/link/PROTOCOL.md)) in one process. The link listens on
a private socket and accepts only a window that proves it holds a key listed in `authorized_windows` in the core's data
directory; over it the window calls every command of the services by name, follows their events, attaches to terminals,
opens desktop views and answers their questions. Every audit record of a core names it in `data.context.core`
(instance, host, account).

No core runs until something needs it, and one core runs per account. The core holds a lock under the account's home
(`~/.local/state/partnerit-core/core.lock`) that names its socket; whoever needs the core reads the socket from it or
starts the core detached, so it outlives whoever started it. `partnerit-core start` does that from a shell and prints the
core's pid and socket; `partnerit-core stop` stops it. The socket is in `/run/user/<uid>/partnerit-core/` when that
directory exists, else under `~/.local/state/partnerit-core/`, and the data in `~/.local/share/partnerit-core/` (or the directory the `data` setting names); tests
and development builds give `--state-dir` and `--data-dir` instead. The core's settings (the SSH and WSS switches, the server, the data
directory, the search path `path` and others) come from the command line, `PARTNERIT_CORE_*` variables (read only by a `serve` started by hand), and the
files `~/.config/partnerit-core/core.toml` and `/etc/partnerit-core/core.toml`, whose `lock = true` makes a system setting binding; a
core started on demand reads the files alone, and `partnerit-core config show` prints each value with its source. WSS is never on by
default. Every program the core starts ends with the core,
also when the core is killed (the terminals' hangup, `PR_SET_PDEATHSIG` on each program, and a sweep of what is left at
the next start). The welcome tells the window whether the core outlives the account's logout (`outlives_logout`).

On Windows the lock is `%LOCALAPPDATA%\PartnerIT\core\core.lock`. It names the core's named pipe, which gets a new
name with 128 random bits at every start and opens only to the account and only on that computer; a window and the
helper programs also check that the pipe's server runs as the account. The runtime files are in
`%LOCALAPPDATA%\PartnerIT\core\runtime`, the data in `%LOCALAPPDATA%\PartnerIT\core` (or the directory the `data`
setting names), and the configuration files are `%APPDATA%\PartnerIT\core\core.toml` and
`%ProgramData%\PartnerIT\core\core.toml`. A core started on demand has no window and its log goes to `core.log` next
to the lock. `partnerit-core stop` sets the core's stop event; a job object ends every program the core started when
the core ends in any way, also when it is killed. A core on Windows has no SSH transport (no `partnerit-core stdio`):
a window on the same computer links it over its pipe, and a window on another computer over RDP or over WSS through
the Windows front listener (see below).

**The RDP link** (work package 9.12b). The window logs on to the Windows account's session with its own RDP client
(NLA; the server certificate and the password are asked in the window's RDP question dialog, under the core's name, and
the password goes only into the RDP client). The connection shows no picture and registers a dynamic virtual channel,
`PartnerIT::Link`; the account's core opens that channel in its own session whenever an RDP client is connected and
serves the link over it, with the transport `rdp` known to the core itself. When no core runs in the session, or the
core does not know the window's key yet, the window starts the RDP tools' PowerShell worker in the same connection
(Win+R, on the connection's redirected drive) and has it run `partnerit-core pair --for <window key>` (the first link:
the core is started when needed and gives its pairing code, so the window pairs inside the connection and the person
types no code) or `partnerit-core start` (after a break). The worker looks for `partnerit-core.exe` in
`%LOCALAPPDATA%\Programs\PartnerIT\`, then `%ProgramFiles%\PartnerIT\`, then on `PATH`. When the link ends the window
disconnects the RDP connection: the Windows session stays, disconnected and not logged off, the core and its agents
keep running, and the next RDP link resumes the window session. Every RDP connection needs the password again (the
server requires NLA). Nothing is installed for the whole computer and nothing needs elevation. When another Windows
account is signed in at the computer, Windows holds the logon with a dialog of its own and tells the RDP client so; the
connection shows no picture, so the window names that reason when it stops waiting ("Another account is signed in on
the Windows computer", with Windows' dialog in the technical details), and stops at once when that account refuses to
let its session go. This is untested against a real second account: the test virtual machine has one account. Status: in progress; the
page's form that registers an RDP core says, before it is sent, that linking takes over the account's Windows session. The
notice is static: Windows tells the RDP client nothing when it moves a signed-in console session to the new connection
(checked on the test virtual machine), so the window cannot warn at that moment. The form is checked in the page's
preview, not yet in a window run against a Windows core.

WSS links reach a jumphost's cores through one port, the *front listener* (`partnerit-core front`, the system service
`partnerit-core-front.service`), which the core's Linux package installs disabled; it is the only service of PartnerIT.
It listens on `[::]:7443`, reads each TLS ClientHello without consuming a byte of it, takes the account from the server
name `<account>.<jumphost>` (the window sets that name itself, so no DNS entry is needed), and hands the untouched
connection to that account's core over a Unix socket (`/run/partnerit-core-front/handoff.sock`, the descriptor passed
with `SCM_RIGHTS`). It runs as its own user `partnerit-front`, sees no plaintext and holds no key: the account's core
terminates TLS and checks the window key. It serves only the accounts of the group named in the system file (root
never); an unknown account and one outside the group get the same `unrecognized_name` alert. It limits connections per
source and per account, and closes hellos that are slow (5 s) or malformed. Every account core links itself to the
front's socket when that exists; when none of the account is linked, the front starts the template unit
`partnerit-core@<account>.service`, which the package's polkit rule lets its user start and nothing else, and holds the
connection up to 30 s until that core links. To switch WSS on, an administrator sets the group and the cores' switch
and enables the service:

```toml
# /etc/partnerit-core/core.toml (owned by root, not writable by others)
wss = true
[front]
group = "partnerit"     # the accounts the front serves; listen = "[::]:7443" is the default
```

```sh
sudo systemctl enable --now partnerit-core-front.service
```

The account's core terminates TLS itself. Its certificate comes from its own certificate authority, made at the first
start of a core whose WSS switch is set (`~/.local/share/partnerit-core/wss/`, the key readable by the account alone),
which issues a certificate for whatever server name the window asks for. A company certificate may replace it:
`tls_cert` names the chain file (PEM, the core's certificate first, the authority windows pin last) and `tls_key` its
key. Inside TLS the link runs over a WebSocket, and the window key's signature covers the TLS exporter value of that
connection, so a signature or a pairing made through a man in the middle fails. A window pairs over WSS with the code
that `partnerit-core pair` prints on the jumphost (run by the person, or by an administrator with
`sudo -u <account> partnerit-core pair`), typed into the window; the window pins the core's authority from that pairing
and afterwards trusts no other certificate for that core. Behind a TLS-terminating proxy set `behind_proxy = true`: the
exporter binding is then dropped, which is weaker (a signature is bound to the core's challenge alone, and the proxy
sees the link). A core whose switch is off closes a handed connection before TLS.

Keep the port behind the VPN: the front and the TLS code are reachable before authentication. Status: in progress. The
front, its limits, the hand-off, the start of an account's core and the core's side of a WSS link work and are tested
with `cargo test`; the window's WSS client (pinned authority, pairing with a typed code) exists in the window side of
`crates/link`. Together they are tested end to end on a systemd jumphost container (`tests/e2e-jumphost.sh`, cases `wss`
and `wss-accounts`): the package's units and polkit rule, the front starting an account's core, pairing, linking with
the pinned authority, the refusals, and two accounts behind one front. The window's list of cores pairs with a WSS core
with the typed code, pins its authority and links it (see "Cores" under "How to use it"); the registration form for a WSS core is in the window
(checked in the page's preview, not yet in a window run against a jumphost over WSS).

**The front listener on Windows** (work package 9.8c) is a Windows service, `PartnerITFront`, which reaches every
edition, Home included. An administrator registers it in an elevated prompt:

```powershell
partnerit-core front install --group "PartnerIT users"   # an existing local group, by name or SID; --listen <address>
Set-Service PartnerITFront -StartupType Automatic; Start-Service PartnerITFront
```

`front install` copies the program to `%ProgramFiles%\PartnerIT\front` (only administrators can write there),
registers the service disabled, run as its own virtual account `NT SERVICE\PartnerITFront` (no password, no
privileges; not LocalSystem, since it parses what anyone who reaches the port sends), and adds the inbound firewall rule
"PartnerIT front listener" for TCP 7443, bound to that program. `partnerit-core front uninstall` removes the service,
the rule, the program and the log (`%ProgramData%\PartnerIT\front\front.log`). The front listens on `0.0.0.0:7443`
(IPv4), reads the ClientHello without consuming it, serves only local user accounts that are members of the
group as Windows lists the account's local groups (nested groups included), and hands the untouched socket to the
account's core with `WSADuplicateSocketW` over a named pipe it owns (`\\.\pipe\partnerit-core-front`); the core checks
that the pipe's owner is the front's account. Each account switches WSS on for itself (`wss = true` in
`%APPDATA%\PartnerIT\core\core.toml`) and runs its core once: a core whose switch is set grants the front the right to
put a socket into its process, and registers the account's on-demand task `PartnerIT-core-<account>`, which only the
front may run besides the account; a core whose switch is off grants nothing and deletes the task. When no core of the
account runs, the front runs that task, which starts the core in the account's interactive session, so its GUI
programs can be shown; while the account is not logged on the task starts nothing, and after 10 s the window is told
`no_interactive_session`. The welcome says whether the core runs in an interactive session (`interactive_session`).
The window shows the front's refusals with their reasons: `front_account_not_served` (an unknown account, or one outside
the group), `front_no_core` (the core's WSS switch is off, or it has not run with the switch set) and
`no_interactive_session`. Status: in progress; checked by hand on the win11 test VM (Windows 11 Pro) with the headless
window client, and with the window's own code by the `win11_wss` checks (a signed-out account gets
`no_interactive_session` after 10 s; see the Windows rows under "Building and testing"); not tested: Windows Home,
IPv6, domain accounts, two accounts at once, and a reboot with the service set to start automatically.

A window's key gets into `authorized_windows` by pairing. Each window installation has one Ed25519 window key, made at
first use, whose secret half stays in the workstation's key store. `partnerit-core pair` prints a
one-time code (16 characters, valid 10 minutes, five attempts); the window proves it knows the code and the core proves
it back, without the code crossing the link. A window on the same computer pairs by itself: it reads its own code
from the core's private runtime directory. Every pairing the window does without a person (the local one, the SSH
link's `stdio --pair-for`, the RDP connection's `pair --for`) uses a one-time code of its own, never the one
`partnerit-core pair` showed you, so typing that code into a WSS window at the same moment still works. While a paired window is attached, a new pairing must also be confirmed in that
window. `partnerit-core windows list` shows the paired keys and `partnerit-core windows revoke <key>` removes one (the
core closes that window's link within seconds); a window that removes a core from its list revokes its own key there
over the link (`core_window_unpair`). Every pairing and revocation is an
audit record (`window_key_paired`, `window_key_revoked`) and is shown to the next window that attaches. Pairing keeps
an agent of the account from attaching to the core as the window by mistake; it is not a boundary against a hostile
program of the same account, which can read the code file too (see the protection limits).

A core with no window attached keeps working: agents and sessions go on, and nothing waits for a person. A step that
needs one is refused at once with `no_operator_window` ("no operator window is connected; this step needs the
person"): the password, one-time code and host-key questions of `ssh` and `su`, the RDP certificate and password, the
VNC password, the web's site, certificate, password and sign-in questions, `tmux_web_ask_user`, and a command the
approval gate would hold, which is refused with its measured impact instead of held. Questions and holds still open
when the window detaches are refused then. The connect results, the `tmux_*_sessions` tools and every refusal carry
`operator_window` (`attached` or `none`), and the agents' instructions tell them to finish what needs no person,
record the rest as an issue and not retry. Every refusal is an audit record (`operator_step_refused`) and an entry in
the core's list of refused steps (kind, session, time and a summary without secrets), which the next window reads with
the core's command `core_refused_steps`; the window reads it at every link and passes it to the page. The core's command
`core_end_all` ends every session, display session and agent launch of the core and cancels its held approvals
(`core_ended_all`); the login and the services stay. The window shows that list in a band over the workspace once the link is back, and offers "End all and stop…" on a core's row (it
ends everything and stops the core; plain `core_end_all` has no button).

One window works a core at a time, and a broken link ends nothing. The core keeps a *window session* for the attached
window and gives it a fresh resume token with every link, kept in memory on both sides. When the link breaks (network,
sleep, VPN), the window links the core again after 1, 2, 4, 8, 16 and then every 30 seconds with that token: the
session is resumed, the page keeps its workspace meanwhile, terminals keep their last picture and are attached again
with their history (up to 10000 rows), desktop views are opened again, and the page is told when it missed events and
which steps the core refused meanwhile. A wrong or used token opens a new session. Linking again never pairs, so a key
revoked meanwhile stays revoked. A second window with a paired key takes the core over: the core tells the first window
before it ends that link, and the first window shows that another window has the core (also when it was on the login
screen), naming that window and how it is linked when the core says so, and does not link again by itself until the person uses the core there again. The values
that belong to a link (the desktop values of a local window) are given to programs only while that link is the current
one. Every link is an audit record: `core_link_opened`, `core_link_resumed`, `core_link_taken_over` and
`core_link_closed`. While a broken link is linked again, a band over the workspace counts down to the next try and
offers "Link now", terminals and desktop views are marked as showing their last picture, and the steps the core refused
while no window was attached are listed once the link is back; on the login screen the same state is a warning above
the form, with the countdown and "Link now".

Programs with a graphical interface follow the window's current link. On a local link they open on the person's own
desktop: the core gives the person's terminals and the agents the `DISPLAY` (or `WAYLAND_DISPLAY`), `XAUTHORITY` and
session bus the window sent when it linked. On any other link the core gives them a *display session*: a desktop the core
owns, one per agent conversation and one for the person's terminals. On Linux it is TigerVNC's `Xvnc`, started with the
first program that needs it (about 50 ms), on a Unix socket in the core's private runtime directory with no TCP port,
with its own cookie and the display number it picks itself; the program gets `DISPLAY` and `XAUTHORITY` of it, with no
window manager. The core's own VNC client reads it, and the window opens it as a desktop view (`view.open` with
`kind: "display"`, the list in the event `display_sessions`). A conversation's display session ends when the agent
launch ends; all of them end with "end all", the end of the login and the core's stop. On Linux an `Xvnc` is tied to the
core's life (it is asked to end with the thread that started it, `PR_SET_PDEATHSIG`), so a core that is killed or panics
does not leave it running; the next start still removes the directories such a core left. Display sessions are on by default; the core's `display` setting (`--no-display`,
`PARTNERIT_CORE_DISPLAY=0` or `display = false` in a `core.toml`) switches them off.
Without `Xvnc` (Debian and Ubuntu: `tigervnc-standalone-server`, Fedora and RHEL: `tigervnc-server`, Arch: `tigervnc`; the
`.deb` and `.rpm` of `partnerit-core` recommend it) programs start without a desktop, and an agent launch says why in its warnings. The X socket of a display
(`/tmp/.X11-unix/X<n>`) is visible to other accounts of a shared computer; only the cookie keeps them out.

*On Windows* the display session is the account's own interactive desktop, captured inside the core: Desktop
Duplication for the picture, `SendInput` for the mouse and keys, the Win32 clipboard for text, served as RFB on a named
pipe that only the account can open, that refuses network clients and that only the core's own process may read (no RFB
port, no third-party VNC server). Programs need nothing to appear on it: every program the core starts opens there.
The account has one desktop, so the person's display session and the display session of one conversation show the same
desktop; a second conversation gets `display_desktop_held` until the first closes its display session or ends. On an
RDP link the window shows the display session, not the RDP picture (the RDP connection suppresses its picture). When the
RDP connection ends, or the session is locked, the desktop is gone: the `tmux_display_*` tools and the window's view
answer `display_session_disconnected`, the list says `disconnected`, the programs keep running, and the picture and input
come back by themselves after the next link logs on again. The desktop has the size of the RDP connection;
`display_resize` is refused. A core that does not run in an interactive session (session 0) refuses display sessions
with the reason: log on at the computer, or on Windows Pro link the core over RDP.

*On Windows over a WSS link* the core runs in the account's console session (the account logged on at the computer;
Windows Home has only this one), and its display sessions show the console's desktop. While that session is locked
(Win+L's lock screen and its password prompt) or taken over by another connection, the tools answer
`display_session_disconnected` (its text for the agent names the ways back: unlock the session at the computer, open it
from the window's Remote Desktop connection for a WSS core, reconnect the link for an RDP core), and the display comes
back by itself when the session is unlocked at the computer. On
Windows Pro the window can also bring it back: `windows_session_open` logs on to the account's session over RDP
(port 3389 of the WSS jumphost, the target's account) with the window's own RDP client, asks for the certificate and
the password in the window's RDP questions (the password goes only into the RDP client), shows no picture, and keeps
that connection while the core has display sessions (it disconnects after two reads in a row without one, two
minutes without an answer from the core, `windows_session_close`, or when someone logs on at the computer). Its state
is the event `windows-session` (every change carries the `host` and `port` the session is opened at) and
`windows_session_state`; `windows_session_cancel` ends an opening that waits for the person's answer (the open call then
answers `rdp_cancelled`). The certificate and password questions say they are for the Windows session of the account at
that address, not for a link. It is offered only while a display session of a WSS core
waits for its session (`windows_session_not_needed` otherwise). When the RDP port does not answer (Windows Home, or
Remote Desktop off or blocked) the window says so with what to do instead (`windows_session_rdp_unreachable`). The
RDP logon moves the account's one session from the console to that connection, and the computer's screen shows the
lock screen. Nothing logs the account on by itself.

In the window, the line under the bar of a disconnected display session of a WSS core says to sign in at the computer
or to open the session from here, with **Open the session over Remote Desktop**. A short question comes first: while
the window holds the session, the computer's own screen shows the lock screen and nobody can work at that computer. The
certificate and password questions follow, also in a display session's separate window. The line then says the session
is opening on the computer the window connects to, with **Cancel** (`windows_session_cancel`: the opening ends as a
cancelled sign-in, which is not reported as an error); while another account is signed in at the computer, Windows holds the
logon with a dialog this connection does not show, and the window keeps the session "opening" with that dialog named
(`held`), opens it when the dialog is over, and refuses with the text of a held logon when the signed-in account refuses
or the dialog still holds the logon after 60 seconds. Meanwhile the line says, in the warning tone and still with
**Cancel**, that another account is signed in at the computer and what helps: an answer at that computer (when Windows asks
the signed-in account to let the session go), that account signing out (when Windows asks in this connection's hidden
picture), or waiting up to a minute; the refusal adds the advice to have that account sign out and try again (not tested
against a real second account); once it is open the picture comes back, and a line says the window holds the session, with **Close the
connection**. When the connection closes by itself, a line says why (no display session needs it, the core did not
answer, the core was removed, someone signed in at the computer). A refusal is said in the same place; for a
Remote Desktop port that does not answer, the line says what to do instead.

Status: in progress. Checked on the win11 test VM (Windows 11 Pro) over an RDP link (the check `win11_rdp_display`)
and over a WSS link (the check `win11_wss_display`), see "Building and testing". The window's commands for opening the
session over RDP are tested against the VM without a page; the page's part is checked in its preview with a simulated
core, not yet against the VM. Not checked: Windows Home
(reasoned: the same console session and capture, no RDP server, so only the person at the computer can unlock it), a
computer without a monitor, several monitors, programs that run elevated.

*X11 forwarding (SSH links only, a convenience).* A core registered over SSH may forward the X server of the computer
the window runs on: a program the person starts in a terminal of that core opens its window on the person's own X server
instead of in a display session. The setting is per core and off by default; it is *untrusted* (`ssh -X` with
`ForwardX11Trusted=no` and `ForwardX11Timeout=0` given explicitly, because Debian's `ssh_config` makes a bare `-X` trusted
and the default 20-minute timeout of an untrusted cookie would break a long-lived link) or *trusted* (`ssh -Y`, which lets
programs on the jumphost read what the person types and what is on their screen: the window warns about it). Untrusted
forwarding needs the SECURITY extension in the person's X server; an X server without it (Xvnc, for one) brings no display,
and the window says so, so the person can choose trusted forwarding or a display session. `partnerit-core stdio --x11`
hands the `DISPLAY` that `sshd` set up for the login (and the cookie file's path when the login has one, never the cookie)
to the core, which gives it only to the terminals the person opens from that link and only while that link is the current
one; agent launches and the tools' `ssh` never get it, and a terminal opened from a link that a newer one has replaced
gets none (display numbers are reused, so a stale `DISPLAY` could reach the next link's screen). The jumphost needs
`xauth` and `X11Forwarding yes` in its `sshd`. Changing a registered core's forwarding (`core_set_forwarding`) applies at
its next link, also the window's reconnect after a break. In the interface the choice (off, untrusted, trusted, with the
warning for trusted) is part of the SSH registration and of the dialog "Forwarding…" on the core's row in the settings;
after a change the row says it applies at the next link and offers "Link again now". The row says whether the link that
is up forwards X11 or brought no display, and a link that brought none shows a warning band in the workspace with why
and a way to the settings. Status: the logic and the commands work and are tested; the interface was checked in the
page's preview, not yet in a window run against a jumphost. Tested with a test X server (Xvfb with `-auth` and `-noreset`) in
`tests/e2e-jumphost.sh`, case `x11`. A Windows workstation needs its own X server (VcXsrv or X410); not verified.

Where a display session is shown: the sessions panel lists the core's display sessions after its other sessions (whose
programs they are, the display and its size, how many programs agents started in it, whether it runs or its Windows
session is disconnected or locked, and where it is shown now), and **Show** opens one in a tab, or in a separate window
when you chose that for its programs before. The tab is named by the programs ("Programs of Claude Code, tab 2", "Your
programs"); what you type goes to the programs at once, and Ctrl+F6 moves the keyboard on. **Open in a window** moves the
session to a separate window of its own (a second kind of window that mounts one desktop view, `display-<n>`): the
programs at their own size under one bar that names them and the core, with no desktop around them, and **Move to a tab**
brings it back. The choice is remembered per program (by the program's file name, `display-places.json` in the window's
settings directory). The core's `display_resize {name, width, height}` sets a display's size (RandR through `xrandr` on
Linux, from `x11-xserver-utils`), so a window can have the size of its program. The core also sizes a display by itself:
once a second it reads the top-level windows of the display (`xwininfo -root -tree`, from `x11-utils`), and a bounding
box that stays the same for two looks becomes the display's size, kept between 320x200 and 2560x1600; a display with no
window keeps its size, and a size set with `display_resize` ends the automatic sizing of that display. Status: in progress. The tab, the window
and the rows were checked in the page's preview with a simulated core, not yet with a real `Xvnc` in the running window.
A tab and a row are named by the programs started in the session ("gedit, firefox"; the row also says whose programs
they are), and by their owner while no program is named;
the sizing by itself was checked against `Xvnc` with a GTK program on this workstation's tests, not in the running window with real Tauri display windows. A disconnected Windows session of a WSS core
can be opened from the display session's line (see "On Windows over a WSS link" above).
The page tells the window when the person closes a display tab (`display_tab_closed {name, coreId}`), so
`display_places` forgets it. A separate window is titled "`<program>` – `<core name>` – PartnerIT" (the local core has no name:
"`<program>` – PartnerIT"). The core's list of display sessions names each program it started (`programs: [{terminal,
program}]`, the executable's file name); the first program's name is the key of the remembered choice. The window offers
the system dialogs for choosing files (`tauri-plugin-dialog`, `pickFiles()` and `pickSavePath()` in `ui/src/dialogs.ts`,
allowed for the main window only); the web session's file chooser and saving a kept download use them.

An agent sees and operates its conversation's display session only through the `tmux_display_*` tools:
`tmux_display_open`, `tmux_display_run`, `tmux_display_screenshot`, `tmux_display_click`, `tmux_display_type`,
`tmux_display_key` and `tmux_display_close`. `tmux_display_run` starts a program from a command line in a terminal of
the core that you see (what the program prints is shown there, never returned to the agent) with the display's
variables; the command is checked like typed text: a secret is refused, a destructive or risky command is held for your
approval. The screenshot has the red coordinate grid of the RDP and VNC tools, a click gives the label of the element
and a label such as Delete is held for your approval like a command, typed text and keys are checked like those of the
VNC tools, and a password a program asks for is typed by you in the window's view, never by the agent. Each call keeps
the conversation's lease on the session and writes the audit records `display_opened`, `display_program_started` and
`display_closed` besides its tool-call record. The agent's own shell may not drive the display (`xdotool`, `xwd`,
`import`, `scrot`, `xclip`, a second X server) or touch its socket and cookie: the hook refuses those commands.

With `--server <url>` the core works in the server mode and is the OAuth client of its own device: it registers as
`<host> (<account>)` at its first login, answers the window's `auth.begin` with the authorization URL (PKCE), and
exchanges the code when the window hands it the redirect its login view caught (`auth.complete`). The first user who
logs in owns the core; a login by another user is refused. The core keeps the ticket in its data directory and renews it
in the background, also with no window attached. Its login gate lets a terminal or a tool call start only with a valid
ticket: an expired ticket that cannot be renewed refuses new work and ends nothing, while a revoked device, a disabled
user and `auth.logout` end everything the core runs. `--refresh-token key-store` keeps the refresh token in the
workstation's key store (the window's local core); the default `window` keeps it in memory and hands every rotation
to the attached window, which keeps the copy in the workstation's key store and gives it back after a restart, so
nothing is stored on a jumphost. The login view's connection to the server runs through the core: the view's proxy in
the window (`RelayProxy` of `crates/link`) accepts requests for the server's authority only and opens
`relay.open {target: "server"}` for each, which reaches the configured server's host and port and nothing else. The `auth.*` commands are served only on the window's link, never to an agent's MCP call.
For single sign-on a core that is not signed in answers `auth.challenge` (its device and a PKCE challenge; the
verifier stays in the core), a signed-in core answers `auth.delegate` (it renews its own ticket, then passes the
window's signed request to `POST /api/auth/device/delegate` and answers the one-time code), and the first core redeems
the code with `auth.complete_delegated` (`crates/link/PROTOCOL.md`, section 5.6).

Status: in progress. The core runs on Linux, started on demand, in the standalone mode and, with `--server`, in the
server mode with its own login and single sign-on by delegation, and the window works as its client with its login
view, linking several cores at once and keeping a copy of each remote core's refresh token; the window's dialog that confirms a
pairing and its list of cores are checked in the page's preview, not yet in a window run against a remote core. On
Windows the core runs on its named pipe and serves the RDP link of its session and WSS links through the Windows front
listener (see above).

The services live in one library without a window, `partnerit-app/crates/services` (`partnerit-services`): the MCP
host and its tools, the approval gate, the audit log, the leases, secret detection, the SSH, RDP, VNC and web sessions,
the knowledge base, Beads, the registry of hosts and systems, the synchronisation, the agent launches and the
pseudo-terminals they use. They reach a person only through one interface, `UiPort` (events, open questions including
password answers, the approval panel), and send terminal bytes and desktop pictures to a stream sink handed in when a
view opens. `partnerit-core` implements that interface on the link.

The window is only the interface. At start it loads its window key, looks for the local core and chooses its active
core from its list of cores. The local core it attaches to or starts detached, pairs with by itself at the first link
and sends its desktop's values (display, Wayland, D-Bus) in the hello; a registered WSS core it links with the
authority it pinned at pairing, and a registered SSH core through the system `ssh` (`partnerit-core stdio` on the other
end copies the link between its standard streams and the account's core, which it attaches to or starts; the window
kills its own `ssh` when the link ends, and pairs in that same SSH login the first time: `partnerit-core stdio
--pair-for <window key>` sends the core's pairing code before the link, so the person answers `ssh`'s password or
passphrase question once). Each
command of the page goes to the core by name (`ui.call`) and the core's events reach the page under their own names; when
the link broke and came back, events sent meanwhile are not replayed: the page reads the core's state again (the lists,
the questions, and the hosts the core recorded that still wait for a system), and a row of the list of cores carries its
core's single sign-on state (`delegation`) while the page can read every linked core's agents and sessions apart;
a terminal is a byte stream of the link whose flow follows what the page has written; a desktop view (RDP, VNC, web or
a display session) is a frame stream of the link: the core's pictures reach the page unchanged, at most three updates are
unacknowledged, the pictures in flight stay within about one round trip of the link, a key picture of the whole desktop
replaces those still waiting, and the page's mouse and keyboard go back on the same stream. The core keeps each view's
previous picture (`crates/picture`; the web view decodes the browser's lossless screencast for it) and sends what
changed: a copy inside the page's picture for a scroll, blocks the page keeps in a cache it mirrors, a palette through
zlib for areas of few colours (text whose bands have more than 256 colours, as subpixel text has, gets a palette of its
256 most frequent ones), and JPEG only for 16-pixel tiles of a photo or for a region that keeps changing (a video, sent
as JPEG alone until it is still); numbered messages let the page notice a loss and
ask for a key picture. The link measures its round trip and throughput and chooses each view's level, the JPEG quality
from 65 up to 85 on a fast link and down to 45 on a slow one, predicting a level's size from the share of JPEG in the
view's recent updates; the measurement reaches the window as the event `link_quality`, with the lowest level any view
is at (`picture_level`, 0 the best of 5) and whether it is a coarse one (`coarse`, level 3 or 4). Commands, events and terminal output are compressed with zstd when both ends offer it, pictures
never; a question of the core (a password, a host key, an approval, a pairing) is shown in the window, and a typed
answer travels only in the link's answer frame. The window links none of the services: its program carries the link,
its key and its own settings only. Status: in progress; the window links a broken link again by itself and resumes its
window session, and the page has its own views of a lost link, a takeover, a pairing confirmation and the refused steps;
they are checked in the page's preview, not yet in a window run against a remote core.

The guards are a port of proven shell drivers and approval hooks. A test on a shared corpus keeps the command patterns
consistent with the original; where the port is deliberately stricter, the difference is listed with its reason. It
catches destructive commands in any order and form of their options (`rm -r -f /x`, `rm /x -rf`, `rm --recursive /x`),
with quoted operands and under other names of the same program (`ip6tables`, `mke2fs`, `rd /s` under `cmd /c`).

## Building and testing

Required: Rust (cargo), Node.js with npm, Docker or Podman, and on Linux the `webkit2gtk-4.1`, `gtk3` and `libsoup3`
libraries.

```bash
cd partnerit-app
sidecars/fetch.sh                         # bd, downloaded and checked against sidecars/manifest.json
sidecars/build-core.sh                    # the PartnerIT core; the window's build needs it
(cd ui && npm install && npm run build)   # the page; the window embeds ui/dist
cargo build --workspace                   # window, libraries in crates/, helper programs in helpers/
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
| `cargo test -p partnerit-display --test windows` (on Windows) | the Windows capture source in the account's connected session: the desktop's picture through the owner-only pipe to the core's VNC client, the pipe's network path refused, the person and one conversation sharing the desktop and a second conversation refused; it skips outside an interactive session |
| `cargo test -p partnerit-core --lib` (on Windows) | with the front listener's Windows parts: the front's virtual-account SID as Windows derives it, accounts and local groups deciding what the front serves, a core granting the front and reporting whether it runs in an interactive session. The WSS link through the installed service was checked by hand on the win11 test VM (2026-12-13; no script yet): `front install` elevated, a pairing and a pinned link from the headless window client (`--connect <VM address>`), the front starting a stopped core through the account's task, the refusals `front_account_not_served` (Guest, an unknown account) and `front_no_core` (WSS switch off, with and without a running core), and `front uninstall` leaving no service, rule, directory or open port |
| `cargo test -p partnerit-rdp-tools --test windows_shell -- --ignored` | not a check: a command loop on that Windows machine for build work. It runs the PowerShell scripts dropped into `$PARTNERIT_RDP_WIN_SHELL_DIR/in` through the RDP tools and writes the results to `out/`, until a file `stop` appears; `.shot`, `.click` and `.key` files take a screenshot or send a click or keys, so a person-approved prompt can be answered (see the test's header) |
| `e2e-gate.sh` | hold, measured impact, Cancel, Approve, single use, time-out |
| `e2e-beads.sh`, `e2e-kb.sh`, `e2e-secrets.sh` | the `bd` tool, the knowledge tools, secret-leak control |
| `e2e-sync.sh`, `e2e-feed.sh`, `e2e-registry.sh` | synchronisation with a real server: exactly-once delivery, the producers, two stations sharing a registry |
| `e2e-auth.sh` | the application's login library against the real server: login, offline use, renewal, rotation, revocation, logout; the core's login (`core-login`: `auth.begin`, the login view's steps, `auth.complete`, the owner binding, the relay to the server only, an expiry that ends no session, the refresh token handed back after a restart and a stale copy refused, no `auth.*` over MCP, the logout); single sign-on (`core-sso`: two cores, one interactive login with the window's key, the second core signed in by delegation with its own device and refresh token, the server refusing a core's ticket without the window's signature and a key never sent at a login, the `device_delegated` record); login, refresh and refusal over HTTPS (a TLS terminator in a container, a throwaway CA given through `SSL_CERT_FILE`; the application has no other way to add a root) |
| `e2e-jumphost.sh` | a jumphost: a client container with no route to the targets and a jumphost container (systemd, the front listener installed from the core's package files) that has one. `no-route`; `client` (the headless window client on the jumphost attaches to or starts the account's core, pairs by itself and reads a terminal's output); `wss` (pairing with the code `partnerit-core pair` prints, the front starting the account's core through the template unit and polkit, a link with the pinned authority; refused: an unpaired key, a wrong code five times, an account outside the front's group, an unknown account, a core without the WSS switch, the front stopped); `wss-accounts` (two accounts behind one front, each link reaching its own account's core); `ssh` (the headless window client over the system `ssh` by key: pairing by itself in the link's own login, a terminal's output, linking again without pairing, a window that may not pair refused, the core detached and surviving the login, no `stdio` process left, simultaneous first starts making one core, the SSH switch off refusing the link, agent forwarding off in the command, a terminal of the core logging in to the SSH target with a key that lives on the jumphost); `x11` (X11 forwarding over the SSH link: an X program started in the person's terminal of the jumphost is listed on a test X server of the client, with untrusted and with trusted forwarding; nothing forwarded when it is off; an X server without the SECURITY extension brings no display for untrusted forwarding and the window is told; the account's core keeps no `DISPLAY`); `ssh-password` (the same by a fake password through the real askpass helper: the first pairing asks the password once, and the password is in no report, file or journal); `sso` (single sign-on over the real SSH link: the window's own core signed in interactively against a test server built from the working tree, the account's core on the jumphost signed in by delegation through a second link of the headless window client, its audit recording the login with the method `delegated`, the server's `device_delegated` record, and no password, code, refresh token or ticket outside the core's own ticket file in any report, file or journal; over WSS: not covered); `no-window` (a stand-in agent on the jumphost keeps working after the window's link broke: a held `rm -rf`, a password question and `tmux_web_ask_user` are refused at once with `no_operator_window`, the next window lists the refused steps and reads the terminal's history, "end all" ends the sessions and the launch while the services stay); `core-killed` (a SIGKILL of the core leaves no program it started); `display` (a display session over the SSH link: a GTK program in it, the view's frames reach the client and a click through `tmux_display_click` lands in the program); `web` (a web session in the jumphost's browser over the SSH link); `web-local` (a web session with `placement: "local"` whose browser runs in a client container with Chromium: the jumphost runs no browser, the snapshot reads the page, a capture of the client's network interface holds only the SSH link, and with the window gone a call is refused with `web_window_detached`); `negative` (an unpaired key refused on the local transport, over `ssh` and through `partnerit-core stdio` run from a shell on the jumphost; `PARTNERIT_CORE_SSH=0` refuses `stdio`; a hello of another version is refused with both versions); `agent` (one paid `claude -p` run with Haiku uses the jumphost core's tools to run `uptime` on the SSH target, and the case asserts on the core's audit records of its tool calls: no Claude Code login may go into a container, so the CLI runs on the workstation with the launch the core prepared, while the core's MCP and hook bridges run unchanged on the jumphost over `ssh`; skipped when `claude` is not installed). The `no-window` and `core-killed` cases use a core built with its `test-driver` feature and a stand-in agent that makes no model call. The programs are built from the working tree and must start in Debian stable |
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

Status: **in progress** until the first release that carries it (v0.2.0): the repositories are built and tested against
real `dnf` and `apt` in containers, but the project's signing key does not exist yet and nothing is published. Until then
install the `.deb`, `.rpm` or `.AppImage` from the GitHub release.

Once published, one small package per system sets the repository up; after that the system's updater keeps `partnerit`
(the window) and `partnerit-core` (the PartnerIT core alone) current, for x86_64 / amd64 and aarch64 / arm64.

```bash
# Fedora, RHEL, Rocky, Alma (dnf)
sudo dnf install https://partnerit-pl.github.io/partnerit/partnerit-release.rpm
sudo dnf install partnerit            # or partnerit-core
sudo dnf upgrade                      # later: new versions arrive with the other updates

# Debian, Ubuntu, Raspberry Pi OS (apt)
curl -fsSLO https://partnerit-pl.github.io/partnerit/partnerit-release.deb
sudo apt install ./partnerit-release.deb
sudo apt install partnerit            # or partnerit-core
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
- `scripts/release.sh --publish` signs the rpm files before they are uploaded and then starts the workflow
  `.github/workflows/repos.yml`, which adds the version to both repositories (a tag pushed by hand does the same through
  `release.yml`). `scripts/repos.sh` does the work inside a Debian container (`scripts/repos/Dockerfile`), so only Docker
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

Status: **in progress** until the first release that carries it (v0.2.0): the packages, the pacman repository and the AUR
files are built and tested against real `pacman` and `makepkg` in containers (throwaway key), and nothing is published yet.

Two ways, for x86_64 and for aarch64 (Arch Linux ARM):

```bash
# 1. PartnerIT's own pacman repository (signed; pacman checks the database and every package)
curl -fsSL https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/packaging/partnerit.gpg.asc | sudo pacman-key --add -
sudo pacman-key --finger BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3   # compare with the fingerprint in the section above
sudo pacman-key --lsign-key BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3
printf '\n[partnerit]\nSigLevel = Required\nServer = https://github.com/PartnerIT-pl/partnerit/releases/download/arch-$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu partnerit            # the window; or partnerit-core for the PartnerIT core alone

# 2. The AUR (built on your machine from the release files): partnerit-bin and partnerit-core-bin
yay -S partnerit-bin                  # or any other AUR helper
```

`partnerit` installs `/usr/bin/partnerit-app`, the desktop entry (`Name=PartnerIT`, window class `partnerit-app`, the
class a Hyprland rule matches) and the icons, and depends on `partnerit-core` of the same version, which installs
`/usr/bin/partnerit-core`, the helpers beside it and `bd` and enables no service (`tigervnc` for display sessions and
`polkit` for the front listener are optional dependencies). The `-bin` AUR packages provide and conflict with the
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

## Releases

`scripts/release.sh <version>` builds the compiled versions for a release; versions are `vMAJOR.MINOR.PATCH`.

```bash
scripts/release.sh v0.1.0 --dry-run                     # print the plan, run nothing
scripts/release.sh v0.1.0 --only app --os linux         # the window's .deb, .rpm and .AppImage
scripts/release.sh v0.1.0 --only server                 # the server's container image
scripts/release.sh v0.1.0 --publish                     # everything, then publish
```

| Option | Meaning |
|---|---|
| `--only app,core,server` | what to build; default all three |
| `--os linux,linux-arm64,windows,macos` | for which systems; default all four. `linux` is x86_64, `linux-arm64` is aarch64 (Raspberry Pi 4/5). v0.2.0 is published for `linux`, `linux-arm64` and `windows` only (`windows` is the core alone); macOS builds are not published yet because they are untested |
| `--publish` | tag, GitHub release with the files and `SHA256SUMS`, the image on GHCR, and the DNF and APT repositories (see [Installing from the package repositories](#installing-from-the-package-repositories)) |
| `--dry-run` | print what would be done |

Linux also gets Arch Linux packages (`partnerit-<version>-1-x86_64.pkg.tar.zst`, `partnerit-core-...`, and the aarch64 ones, each with a
`.sig`), repackaged from the `.deb` files by `scripts/arch.sh` (see [Installing on Arch Linux](#installing-on-arch-linux)); the `.deb` and
`.rpm` of the window carry the desktop entry `packaging/desktop/partnerit.desktop.template` (the release overlay passes it to Tauri).
Files go to `dist/release/<version>/`. The window's installers carry only the window: Linux gives `.deb`, `.rpm` and
`.AppImage`, macOS a `.dmg` (not published yet). The PartnerIT core is its own package, which the window needs (the `.deb` and `.rpm` of the
window depend on `partnerit-core` of the same version; the `.AppImage` and the `.dmg` need it installed): on Linux
`partnerit-core_<version>_amd64.deb` and `partnerit-core-<version>-1.x86_64.rpm` (and `_arm64.deb` and `-1.aarch64.rpm`
for the Raspberry Pi), built with `cargo-deb` and `cargo-generate-rpm` (`cargo install cargo-deb cargo-generate-rpm
--locked`; the metadata is in `partnerit-core/Cargo.toml`). It installs `/usr/bin/partnerit-core`, the helpers
`partnerit-askpass`, `partnerit-mcp-bridge` and `partnerit-hook-bridge` beside it, the pinned `bd` in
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
32-bit systems do not carry reliably. The server image is built for `linux/amd64` only; to add `linux/arm64` set
`PARTNERIT_IMAGE_PLATFORMS=linux/amd64,linux/arm64` (needs `docker buildx` with QEMU emulation, e.g.
`docker run --privileged --rm tonistiigi/binfmt --install arm64`; the image is then built and pushed with buildx on `--publish`).
This machine's system is built locally; the others are built by the GitHub Actions workflow `.github/workflows/release.yml`,
which the script starts and waits for (the commit must be on `origin/main`). The Tauri CLI (`cargo install tauri-cli
--version '^2' --locked`) is needed for the window. The window is **in progress for Windows**: the script reports it as
blocked there (launching an agent is not implemented on Windows and the `bd` sidecar is not packaged for Windows), and the Windows
job of the workflow builds the PartnerIT core alone, as `partnerit-core-<version>-x86_64-pc-windows-msvc.zip` (the program only: the helpers and `bd` follow with the Windows window).
macOS installers (not published yet) are not signed. `--publish` refuses to run when the working tree is dirty, the commit is not on
`origin/main` or the version is not greater than the last tag.
**Signed packages and repositories**: with `--publish` the script signs the `.rpm` files it built with the project's GPG key
(`PARTNERIT_GPG_PRIVATE_KEY` and `PARTNERIT_GPG_PASSPHRASE` in the environment; the workflow signs the ones it builds from
the repository secrets of the same names) before they are uploaded, so their checksums in `SHA256SUMS` are final. When
the release is complete it starts `.github/workflows/repos.yml`, which adds the version to the DNF and APT repositories and
waits for it. Without the key the release is published as before, the `.rpm` files stay unsigned, and the result table
reports `repositories` as a known blocker (exit code 4). Pre-releases (`v0.2.0-rc.1`) do not enter the repositories.
`scripts/repos.sh` (`sign-rpms`, `update`, `check-key`) can be run by hand; it needs Docker and nothing else.

**The server image** is `ghcr.io/partnerit-pl/partnerit-server:<version>` (Node on Debian, runs as the unprivileged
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
