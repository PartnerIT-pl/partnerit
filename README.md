<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/partnerit-lockup-dark.svg">
    <img alt="PartnerIT" src="branding/partnerit-lockup-light.svg" height="56">
  </picture>
</h1>

Run Claude Code or GitHub Copilot CLI against your servers over SSH: you enter the passwords, approve the risky
commands, and every step is in an audit log. For IT administrators and DevOps engineers: a Linux desktop window, and
an optional server where a manager reads the team's audit logs and incidents.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/window-agent-approval-dark.png">
  <img alt="The window with a Claude Code tab and the approvals panel: a held rm -rf on web-01.example.test with its measured impact, 1284 files to delete, and the buttons Cancel and Approve" src="docs/images/window-agent-approval-light.png" width="600">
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

This needs Linux with Rust, Node.js and Docker, and the `webkit2gtk-4.1`, `gtk3` and `libsoup3` libraries for the
window. The first command starts a server with made-up data on `127.0.0.1:38493` and keeps running in its own
terminal; run the rest in a second one, from the repository root. The second prints the e-mail, the made-up password
and the current code of a preview account. The next lines fetch `bd`, build the terminal core, the page,
the window and the helper programs it starts. In the window choose "Multi-user (server)" and the address
`http://127.0.0.1:38493`.

**Status on 2026-12-10:** SSH work, approvals, secret redaction and the audit log work in the window on Linux, with
the server or without it. The RDP and VNC tools are given to the window's agents, and the window's pages for both (the
questions, the desktop view, the sessions panel rows) are built. Windows and macOS have not been tested. The project is internal to the organisation, is built from source and has no public release; the plan is in
[`docs/PLAN.md`](docs/PLAN.md).

## What it does

- **Credentials stay with the human.** An agent reaches a server through the application's SSH tools, in a terminal
  you can watch. The window asks you for the password, the one-time code and the host key. They go only to `ssh`,
  never through the agent or the model.
- **Risky commands wait for you, with their measured impact.** A destructive command such as `rm -r`,
  `git reset --hard` or a migration is held, whether the agent sends it to a server or runs it in its own shell. The
  application measures what it would touch without changing anything, for example "Files to delete: 1284, about
  312.0 MB". Only your Approve lets it run, and only once; no answer within 10 minutes refuses it.
- **Secrets are redacted, and every step is recorded.** A secret in a tool's output is replaced with a marker before
  it reaches the model. Each case becomes an incident that you confirm or dismiss. Tool calls, held commands and
  agent launches go into an audit log on the workstation whose records are linked by hashes, so a changed record shows as a break. With the server,
  the log and the incidents are uploaded for a manager to read.

## Features

Status as of 2026-12-10. Each row is described in full below the table.

| Feature | Description | Status |
|---|---|---|
| Work mode | "Standalone" (no login, no server, no synchronisation, its own data) or "server", chosen at the first start and changeable later in the settings | works on Linux; the restart on Windows and macOS is not tested |
| Login | OAuth 2.0 (authorization code with PKCE) in the system browser; offline ticket renewed with a refresh token | works on Linux; the window shows the account's id and roles, not its name |
| Agents in terminals | Claude Code and Copilot CLI started by the application, with tools provided by an MCP server | works on Linux; agents get the RDP and VNC tools (see `tmux_rdp_*`, `tmux_vnc_*`) |
| `tmux_ssh_*` | SSH in a visible session: session lease, prompt detection, background jobs, `su` with a password window | works on Linux (Unix only); a takeover of the lease by the user is not built |
| `tmux_rdp_*` | RDP compiled into the application: screenshots with a grid, mouse and keyboard, PowerShell with text results | in progress: works in the test driver against xrdp; in the window the certificate and password questions, the sessions panel rows and the desktop view (watch, take and give back control) are built, tested against xrdp; never run against Windows from the window |
| `tmux_vnc_*` | VNC compiled into the application | in progress: works in the test driver against TigerVNC; in the window the password question, the sessions panel rows (with the SSH tunnel and the warnings) and the desktop view (watch, take and give back control) are built, tested against TigerVNC directly and through an SSH tunnel; never run against a macOS or Windows VNC server |
| `tmux_web_*` | A web browser in the window as one more interface to a system's web panels: driven by the agents through the application's tools, with the lease, the gate, the audit and secret control, and the user stepping in for passwords and confirmations | in progress: built (stage 8 of `docs/PLAN.md`) and tested on Linux only against the local test pages (`tests/web`) with an installed Chrome, Chromium or Edge; Claude Code and Copilot CLI, asked to open a panel without naming a tool, open and read it with the application's tools (`tests/e2e-agents.sh`, `tests/e2e-web.sh`); never tried against a real web panel. The application starts the browser headless on a pipe with a fresh profile that is removed when the session ends. Every site new to a session, a certificate, a password, a one-time code, an HTTP login and an agent's request are questions in the window, and their answers never reach the agent. The agents read the page as text with references and click, type, select and answer dialogs; a click on Delete and the like waits for the approval panel with a picture of the element; secrets on a page are redacted and recorded as incidents. In the window, "Show page" opens the page in a tab with the same control bar as a remote desktop: while the user has control (Ctrl+Shift+D) the user types into the page, opens an address (typing it approves its site), goes back and opens, selects and closes tabs, all audited as the user's; the window draws its own drop-down list and script dialogs, which the page picture lacks. Limits: a page's file chooser and downloads are refused; the agent's instructions tell it about the browser and its shell refuses browsers and browser automation, which is a guard against mistakes, not a security boundary. Tests: `crates/web/tests/browser.rs`, `crates/web-tools/tests/web_tools.rs`, `cargo test -p partnerit-app web`, `tests/e2e-web.sh`, the window case `web` |
| Sessions panel | who holds which session, the last command of the holder, a bar of background jobs, pausing the agents to take the keyboard | works for SSH, RDP, VNC (with their SSH tunnels) and web sessions and agents |
| Audit view | what the agents and the application did on this workstation, with the integrity of the log | works on Linux; reads the local file only, no export |
| Approval gate | holds a risky command, measures its impact read-only, Proceed / Cancel | works on Linux for the SSH tools and the agent's own shell |
| System identity | a host is recognised by the fingerprint of its SSH host key (or RDP certificate) with the machine's name; hosts belong to named systems, which carry the prefix of their issues | in progress: hosts are recorded and shared; the question "which system is this host?" and the Systems view are built, a new host is announced in the window by a notification and a count on the Systems tool |
| Knowledge base | automatically collected facts about systems and a generated architecture description as agent memory | in progress: the tools work on Linux hosts; the Systems view (Ctrl+Shift+K) shows documents, notes and collection settings |
| Open issues | [Beads](https://github.com/gastownhall/beads): one database per system, synchronised with the server | in progress: agents have the `bd` tool; the issue panel in the window is not built |
| Secret-leak control | detection, redaction, an incident to confirm or reject, a report for the manager | works on Linux; some routes of Copilot CLI are only detected, not blocked; within one SSH session a secret is one incident, however often it is shown |
| Server | users, roles (`admin`, `manager`, `operator`), views of issues, incidents, audit and the knowledge base | works: login, synchronisation and the pages; checked in headless Chromium only |
| Interface language | English by default, Polish when the system language (app) or `LANG` (server) is Polish | works on Linux; Windows and macOS not yet checked |

The application starts without any system. The list of systems grows during work: the first connection to a host
creates its record, and the window announces the new host with a notification. From it, or from the Systems view, you name a new system,
assign the host to an existing one, attach it to a system another station already named (the window asks the server
about the host), or decide later. A host may be in several systems: in the Systems view a host that has systems can be
added to one more and taken out of each of them separately.

<details>
<summary><b>Work mode</b>: what is built and tested</summary>

Works on Linux: the logic (`partnerit-app/src-tauri`: the setting `work_mode`, the override `PARTNERIT_WORK_MODE`, the
data directory per mode, the standalone start without a login, no synchronisation and no registry lookup, the change
with a restart and an audit record) and the screens (`partnerit-app/ui`: the first-start choice with two tiles,
the settings dialog with the work mode, the confirmation before a change, the standalone workspace without anything of
the synchronisation). Unit tests; in the window the cases `mode-choice`, `standalone` and `mode-pinned` of
`partnerit-app/tests/e2e-window.sh` (that build answers a change instead of restarting); the real restart in both
directions in `partnerit-app/tests/e2e-mode.sh`. Not tested: the restart on Windows and macOS.
</details>

<details>
<summary><b>Login</b>: what is built and tested</summary>

Works: the server side (end-to-end test `partnerit-server/tests/e2e.sh` on a production build), the
application's login library `partnerit-auth` (`partnerit-app/tests/e2e-auth.sh`: 45 assertions) and the login in the
window (login screen, background renewal, logout, ending every terminal at logout, revocation and the end of the
offline time; end-to-end test `partnerit-app/tests/e2e-window.sh` against the real server). The window shows the
account's id and roles, not its name: the ticket carries no name yet.
</details>

<details>
<summary><b>Agents in terminals</b>: what is built and tested</summary>

"Start agent" in the window starts Claude Code or Copilot CLI (found on `PATH`, not bundled) in a new tab, in a working
directory you choose, with the application's MCP server on a private socket (the SSH tools, `approval_wait`, `bd`,
`partnerit_status`), and the launch directory with hooks, instructions and deny rules. The CLI otherwise runs with your
own configuration, as when you start it in a terminal (see "Your own configuration" below);
each agent tab shows whether the launch is guarded and says plainly when it is not; closing the tab, logging out and
closing the window end the launch and its process.

Copilot CLI starts without its "Do you trust the files in this folder?" question: the launch trusts the working directory
you chose in its own copy of Copilot's `config.json` (your own file is not changed). Copilot then loads that folder's
configuration (its skills, agents, hooks and instructions) as it would after you answered "Yes"; answering "No" would
end Copilot. Copilot runs its session-start hook only with your first prompt, so the guard check of a Copilot tab waits
for that prompt and then gives the launch 30 seconds, as it gives Claude Code from the start; until the first prompt the
bar above the terminal, the tab (a speech-bubble mark) and the sessions panel say that the agent waits for your first
message, because the guard cannot be checked before it.

When the preparation of a launch finds something it works around (a project settings or MCP file it cannot read, a
project that turns hooks off, an MCP server named like one of yours), the agent still starts, and the warnings stay in
sight for that agent: its tab carries a warning mark, a "Launch warnings" button in the bar above the terminal unfolds
the texts (Enter or Space; they come from the launch in English), and the sessions panel lists them under the agent.
The audit log keeps them as one record, "Agent started with warnings", summed up in the list as their count and the
first text.

The agent's own shell may not reach around the application's browser (stage 8): the pre-tool hook refuses a browser
(Chromium, Chrome, Edge, Brave, Firefox, ...), browser automation (Playwright, Puppeteer, Selenium, a WebDriver,
`agent-browser`, `browser-use`, also through `npx` or `python -m`), any command with a debugging port, a request to a
browser's DevTools endpoint, and a web address opened in the user's own browser (`xdg-open`, `open`), seen through
`env`, `sh -c`, `bash -lc` and absolute paths as for `ssh`. Fetching a URL with `curl` or `wget` stays allowed. Claude
in Chrome stays off (`--no-chrome`), and so do Copilot's built-in `computer-use` server and its built-in
`computer-use` and `browser-use` plugins. A browser MCP server or plugin you installed yourself (a Playwright server,
for example) does load, as your other MCP servers do (see below); the instructions tell the agent that the
application's browser replaces it, but nothing enforces that.

**Your own configuration** (owner's decision, 2026-12-10). An agent started from the window works the way it does when
you start the CLI yourself: with your plugins, hooks, permissions and permission mode, skills and MCP servers. The
application adds its own MCP server, hooks, instructions and deny rules on top.

- Claude Code reads your user settings, the project's settings and the project's local settings
  (`--setting-sources user,project,local`), loads your MCP servers (`~/.claude.json`, your plugins', claude.ai
  connectors) next to the application's, and your skills and slash commands work. Your global `~/.claude/CLAUDE.md`
  stays out (the application's instructions are in its place), and so does auto memory.
- Copilot CLI keeps the application's own `COPILOT_HOME` (its session state stays in the launch directory, see
  "Protection limits"). The launch copies your `settings.json`, `mcp-config.json` and `permissions-config.json` into
  it, links your hook files and `agents/`, reads your skills in place from `~/.copilot/skills` and `~/.agents/skills`,
  and loads each plugin you installed and left on. Your personal Copilot instructions stay out. Nothing is written
  into `~/.copilot`: a server you add with `/mcp` or an approval you keep for later lasts only for that launch.

What a *project* brings and you did not choose stays out, because the agent may be pointed at a repository you do not
control. A plugin that the project's `.claude/settings.json` or `.claude/settings.local.json` enables would bring its
own hooks and subagents, so the launch switches it off by name, unless you enable the same plugin in your own
settings. The servers of a project's `.mcp.json` are switched off by name too (Claude Code would start them in a
headless run without asking, and a project's own settings can approve them); to use one from the window, approve it
in your own `~/.claude/settings.json` (`enabledMcpjsonServers`, or `enableAllProjectMcpServers`). Copilot does not
discover plugins itself in a launch, so a repository's plugins do not load, and it turns off the project's MCP
servers by name (a project server with the name of one of yours turns yours off too; the application's log says so).
Plugins enabled by an organisation's managed settings cannot be switched off this way. The test driver and the
end-to-end tests run without your configuration, so the tests do not depend on what is installed on the workstation.

Your own customisations are yours to manage. The application does not police the plugins, hooks, skills and mods you
install for yourself, for example Anthropic's Blast Radius approval gate: they run next to the application's own
guards, and one that also intercepts commands, asks for approval or opens remote sessions can collide with them, for
example by asking twice or by taking a remote session past the application (your `tmux` skill, say). Be aware of what
you have installed. A project cannot switch off the application's hooks in Claude Code: when its
`.claude/settings.json` or `.claude/settings.local.json` sets `disableAllHooks: true`, the launch turns the hooks back
on (it sets `disableAllHooks: false` in its own settings, which outrank the project's). When you set
`disableAllHooks: true` in your own Claude Code settings, the launch keeps your choice: no hook runs, the application's
included, and the tab shows the launch as not guarded. Copilot CLI has no setting a launch could use against a
repository's `disableAllHooks` (in `.github/copilot/settings.json`, its `.local` file or the Claude Code files above):
in a folder Copilot trusts, and an interactive launch always trusts its working directory, the application's hooks do
not run, the tab's launch warnings name the file, and the tab shows the launch as not guarded. Broad permissions and `bypassPermissions` mode do
not weaken the guards: the application's pre-tool hook still refuses what it refuses (both checked with Claude Code
2.1.341).

The instructions tell the agent to use `tmux_web_open` for a
system's web panel; whether both CLIs do so unprompted is checked by the `web` case of
`partnerit-app/tests/e2e-agents.sh`, which has not been run yet.

When the CLI ends by itself (for example after `/exit`), its launch ends the same way, leaves the sessions panel, and
the audit log records how it ended (`agent_stop_reason` with the exit code); after a clean end (exit code 0) its tab
closes by itself, after any other end the tab stays with the last screen and says how the agent ended. The launch
follows the working directory the CLI reports with its hook events (for example after Copilot CLI's `/cd`): the change
is recorded in the audit log and a held command of the agent's own shell is measured in the directory it would run in;
the bar above the agent's terminal, the tab's tooltip and the Sessions panel show the current directory.

Tested in the window with a stand-in CLI and one real run per CLI that connects over SSH
(`partnerit-app/tests/e2e-window.sh`), and without the window with both real CLIs
(`partnerit-app/tests/e2e-agents.sh`); Linux only. The window gives its agents the RDP and VNC tools (its pages for both
are built, see `tmux_rdp_*` and `tmux_vnc_*`).
</details>

<details>
<summary><b><code>tmux_ssh_*</code></b>: what is built and tested</summary>

The tools work without the window (`partnerit-ssh`): `ssh` runs in a terminal of the application's terminal core,
the questions of `ssh` and `su` (password, code, host key) go to the application's password endpoint (`partnerit-askpass`),
one conversation holds a session at a time (others get a twin session or wait), destructive or risky commands are held
for the user's approval (see the approval gate) and commands with secrets are refused before they are sent, every call,
command and refusal is in the audit log. Tested against a local sshd container, including a differential test against
the original `tmux.sh`.

The terminal protocol is tested over `ssh` on the login shells bash, zsh (plain, with a two-line theme, and with a
right-hand prompt — `RPROMPT` — which is judged by the text left of the cursor and needs no configuration), dash, mksh,
ksh93 and BusyBox ash (`partnerit-app/tests/sshd-shells`, `crates/term-proto/tests/shells.rs`), while fish and
tcsh are refused with a request to the user to switch to bash. Unix only (the password endpoint is a Unix socket),
tested on Linux.

In the window the tools run after the login and end with it (logout, revocation, closing the window): the questions of
`ssh` and `su` appear in the window's password window (the host key is accepted or refused with buttons, a typed
password goes only to `ssh`), and every call is checked against the login. Agents started from the window use them.
The user pauses the agents on a session in the sessions panel; a takeover of the lease by the user is not built.
</details>

<details>
<summary><b><code>tmux_rdp_*</code></b>: what is built and tested</summary>

The client library works against xrdp (`partnerit-rdp` on IronRDP: TLS with the certificate decided by fingerprint and the
handshake signatures verified, credentials asked for only after the certificate is trusted, the desktop image and a
stream of changed regions, resize, mouse, keys, key combinations and Unicode text, clipboard text both ways, a directory
as a drive confined to that directory, disconnect and end of all sessions; test against a local xrdp container
`crates/rdp/tests/xrdp.rs`, Linux only).

The `tmux_rdp_*` tools (`partnerit-rdp-tools`: connect with the certificate and password asked of the user, screenshot with
the coordinate grid (a picture over 2 MiB is refused with a request for a smaller region, for RDP and VNC alike), click, move, scroll, type, keys, PowerShell through a worker with its log, files through a private
per-session share, pause and resume, leases between conversations, the approval gate for destructive input and
commands, secrets refused and redacted, audit records) work in the test driver against the xrdp container
(`partnerit-app/tests/e2e-rdp.sh`). The PowerShell worker (`agent.ps1`, started with Win+R) is tested only with a
shell stand-in in the container, never on Windows; Windows was exercised only in the technical spike.

In the window (work package 2.3, in progress): the tools are registered for the window's agents with the window's
approvals and incident sink; the certificate question and the password go to the page as the `rdp-prompts` event and
come back through `rdp_prompt_answer`, never through the agent; the sessions panel gets RDP rows (`kind: "rdp"`) with
pause, resume, takeover by another of the window's agents and disconnect; the desktop goes to the page as changed
rectangles (raw RGBA for small ones, JPEG for larger ones, at most three unacknowledged) and the user's mouse and
keyboard come back only while the user has paused the agents; the end of the login and closing the window end every
RDP session. This logic is tested against the xrdp container (`cargo test -p partnerit-app rdp`).

The page side is built: the certificate and password questions, the RDP rows of the sessions panel and the desktop view
(see "Remote desktops" under "How to use it"). Tested in the window against the xrdp container
(`partnerit-app/tests/e2e-window.sh`, case `rdp`: the two questions answered in the page, the row, the desktop drawn
while the agents have control and nothing the user types sent then, control taken, keys and a click that reach the X
session, control given back, the session disconnected) and in the preview with a fake desktop stream (every view in
the light and dark theme, in Polish, at a small window and at twice the text size, and the keyboard checks).
</details>

<details>
<summary><b><code>tmux_vnc_*</code></b>: what is built and tested</summary>

The client library works against a local VNC server (`partnerit-vnc` on `vnc-rs`: VNC authentication or none, screenshot and
damaged regions, pointer, keys, text and key combinations, text clipboard, desktop size changes; it refuses a
non-loopback address unless told otherwise, because VNC is not encrypted; tested against TigerVNC in a container,
`partnerit-app/tests/vnc/`).

The `tmux_vnc_*` tools (`partnerit-vnc-tools`, sharing the grid, key names, guard, approval gate, redaction and leases with the
RDP tools through `partnerit-desktop-tools`: connect with the password asked of the user, screenshot with the coordinate grid,
click, move, scroll, type, keys, pause and resume, leases between conversations, destructive typed lines held for
approval, secrets refused, audit records; no command channel, no files and no clipboard tools) work in the test driver
against TigerVNC, directly on loopback and through an SSH tunnel that the application opens with `ssh` for a remote
server (`via`; `partnerit-app/tests/e2e-vnc.sh`). The tunnel's local end is a Unix socket in the application's private
runtime directory, so other accounts on the workstation cannot connect to it (tested on Linux). On Windows it would stay a
port on 127.0.0.1, because Windows' OpenSSH does not forward to Unix sockets, but the SSH layer does not run on Windows
yet. Servers that need VeNCrypt or TLS are not supported.

In the window (work package 3.3, in progress): the tools are registered for the window's agents with the window's
approvals and incident sink, and `via` opens its tunnel through the window's SSH layer (its host-key and password
questions are the usual SSH questions); the VNC password goes to the page as the `vnc-prompts` event and comes back
through `vnc_prompt_answer`, never through the agent; the sessions panel gets VNC rows (`kind: "vnc"`) with pause,
resume, takeover by another of the window's agents and disconnect, and a row for the SSH tunnel (`kind: "tunnel"`);
the desktop goes to the page as changed rectangles with the same transport as RDP (raw RGBA for small ones, JPEG for
larger ones, at most three unacknowledged) and the user's mouse and keyboard come back only while the user has paused
the agents; the end of the login and closing the window end every VNC session and close its tunnel before the SSH
sessions end. This logic is tested against TigerVNC containers, directly and through a real SSH tunnel
(`cargo test -p partnerit-app vnc`).

The page side is built: the password question, the VNC and tunnel rows of the sessions panel and the desktop view (see
"Remote desktops" under "How to use it"). Tested in the window against the TigerVNC containers
(`partnerit-app/tests/e2e-window.sh`, case `vnc`: a direct connection with its password typed in the page, the row with
its warning, the desktop drawn while the agents have control and nothing the user types sent then, control taken, a
click and a typed command that reach the desktop's terminal, control given back, the session disconnected with its
end in words; then a connection through an SSH tunnel with the tunnel's SSH questions, its row with the tunnel inside,
and its disconnect) and in the preview with a fake desktop stream (light and dark theme, Polish, a small window, twice
the text size, and the keyboard checks).
</details>

<details>
<summary><b>Sessions panel</b>: what is built and tested</summary>

SSH, RDP and VNC sessions (a VNC session with its SSH tunnel) and the agents of the window. A side panel of the window (the
"Sessions" button with a count) lists every SSH session with its host, system, account, state, the agent tab that holds
it and when the lease runs out, its running background jobs and the last command with its result; the commands' output
is not shown.

Per session: Watch opens the terminal in a tab, read-only while agents may use it; Pause agents makes every tool that
sends something (`run`, `start`, `keys`, `send_raw`, `su`, `stop`, `clean`, `connect`) and the job tools (`jobs`,
`log`, `wait`, which type into the terminal too) refuse with `paused_by_user` while status, sessions and capture keep
working, and the tab then takes your keys; Hand back lets the agent go on (its next command checks the prompt again and
an approval given before the pause is withdrawn); Disconnect asks for confirmation and ends the session whoever holds
it. Background jobs leave the bar when a tool result (`tmux_ssh_jobs`, `_log`, `_wait`, `_stop`) shows them ended.

Tested in the window against a local sshd container with two test conversations
(`partnerit-app/tests/e2e-window.sh`, case `sessions`) and in `partnerit-ssh` (`crates/ssh/tests/pause.rs`).
</details>

<details>
<summary><b>Audit view</b>: what is built and tested</summary>

Every tool call, held and approved command, session event, agent launch and detected secret, with the integrity of the
log. The window's "Audit" button opens a full-width table of the records of this workstation's audit log, newest first,
with the time, who (an agent as its CLI and a short conversation id, `User`, or `Application`), the session, the kind in
words, the summary and the outcome.

Filters: agent, session, kinds, outcome (ok, failed, refused, held), text in the summary and a time range; "Load older"
pages back (a page reads from the end of the file, so a large log opens as fast as a small one), and new records appear
on top while the view is open (it asks about once a second and the window answers from memory when nothing was
appended); scrolled down, they wait behind a button. A row opens to every field of the record and its raw JSON. A
detected secret is marked and shown with its rule, route and what it reached, never with text (the record has none).
The integrity line shows the verification of the hash chain in the background (record count and head, or the first
damaged record); "Verify again" repeats it. The sessions panel's Audit actions open the view for a session or an agent.

Reads the local file only; the records of every device are on the server's `/audit` pages. No export. Tested in the
window against a local sshd container (`partnerit-app/tests/e2e-window.sh`, case `audit`) and in unit tests (a
generated log of 100 000 records).
</details>

<details>
<summary><b>Approval gate</b>: what is built and tested</summary>

Works without the window (`partnerit-gate`, `partnerit-approvals`). A destructive or risky command sent through `tmux_ssh_run`,
`tmux_ssh_start`, `tmux_ssh_keys` or `tmux_ssh_send_raw`, or run by the agent in its own shell (`rm -r`,
`git reset --hard`, `git push --force`, migrations; caught by the pre-tool hook), is not run: it is held, its impact is
measured read-only (on the server in the same session, or in the agent's working directory), and the agent waits with
`approval_wait`. Only an approval of the user lets the repeated call through, once, for exactly that command,
conversation and session; Cancel, or no answer within 10 minutes, refuses it. A command with a secret is refused, never
held. Holds, measurements, decisions, uses and refused repeats are in the audit log.

Tested with the headless test driver, where a script takes the place of the approval panel, against a local sshd
container and with both CLIs. In the window the approval panel lists the held commands with their origin, the measured
impact and the time left, with Cancel as the default and Approve; the entry point shows how many are waiting, and holds
still pending when the login ends are cancelled.
</details>

<details>
<summary><b>System identity</b>: what is built and tested</summary>

In progress: the registry library works (`partnerit-systems`: matching of a host, a changed key reported and never merged, naming and assignment of systems, a local file with a change list for synchronisation) and an SSH connect produces its evidence (the host-key fingerprint read from the known-hosts files, the machine name, the address). In the window every successful `tmux_ssh_connect` records its host in the registry. The registry is shared through the server: each station uploads its systems (name, prefix, area) and hosts (machine name, addresses, fingerprints), and a station that meets a machine already known in another station's system can find that system by the host's fingerprint and attach its host to it, taking over the system's identifier, name, prefix and area and the facts and notes of that machine (`partnerit-feed`: `lookup_host`, `attach_host`; tested against the real server with two stations, `partnerit-app/tests/e2e-registry.sh`). The window is wired to send its registry and knowledge base, to ask the server about every new host and to offer the commands for the dialog (this wiring is compiled, not yet exercised by a window test); the window also has commands to list the local systems and the hosts without a system, to name a new system with the observed host in one step, and to add a host to a system or take it out of one system (they work in the standalone mode too). A host may be in several systems at once: the window's commands add and remove one placement at a time, refuse nothing because of another placement, and leave the notes a host wrote in a system it left stored in that system, hidden while the host is out and shown again when it returns (they are never moved or deleted); the Systems view lists such a host under each of its systems with the others named ("also in"), and the same question adds it to one more system (it names the systems the host is in already, offers only local systems it is not in, and marks a system of the server the host is in already). The question "which system is this host?" is built: a new host is announced by a notification and a count on the Systems tool, never by a dialog that interrupts work; from the notification (or later from the Systems view) the question offers to attach the host to a system the server knows (with the hosts the server takes for the machine, who saw them last, and a warning when another system uses the prefix or a host reported another machine name), to name a new system (name, prefix, area), to assign it to a system of this workstation, or to decide later, after which the host waits under "Hosts without a system". After an attach it shows what happened: whether the system was added or already here, the fields that differ, the facts and notes taken, and the secrets found in the imported description with only their rule, kind and fact. In the standalone mode it says nothing about a server. The knowledge layer records a new host while the connect builds its `knowledge` field, so it is the layer that tells the window (`KnowledgeLayer::on_new_host`); the window's own observer, which runs after the connect, announces only a host the layer did not record. Either way a new host is announced exactly once. Tested in the window against a local sshd container (`partnerit-app/tests/e2e-window.sh`, case `kb`: the connect's announcement, naming a new system from the Systems view, adding the host to a second system and taking it out of the first pass) and in `partnerit-kb-tools` (a connect to an unknown host is announced once, a second connect not at all); the attach and its report were checked only in the preview with fake data

</details>

<details>
<summary><b>Knowledge base</b>: what is built and tested</summary>

In progress: the library works (`partnerit-kb`): read-only collectors defined for Linux, FreeBSD and Windows, the Linux ones verified in Debian and Rocky Linux containers; the fact store with sources and dates, the generated `ARCHITECTURE.md` with a separate notes section, search, the digest and the change list for synchronisation. The knowledge layer (`partnerit-kb-tools`) runs the Linux and FreeBSD collectors on a host through its guarded SSH session with the `kb_collect` tool (visible in the terminal, one audit record per command with the collector id, the user's pause and the lease respected, a time budget, a freshness window, collectors the user switched off skipped); `kb_system`, `kb_search` and `kb_note` read and annotate the knowledge base; `tmux_ssh_connect` returns a `knowledge` field with the digest and the open issues of each system the host is in (a host can be in several; its facts show in all of them, `kb_note` names the system a note is about and is refused without it when the host has several, and the collection switches of the host and of each of its systems apply together). These work in the test driver, against a Linux container; the FreeBSD collectors were not run on a real host, the Windows collectors are not run at all, the window now registers the four tools for the agents it starts (compiled and unit tested, not yet run in a window test) and shows it in the Systems view (the "Systems" tool, Ctrl+Shift+K): the systems with their hosts and the hosts without a system; for each, its generated `ARCHITECTURE.md` (formatted or as plain text, with the time it was written and its file; detected secrets appear only as markers), its notes (an observation told apart from a conclusion, with the author, what it is based on and whether it came from another station; a host's notes grouped by the system they belong to), and the settings of the collection (the collection on or off, each collector with its purpose and whether it needs root, saved only with Save; a host keeps its own switches when it is in systems, and for such a host the tab also shows read-only what is in effect, the union of its own and its systems' switches, with who switched each collector off). A host in the list is shown under each of its systems; it can be added to another system there or taken out of each of its systems (its notes in that system stay stored, hidden while it is out, and show again when it returns), and a host without one gets the question above. Tested in the window against a local sshd container (case `kb`: the lists, the document of a new system, one collector switched off and saved, a note of the host, a second system for the host, and after it is taken out of the first the note hidden and that system's switch no longer in effect) and in the preview with fake data. The window opens the knowledge base and sends its change list to the server; facts and notes taken from another station through an attach are marked with their origin and are not sent back

</details>

<details>
<summary><b>Open issues</b>: what is built and tested</summary>

The library and the agent's `bd` tool work in the test driver (bundled `bd` 1.3.4, databases per system, area and
workstation, a write queue per database across conversations, allowed commands, the author of each change is its
conversation, secrets refused, event journal reading); agents started from the window get the tool, with the databases
below the application's data directory. The window uploads the Beads journals of its databases with the
synchronisation, and the server shows the issues on its `/issues` pages; the issue panel in the window is not built yet.
</details>

<details>
<summary><b>Secret-leak control</b>: what is built and tested</summary>

The detector library works (`partnerit-secrets`: 42 rules for keys, tokens, passwords in configuration, URLs and command
lines, and Kubernetes `Secret` objects; redaction of whole texts and of a terminal stream with numbered markers
`[REDACTED:<type>:<n>]`; the incident record, which never holds the secret).

Wired to the agents' routes: everything the `tmux_ssh_*` tools return is redacted (also a secret split across two reads
of a job's log), and a command, keys, raw text or `su` purpose with a secret is refused by rule name; Claude Code's and
Copilot CLI's reads of credential files (private keys, `.env`, cloud credentials, `.netrc`, `.pgpass`, kube configs,
keyrings) are denied by the pre-tool hook; their own tools' output is replaced with markers by the post-tool hook
(verified end to end for Claude Code `Read` and Copilot CLI `view`, and for MCP tools in the hook spike; other Claude
Code tools get the replacement too, unverified, and other Copilot CLI tools are only detected); a Claude Code prompt
with a secret is blocked, a Copilot CLI one only detected; a tool output too large to check (over 4 MiB) is withheld
from the model with a notice to read it in smaller parts, and recorded as an "unchecked: too large" incident (the
withholding is tested with the hook helper, not yet in a run of either CLI), while a too-large tool request or prompt
is refused; the terminal's last lines quoted by the SSH tools' errors, status and audit records are cut from the
redacted screen, so one line of a key block is shown as the key's marker; the audit log redacts its free-text fields.
An agent is not started when its hook helper comes from a different build than the application (the error names both
protocol versions and says to reinstall or rebuild).

Every case is an incident in the audit log, with its rule, route, position and whether it reached the model. The
visible terminal shows output unredacted. The window keeps every incident of the device in a private file with its
state and has an Incidents button with the count of open ones: a list (time, who, where, rule, what the secret reached,
how often, state) in which you Confirm (a real leak) or Dismiss (not a secret) an open incident once, with your name and
the time, written to the audit log and sent to the server; a new incident appears while the list is open. The
manager's report is the server's page `/incidents/report`.
</details>

<details>
<summary><b>Server</b>: what is built and tested</summary>

The login server works (password + TOTP, roles, devices, ticket lifetime, revocation). The synchronisation transport
works: the server takes batches of items per stream from a device (`POST /api/sync/batch`, with the read endpoints
`/api/sync/{items,flags,state}`) and the application's queue and uploader (`partnerit-sync`) send them, taking their position
only from the server's answers; the producers exist as a library (`partnerit-feed`: the audit log, the Beads journals, the
secret incidents and the knowledge-base change list feed the queue, tested against the server).

The window runs them after the login: its audit log, the Beads journals of its databases and the incidents with your
decisions go to the server, through a queue on the workstation that survives a restart and an outage of the server; the
bar shows the state (up to date, sending, offline, stopped by the server, problem) with the number of items waiting,
and a panel with the counts per stream, the last time something was sent, the reason in words and Send now. The window
also sends the knowledge-base change list and the registry of hosts and systems.

The pages for people are built on that API (see "Pages of the server" below): sign-in and first-login setup, incidents
with a printable report, audit records with the state of each device's chain, issues, the knowledge base with the
registry of systems, synchronisation flags, users, devices and the lifetime of the offline ticket. They were checked in
headless Chromium with preview data, in the light and the dark theme, in a narrow window, at 200 % text size, with
forced colours and in Polish; other browsers and screen readers were not checked. Their data side: read models of the
five streams and a role-checked API under `/api/manager/` (see "Manager API and read models" below), tested through the
real intake.
</details>

## How to use it

Status: in progress. The window works in a work mode, "standalone" or "server" (see "Work mode" below); in the server mode
it logs in against the server and shows the terminal panel (several shell tabs, kept alive
by the terminal core) only while you may work. A step-by-step walk through one session (agent in a terminal → guarded SSH →
approval → audit) is not written yet; the parts below describe each piece.

**Work mode.** At the first start the window asks for the work mode,
before the login screen, and starts no work until you choose; an installation that already has a server address asks
too. The screen shows two tiles, "Standalone" and "Multi-user (server)", each with a drawing and what the mode means;
choose one (Tab, then the arrow keys or Space) and press Continue (or Enter), and the application restarts in that mode.
Later the mode is changed in the settings: in the workspace open the menu at the end of the top bar (the account menu;
in the standalone mode the button there reads "Standalone") and choose Settings, on the login screen press Settings
under the form. The work mode is the first setting: two radio buttons with the mode in use marked. Choose the other one
and press "Change the mode…"; a question names the new mode and says what ends and what happens to the data, with the
keyboard on Cancel, and only "Change and restart" changes anything. "Server" is the mode described below: the login against the server, the synchronisation, the registry of the
organisation. "Standalone" needs no server: no login, no ticket, no stored token, no request to any server (no
synchronisation, no registry lookup), and the workspace opens directly; terminals, agents, the tools, the approval gate,
the audit log, incidents and the knowledge base work as in the server mode. Each mode has its own data: the server mode
keeps its directory, the standalone mode records everything (audit log, incidents, knowledge base, systems registry,
Beads databases) in the subdirectory `standalone/` of the application's data directory, and none of it is ever
uploaded. The choice is stored as `work_mode` in `settings.json`; changing it later ends every terminal, session and
agent as closing the window does (the stored login stays), writes the record `work_mode_changed` (`from`, `to`) to the
audit log of the mode being left (in the server mode only while you are logged in) and restarts the application in the
new mode. The environment variable `PARTNERIT_WORK_MODE` (`standalone` or `server`) overrides the file and pins the mode: the
window cannot change it (the settings show the mode read-only and say that the variable sets it), which is how an
organisation keeps `server`; any other value is ignored and reported on the first-start screen and in the settings.
In the standalone mode the window shows nothing of the synchronisation: no indicator in the status bar, no panel, no
notification, and Ctrl+Shift+Y is not a shortcut (the key goes to the terminal).

**Server address.** The login screen has a field for it: `https://…`, or `http://` only for `localhost`, `127.0.0.0/8`
and `::1`. It is saved in `settings.json` in the application's configuration directory (not in your home root; on Linux
`~/.config/pl.partnerit.app/`) and can be edited only while logged out. The environment variable `PARTNERIT_SERVER_URL`
overrides it; the field is then read-only.

**Logging in.** "Log in" opens the system browser on the server's page; there you enter the password and the TOTP code
(the application never sees them) and the browser returns to the application. "Cancel" stops the wait. The refresh token
is kept in the system key store (Secret Service on Linux, Credential Manager on Windows, Keychain on macOS). Without a
usable key store (Linux without a Secret Service) it stays in memory only: the login screen says so, and you log in at
every start; the token is never written to a file. At the next start the ticket renews itself without the browser.

**While you work.** The ticket renews in the background. A failed renewal shows a quiet status line. When the ticket has
expired and the server cannot be reached, new terminals are refused with "login required", the open ones keep running,
and the application retries for ten minutes; then every terminal ends and the login screen says why. The same happens at
once when an administrator revokes you or the device ("An administrator has ended your access"). "Log out" (in the
account menu, under the account's id and roles) ends every terminal, deletes the stored token and shows the login
screen. Closing the window ends every terminal too, but keeps the stored token, so the next start needs no browser.

**Offline.** With a valid ticket and no server you work until the ticket's term (24 hours by default, set by the manager).
With an expired ticket and no server the login screen says that the server is needed.

**Development.** The Cargo feature `dev-no-login` skips the login (no account, no log out button); a development build
keeps its files and its login in memory under the temporary directory and does not touch the system key store. A
release build without that feature always asks for the login.

```bash
partnerit-app/sidecars/fetch.sh                      # download and verify bd for this platform
scripts/run-limited.sh partnerit-app/sidecars/build-core.sh   # build the terminal core (see "Building and testing")
cd partnerit-app/ui && npm install && npm run build  # the page (also: npm run check:i18n)
cd .. && ../scripts/run-limited.sh cargo run -p partnerit-app --features dev-no-login   # development window
```

A development build loads the page from the Vite dev server (`npm --prefix ui run dev`, port 5173) and keeps its files,
the core's socket and the files of the terminals' programs in a private directory under the temporary directory, so it
leaves no state in your home. For a window that uses the built page without the Tauri CLI, add the feature `custom-protocol`.

**Trying the whole thing on one workstation.** The commands are under "Try it on one workstation" at the top: the
first-start choice, the login, the synchronisation and the server's pages, with Docker for the server's database. A
debug build without `dev-no-login` behaves like the installed application, but keeps its files under the temporary
directory (`partnerit-dev-<user>/app`) and its login in memory, so it asks for the work mode at its first start and for the login
at every start. It finds `bd` in `partnerit-app/sidecars/bin/` and the terminal core next to its own executable (the
build copies it there from `sidecars/bin/`), which is why `sidecars/fetch.sh` and `sidecars/build-core.sh` run first.

Sign in to `http://127.0.0.1:38493/login` in a private browser window as `manager` (`npm run preview:pages -- code manager`)
to see what the window uploaded: the new device under `/admin/devices` right after the login, and its records under
`/audit` once there is something to record. A login and a plain shell tab record nothing; "Start agent" does (the
records `agent_launched` and `agent_stopped`), and so do the tool calls, approvals and incidents of an agent's work.
The made-up data of the preview is in the same views, so filter by the new device. The preview and everything uploaded
to it are removed when the preview stops.

### The window

Status: works in the window on Linux (WebKitGTK 2.54): the window's self-test runs it there, and its look was checked
in the preview, in headless Chromium in every variant and in WebKitGTK's test browser in the dark theme. Not yet
checked: WebView2 (Windows), WKWebView (macOS), an older WebKitGTK, a screen reader.

The terminal is the content; the rest is a thin frame around it.

One window per user session: a second start of the installed application shows and focuses the first window and exits
(on Linux this uses the D-Bus session bus; without one, a second window starts, but its tools do not, because the audit
log and the stores are locked by the first). Development builds and the self-test have their own guard, so they never
hand over to an installed application that is open.

The page runs under a Content-Security-Policy (`app.security.csp` in `partnerit-app/src-tauri/tauri.conf.json`): only
its own scripts and styles, no remote content, no `eval`, no forms; the only network access is the application's own
IPC. Inline `style` attributes are refused; the one inline-style exception is the `<style>` elements that the terminal
widget (xterm.js) writes. The window's self-test fails a step in which the page violates the policy. The policy is
embedded in the built page, so it does not apply to the development server (`tauri dev` loads the page from Vite).

- **Top bar.** The tabs (a shell, an agent, a view of an SSH session, the desktop of an RDP session), the tools in two groups (New terminal and Start
  agent; then Approvals, Sessions, Audit, Incidents and Systems, each with a count when there is something to see) and the
  account menu (the account's id and roles, the keyboard shortcuts, Settings, Log out). In the standalone mode there
  is no account: the button in its place reads "Standalone", and its menu has the keyboard shortcuts and Settings,
  without Log out. When the tabs do not fit, the tabs that
  are not selected shrink to their icon and the first few characters of their title, and then the strip scrolls
  (the wheel or Ctrl+Page Up/Down); an end of the strip with more tabs past it fades out. The selected tab keeps its
  whole title and its close button and is scrolled into view (a title longer than the whole strip is shortened; the
  full title is in the tooltip). In a small window at a large text size the strip keeps room for the selected tab and
  the toolbar wraps its tools onto more rows; no tool is cut off.
- **Work area.** The terminal of the selected tab. A bar above an agent's terminal says whether the launch is guarded
  and in which directory the agent works now (it follows the CLI, for example after Copilot CLI's `/cd`; a long path
  is shortened before its last directory, and the tooltip has the whole path and where the agent was started; the
  Sessions panel shows both in full). When the agent's CLI ends by itself with exit code 0 (for example after
  `/exit`), its tab closes and the terminal shown next takes the keyboard; if you were looking elsewhere, a
  notification says so. When it ends any other way (an error code, a signal, a lost terminal service), the tab stays
  with the agent's last screen, the bar says how it ended and offers "Close tab", and the tab is marked in the strip;
  if you were looking elsewhere, a notification with "Show the tab" stays until you look at the tab or close it. A
  bar above a view of an SSH session says whether your keys are sent (only while you have paused the agents). Audit, Incidents and Systems open over the terminals as a full view; the terminals keep
  running behind them. Systems lists the systems and hosts on one side and the shown one on the other (in a window
  narrower than 70 em, one of the two at a time, with a button back to the list). Approvals, Sessions and Synchronisation open as a side panel, one at a time: beside the terminal in a
  wide window, over it in a window narrower than 70 em (1120 px at the default text size).
- **Status bar.** A line when there is something to know (for example a failed renewal of the login), the
  synchronisation state with the number of items waiting (server mode only; the standalone mode has no
  synchronisation and shows nothing of it), and the list of shortcuts.
- **Settings.** A dialog, opened from the account menu or from the login screen. Its first setting is the work mode
  (see "Work mode" above).

A question of `ssh` or `su` is a dialog that says what is asked and for which server: the account's password, the
passphrase of a key, the server's own question (which may be a one-time code) or the `su` password with its purpose.
What you type is masked and goes only to `ssh`. A host-key question shows the fingerprint and has exactly two buttons,
Refuse and Accept the host key, and no text field; the keyboard starts on Refuse, and closing the dialog cancels the
question. A notice that needs no answer (touch the security key) does not stop your work.

### Remote desktops (RDP and VNC)

When an agent connects to a Windows server, the window asks you, never the agent. A certificate the window has not
seen shows its fingerprint with two buttons, Reject and Trust the certificate; the keyboard starts on Reject. A certificate that changed
since you trusted it says so first, shows the trusted and the presented fingerprint one above the other, and makes
Reject the main button; trusting the new one is marked as dangerous. The password question shows the account (with its
domain) as text you cannot change and has one masked field; the password goes only to the RDP client. Escape cancels
the connection attempt. An SSH question that is open at the same time is answered first.

An RDP session has its own row in the Sessions panel: the server's name, "Remote desktop", the desktop's size, who
holds it and whether you or the agents have control. Its actions are:

- **View desktop** opens the desktop in a tab of its own. The desktop is scaled down to fit and never up; a bar above it
  says who has control, and while the agents have it a marker shows where their pointer is. Nothing you type or click
  is sent then.
- **Take control** (also in the desktop's bar, or Ctrl+Shift+D in the desktop's tab) pauses the agents: from now on your
  mouse, wheel and keyboard go to the session, and the agents' input is refused. The bar, an outline around the
  desktop and a mark on the tab say that you have control. Tab and the other keys go to Windows; keys the local system
  would catch are sent with the keys of Microsoft's Remote Desktop client: Ctrl+Alt+End for Ctrl+Alt+Del, Alt+Home
  for the Start menu, Alt+Page Up and Alt+Page Down to switch programs. The bar also has buttons for Ctrl+Alt+Del,
  Win+R, Alt+Tab and Ctrl+Shift+Esc.
- **Give back control** (or Ctrl+Shift+D again) lets the agents go on. Keys still held are released.
- **Hand to an agent** gives the session to another agent of the window (shown only when there is one).
- **Disconnect** asks first, then ends the session; its desktop tab says that the session ended, and why, and offers to
  close.

When an agent connects to a VNC server, the window asks you for the VNC password, never the agent. The question names
the server and, for a connection through an SSH tunnel, the SSH end it runs through; a direct connection carries a
warning that VNC encrypts nothing. Classic VNC passwords count only their first 8 characters, which the field says. An
Apple Remote Desktop server shows the macOS account the agent named as text, and you type its password. The tunnel's
own questions (the host key, the SSH password) are the usual SSH questions and come first.

A VNC session has its own row with the same actions as an RDP session (View desktop, Take control, Give back control,
Hand to an agent, Disconnect). The row says how the session is protected: through an SSH tunnel (the tunnel is shown
inside the row, with both of its ends; on Linux and macOS its local end is called a private socket on this computer,
and "Socket path" under it unfolds the socket's full path for copying), or with a warning for a direct, unencrypted connection, and a stronger one for a
server without a password. A tunnel whose VNC session is still being set up shows as a row of its own until the
password is answered. Disconnecting a tunnelled session closes its tunnel too. The desktop's tab works as for RDP; the
keys you type are sent as the characters they produce.

A command held for approval shows as a notification and in the count on Approvals. It never opens the panel by itself
and never takes the keyboard from the terminal. In the panel the keyboard starts on Cancel, Approve is never the
default button, and no shortcut approves. A new incident and a change of the synchronisation for the worse show as a
quieter notification. Notifications wait while a dialog is open.

The window follows the system's light or dark appearance, the colours of the terminal included, and there is no switch
for it. With forced colours (a contrast theme of the system) it uses the system's colours. The page sets no text size of
its own, so the size comes from the WebView; the layout holds from a window of 800 × 600 (the smallest the window
allows) to a very wide one, and at twice the default text size. The keyboard model and every shortcut are under
"Tips & Tricks".

### Interface language

The interface is in English unless the language is Polish. The desktop application asks the operating system for the
user's language (on Linux the variables `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and `LANG`, in that order); the server
reads the `LANG` environment variable once, when the process starts. A tag resolves to Polish when its primary
language is `pl` (`pl`, `pl_PL.UTF-8`, `PL-pl`); anything else, including `C`, `POSIX` or an unset variable, gives
English.

To force a language for one run, set the variable for that run:

```bash
LANG=pl_PL.UTF-8 node .output/server/index.mjs                      # server in Polish
LC_ALL=pl_PL.UTF-8 LANGUAGE= ./partnerit-app                  # application in Polish (Linux)
```

There is no language switcher. Text meant for AI agents (MCP tool descriptions and results, generated agent
instructions), audit records and log lines stay in English whatever the language.

## Architecture

```
partnerit-app  (Tauri 2: Rust + Vue 3)
├── window: terminals (xterm.js), RDP/VNC view, sessions panel, approval panel, issues, incidents
├── Rust libraries: identity and leases · terminal protocol · command patterns and classification ·
│   gate · audit · SSH / RDP (IronRDP) / VNC · MCP server · knowledge base · Beads · secrets · synchronisation
├── helper programs: mcp-bridge · askpass · hook-bridge
└── sidecar processes: the terminal core `partnerit-core` (built from partnerit-core/) · `bd` (Beads, pinned by version
    and checksum)

partnerit-core  (Rust, a separate process, the window's child)
└── pseudo-terminals · screen models · attach streams and events over one private Unix socket

partnerit-server  (Nuxt 4 + Drizzle + PostgreSQL)
└── OAuth 2.0 authorization server · users and roles · synchronisation intake · manager views
```

The tree is the target layout: the issues panel of the window is not built yet (see "Features").
The terminal core, `partnerit-core`, is the project's own ([`partnerit-core/README.md`](partnerit-core/README.md), protocol
in [`partnerit-core/PROTOCOL.md`](partnerit-core/PROTOCOL.md)). The window starts it when you may work, as a child process
on a socket of its own (`$XDG_RUNTIME_DIR/partnerit/core/<pid>.sock`), with a pipe as its standard input. Logging out and
closing the window stop it, and it ends every program of its terminals. If the window ends any other way (a crash, a
kill), the pipe closes and the core does the same by itself. It keeps nothing on disk, so the next start has nothing to
clean up, and two windows never share a core.

An agent is an ordinary CLI program in one of the application's terminals. At launch it receives an MCP server
configuration, hooks and instructions generated for that one launch, so it sees the application's tools the same way
it sees built-in ones (`web_search`, file reading). The application has no agent loop of its own.

The behaviour of the guards is a port of proven code (the `tmux.sh` and `rdp.sh` drivers and the `blast-radius` and
`ai-sesje` mods); a test on a shared corpus keeps the patterns consistent with the original. Where the
port is deliberately stricter, the difference is listed with its reason and the test fails on any difference that is
not listed. It refuses destructive commands in any order and form of their options (`rm -r -f /x`, `rm /x -rf`,
`rm --recursive /x`, `iptables -t nat -F`, `chmod 777 -R /`), with quoted operands (`rm -rf "/x"`) and under other
names of the same program (`ip6tables`, `mke2fs`, `deluser`, `spsv`, `rd /s` under `cmd /c`). In PowerShell, a `-WhatIf`
or `shutdown /a` exempts only the command whose own parameter it is: not another statement, another pipeline stage, a
command after a single `&`, or a `-WhatIf` inside a quoted string or a comment.

### Protection limits

The guards protect against a mistake of a cooperating agent, against typing a command into the wrong prompt, against
conversations interfering with each other, and against credentials passing through the model. They are not a security
boundary against a hostile agent with its own shell or against the user: the agent runs under the user's account, and
the terminal core has no authentication of its own. A launch without working guards is visible in the application and
to the manager. An agent started from the window also runs with your own plugins, hooks, skills and MCP servers
(owner's decision, 2026-12-10); the application does not check what they do, and one of them can reach a server or a
browser past the application's tools, leases and audit.

An interactive Claude Code launch from the window keeps its session where Claude Code always does, in your own
configuration: the transcript under `~/.claude/projects/`, a line in `~/.claude/history.jsonl` and a project entry in
`~/.claude.json` (owner's decision, 2026-12-10: it is your own CLI and account). Interactive Claude Code has no option to
turn session saving off. These files are outside the application's secret redaction and audit, so a secret the agent
saw before it was redacted for the model can stay there. Headless launches (`-p`) are run with
`--no-session-persistence`, and Copilot CLI uses a directory of the application (`COPILOT_HOME`).

Copilot CLI writes its session log into that directory while it runs, and the log keeps a tool's output as the tool
returned it, before the application's hook replaced a secret with a marker (seen with Copilot CLI 1.0.124). The
directory belongs to the launch: it is in the application's runtime directory (`$XDG_RUNTIME_DIR/partnerit/launches/`),
readable only by you, and it is removed when the launch ends. When the application itself ended without removing it
(a crash), the next start removes it. Copilot is started with `--sync-session=off`, so the session history is not
copied to your GitHub account either. Copilot's own export commands (`/share`) write wherever you tell them to, outside
the redaction. The application neither reads nor stores a CLI's event stream (`--output-format json`).

## Building and testing

Required tools: Rust (cargo), Node.js with npm, Docker or Podman (test targets and the server database). Building the
Tauri 2 window on Linux needs the system libraries `webkit2gtk-4.1`, `gtk3` and `libsoup3`.

Desktop application (`partnerit-app/`):

```bash
cd partnerit-app
sidecars/fetch.sh                         # bd, downloaded and verified (see below)
sidecars/build-core.sh                    # the terminal core; the window's build needs it (see below)
(cd ui && npm install && npm run build)   # Vue front end; the Tauri window embeds ui/dist, so build it first
cargo build --workspace                   # window, libraries in crates/ and helper programs in helpers/
cargo test --workspace                    # library tests, including checksum verification of bd in partnerit-sidecar
(cd ui && npm run check:i18n)             # UI catalogues have the same keys; locale resolution table
```

`sidecars/manifest.json` pins the bundled `bd` with the SHA-256 of each archive and of each executable.
`partnerit-app/sidecars/fetch.sh` downloads it for the current Linux or macOS platform into `sidecars/bin/<target>/`
and verifies it (needs `curl`, `tar`, `python3`, `sha256sum` or `shasum`); there is no script for Windows yet.
After fetching, `cargo test -p partnerit-sidecar -- --ignored` checks the linux x86_64 executable against the manifest.
A new checkout or git worktree has no `sidecars/bin/` (it is gitignored), so it runs `sidecars/fetch.sh` first: the end-to-end
scripts that need `bd` stop at once with "missing partnerit-app/sidecars/bin/<target>/bd: run partnerit-app/sidecars/fetch.sh",
and the `partnerit-beads` and `partnerit-feed` tests that use the real `bd` fail with a message naming the same script.

The terminal core is built, not downloaded. `partnerit-app/sidecars/build-core.sh [<target triple>]` (default: the
host's triple) builds `partnerit-core/`, a Cargo workspace of its own with its build directory in
`partnerit-core/target`, in release mode, and installs the executable as `sidecars/bin/partnerit-core-<target triple>`:
the name Tauri's `bundle > externalBin` expects. `src-tauri/tauri.conf.json` names it as a sidecar, so every cargo build
of the window (also `cargo build --workspace`, `cargo test`, `cargo clippy`) copies it next to the window's executable
(`target/<profile>/partnerit-core`), where the window looks for it, and an installer bundle ships it the same way. The
window's build stops with a message naming the script when the file is missing; run the script again after a change in
`partnerit-core/`. The core has no checksum: it comes from the same build, and code signing of a macOS or Windows bundle
would change it. The tests and the test driver start the core from `sidecars/bin/`, and the end-to-end scripts run the
script themselves. The core runs on Linux; macOS is expected to work and is not verified; Windows is not written yet.
The core's own tests: `scripts/run-limited.sh -- cargo test --manifest-path partnerit-core/Cargo.toml` (from the
repository root).

`scripts/check-release-has-no-test-driver.sh` (in `partnerit-app/`) fails when a default-feature build has
`dev-no-login` or `ui-selftest` turned on, or when the test-only login parts are reachable without `ui-selftest`
(`PARTNERIT_CHECK_BINARY=build` also searches a built executable for them).

### End-to-end tests

Each script below starts what it needs (containers on `127.0.0.1` with visibly fake passwords, removed at the end) and
prints one `PASS:` or `FAIL:` line per assertion. Cases with a real agent cost short model runs; the others are free.

<details>
<summary><b>The window's self-test</b>: <code>tests/e2e-window.sh</code> and <code>tests/e2e-mode.sh</code></summary>

Self-test of the window (no screenshots; the page checks itself through the DOM and prints one JSON object per run):
`tests/e2e-window.sh` (in `partnerit-app/`) starts the server fixture (a PostgreSQL container and the production
build of the server, Docker needed), builds a release window with the feature `ui-selftest`, and runs one process per
case: the real login with a scripted browser (fake account and TOTP secret), the terminal panel steps, logout, a start
with the stored login, a revocation on the server, offline starts with a valid and with an expired ticket. The cases
`mode-choice`, `standalone` and `mode-pinned` run first, in a configuration directory of their own: the first-start
choice (both tiles, nothing chosen in advance, choosing standalone), a start in the standalone mode (no login, a
terminal, nothing of the synchronisation in the page, the settings, a change cancelled and then confirmed) and a mode
pinned by `PARTNERIT_WORK_MODE` (read-only settings); the script then reads `settings.json`, the record `work_mode_changed`
in the standalone audit log, and checks that the standalone run wrote nothing into the server mode's data
directories.

The `ssh` case runs the SSH tools in the window against a local sshd container through a test-only direct tool call (no
agent): the password window, `rm -rf` held in the approval panel (Cancel, then Approve), logout and a second login, and
a search for the typed password in every file of the run. The `sessions` case checks the sessions panel the same way,
with two test conversations: the holder and the last command, the refused second conversation, the job bar, Watch,
Pause, Hand back and Disconnect (`PARTNERIT_E2E_ONLY="sessions"` runs only the named cases). The `audit` case checks the audit
view over the records of real calls (a held command that is cancelled, a command with a fake secret that is refused):
the filters, the expanded row, the secret row without any secret text in the page, a record appended while the view is
open and the integrity line, with the counts compared against the log file by the script.

The `agent` case starts agents with the window's "Start agent": first a stand-in CLI from
`partnerit-app/tests/window/stand-in` (free), then, only when that passes, one short run per real CLI that
connects to the sshd container and runs `uptime`, asserted on the window's audit log (saved outputs in
`partnerit-app/tmp/e2e-window/` are reused; `PARTNERIT_E2E_CLIS` and `PARTNERIT_E2E_FRESH` work as in `tests/e2e-ssh.sh`).

The `incidents` and `sync` cases (free, no agent) run the incidents inbox and the synchronisation in the window: a
refused command with a fake secret becomes an incident that is confirmed or dismissed, survives a restart and is refused
after the logout; the server is stopped and started while the window shows offline and drains, and the server's
database must equal the local audit log, with the decided incident and no fake secret.

The script prints one `PASS:` or `FAIL:` line per assertion and exits 0 only when all pass (several minutes; the window
opens for a few seconds per case). The test browser opener and the file token store exist only in a build with
`ui-selftest`.

```bash
partnerit-app/tests/e2e-window.sh
```

For each case, `partnerit-app/tests/e2e-window.sh` prints which of the platform features the interface can use
the real WebView supports (`# <case>: webview features: yes …; no …`).

`partnerit-app/tests/e2e-mode.sh` tests the real restart after a change of the work mode (no server, no container,
no page logic): with `PARTNERIT_SELFTEST_MODE_RESTART` the self-test build changes its own mode once through the path of the
command `work_mode_set`, and the process that replaces it reports from Rust. It checks standalone to server (the login
screen, `settings.json`, one `work_mode_changed` record in the standalone audit log with a verified chain, nothing left of
the first process, nothing recorded outside `<data>/standalone/`) and server to standalone (the workspace).
</details>

<details>
<summary><b>Agents and tools through the headless test driver</b>: <code>e2e-agents</code>, <code>e2e-ssh</code>, <code>e2e-rdp</code>, <code>e2e-vnc</code>, <code>e2e-web</code>, <code>e2e-gate</code>, <code>e2e-beads</code>, <code>e2e-kb</code>, <code>e2e-secrets</code></summary>

`partnerit-app/tests/e2e-agents.sh` starts Claude Code and Copilot CLI through the headless test driver and
asserts on the application's audit log. It needs both CLIs installed and logged in, and it costs six short model
runs; saved outputs are reused unless `PARTNERIT_E2E_FRESH=1` is set. Its `web` case asks each CLI to read a web panel of
the test-page container (`partnerit-app/tests/web`, needs Docker and an installed Chromium-family browser) without
naming a tool, and asserts that `tmux_web_open` and `tmux_web_snapshot` of that conversation are in the audit log and
that no browser started from the agent's shell was allowed. `PARTNERIT_E2E_CLIS=` runs no case. The test driver is behind a compile-time feature that
release builds do not contain (`partnerit-app/scripts/check-release-has-no-test-driver.sh`).

Saved outputs of a case (`partnerit-app/tmp/e2e*/<case>/`) are reused only when they were made by the same build and the
same case definition: each case directory holds a `stamp.txt` with hashes of the binaries the case runs (the test driver,
the terminal core, the helper bridges, or the window) and of the script and its assert files (comment-only lines do not
count; an edit to code anywhere in the script or assert file makes all its saved cases stale). Otherwise the script says why,
moves the old outputs aside and runs the case again, which for an agent case is a paid run. Outputs saved before the
stamps existed count as stale. `PARTNERIT_E2E_REUSE=any` reuses stale outputs anyway with a `WARNING` line (to iterate on
assertions on purpose); `PARTNERIT_E2E_FRESH` works as before. The logic is in `partnerit-app/tests/e2e_cache.sh`.

`partnerit-app/tests/e2e-ssh.sh` tests the `tmux_ssh_*` tools the same way against a local sshd container
(`partnerit-app/tests/sshd`, published on 127.0.0.1 only, visibly fake passwords, removed at the end; needs
Docker). The driver answers the password window from a script file. Driver-only cases without an agent are free
(`PARTNERIT_E2E_CLIS= partnerit-app/tests/e2e-ssh.sh` runs only them); the agent cases cost two short model runs per
CLI. `cargo test -p partnerit-ssh` runs the unit, container and differential tests (the last needs `tmux` and the original
`tmux.sh`). Its `auth` tests run the login and `su` situations against a real sshd (`partnerit-app/tests/sshd-auth`):
password plus a one-time code, a key with a passphrase, a cancelled or wrong password, a locked account, an expired
password, unknown and changed host keys, `ssh` killed while the window asks, a server that closes the connection, a
closed port, and `su` with a wrong password, a missing account, a `nologin` account, a cancel and `exit`; a
security-key (FIDO) login is not tested (no hardware).

`partnerit-app/tests/e2e-rdp.sh` tests the `tmux_rdp_*` tools the same way against a local xrdp container
(`partnerit-app/tests/xrdp`, with a shell stand-in for the PowerShell worker): a free driver case with two
conversations runs first, then one short agent run per CLI that connects, takes a screenshot and types a marker.

`partnerit-app/tests/e2e-vnc.sh` tests the `tmux_vnc_*` tools the same way against TigerVNC containers
(`tests/vnc`, and `tests/vnc-ssh` for the SSH tunnel): a free driver case with two conversations, directly and through
the tunnel, then one short agent run per CLI that connects, takes a screenshot and types a marker.

`partnerit-app/tests/e2e-web.sh` tests the `tmux_web_*` tools the same way against the test-page container
(`tests/web`, needs Docker and an installed Chromium-family browser): a free driver case with two conversations (new
origins, references, the login with the password given by the user's side, a held Delete, redacted secrets, password
fields in frames and shadow DOM, certificates, the lease, pause and resume, the audit records), then one short agent run
per CLI that opens the container's page. The driver's `web-cases` command runs the free case.

`partnerit-app/tests/e2e-gate.sh` tests the approval gate the same way: a free driver case (hold, measured
impact, Cancel, Approve, single use, a changed session, time-out) and one short agent run per CLI in which a local
`rm -rf` is held by the hook and approved or cancelled by a script that stands in for the approval panel.

`partnerit-app/tests/e2e-beads.sh` tests the `bd` tool on databases in temporary directories (never the project's own
`.beads`): a free driver case (two conversations create ten issues each at the same time, secrets and disallowed
commands refused, the audit log) and one short agent run per CLI that records an issue with the tool and is refused
`bd` in its shell.

`partnerit-app/tests/e2e-kb.sh` tests the knowledge tools against the sshd container with a free
two-conversation driver case (collection, the connect digest, search and notes without connecting, a fake secret
refused) and then one short agent run per CLI that answers the OS version and ports from the knowledge base without
connecting.

`partnerit-app/tests/e2e-secrets.sh` tests secret-leak control against the sshd container: a free driver case
(fake key and token files put into the container at run time, redacted tool results, a token split across log reads,
refused commands, hook payloads of both CLIs, and a search of every output for the fake values), then, only when that
passes, one short agent run per CLI that reads the remote file with `tmux_ssh_run` and a local one with its own file tool.
</details>

<details>
<summary><b>Synchronisation and the shared registry</b>: <code>e2e-sync</code>, <code>e2e-feed</code>, <code>e2e-registry</code></summary>

`partnerit-app/tests/e2e-sync.sh` tests the synchronisation transport against a real server build and a
PostgreSQL container: 1000 queued items over three streams arrive exactly once and in order through a killed
uploader, a batch sent twice and a server restart, and a revoked device stops the upload while the queue keeps its
items. No agent runs, so it is free. `cargo test -p partnerit-sync` runs the queue and uploader tests.

`partnerit-app/tests/e2e-feed.sh` tests the producers (`partnerit-feed`) with the same server: an audit log, a Beads database, a
knowledge base and two incidents are pumped into the queue and uploaded, and the server's database must hold every item
once, in order, with no chain break and no fake secret, also after a process is killed between an enqueue and the cursor write.
No agent runs, so it is free. `cargo test -p partnerit-feed` runs the unit and integration tests (the Beads ones use the bundled `bd`).

`partnerit-app/tests/e2e-registry.sh` tests the shared registry with two stations (two processes with their own
registry, knowledge base, queue and login) against the same server: station A names a system, records a host with a
made-up fingerprint and uploads its facts; station B records the same machine, finds A's system by the fingerprint,
attaches its host, imports the facts and the note and regenerates the document, which must name the system. A second
attach must change nothing, and the imported facts must not be uploaded again. No agent runs, so it is free.
</details>

### Checks of the window's interface

The `kb` case of `partnerit-app/tests/e2e-window.sh` (free, no agent) runs the question about a new host and the Systems view in a data directory of its own: a connect to the sshd container records a new host without opening a dialog; the Systems view lists it without a system and opens its question, which names a new system after refusing a wrong prefix; the view lists the system with its host, shows its document and stores one collector switched off only on Save, and the host shows that switch in effect, named after the system, with its own switches still editable. A note is written about the host (it belongs to its system); the host is added to a second system from its detail and listed under both, then taken out of the first: its note there is no longer shown and the first system's switch no longer applies. One step asserts that the connect was announced by a notification and a count on the Systems tool. The script then reads the registry file (both systems, the host in the second only) and the settings file of the run.

The interface of the window has its own checks, all in `partnerit-app/ui` and none of them opening the window:

```bash
npm run preview:ui                               # the preview at http://127.0.0.1:5174/preview.html
npm run check:contrast                           # colour pairs of both themes against WCAG 2.2 (add -- --verbose for the table)
../../scripts/run-limited.sh npm run screenshots # screenshots, layout and contrast of every page, keyboard checks
```

<details>
<summary>What the preview, the contrast check and the screenshots cover</summary>

- The preview (`preview.html`, `src/preview/`) renders every view and component in its states with a mocked
  application behind it and visibly fake data (`example.test` hosts). It exists only in development: `npm run build`
  ends with `check:no-preview`, which fails when anything of the preview is in `dist/`. Query parameters
  choose the state (for example `?view=audit`, `?panel=approvals&holds=2`, `?dialog=password`; the whole list is
  `VIEWS` in `scripts/preview-shots.mjs`), `lang=pl` gives Polish and `fallback=1` switches every newer platform
  feature off, so that the plain CSS and script fallbacks are what runs (`missing=<names>` switches off only the
  named features of `src/features.ts`). The picture at the top of this file is the preview's `?tab=2&panel=approvals`.
- `npm run check:contrast` measures the colour pairs the interface uses, in the light and the dark theme, against
  4.5:1 for text and 3:1 for boundaries, icons and focus rings. It also fails when a stylesheet uses a colour role
  that no measured pair covers, or when the three blocks that map the roles (light, dark, `light-dark()`) differ.
- `npm run screenshots` starts the preview and a headless Chromium (`/usr/sbin/chromium`, a fresh profile in a
  temporary directory, `127.0.0.1` only) and saves every view to `partnerit-app/tmp/ui-preview/` in each
  variant: light, dark, 800 × 600, 2560 × 1080, twice the text size, fallbacks forced, forced colours and Polish. On
  every page it looks for a sideways scroll, a control outside the window or covered, a control under 24 px, a button
  without a name, clipped text, a tab title squeezed to a sliver, a table column out of line with its heading, a list
  squeezed out of reach, a line of a card set apart from the others, a select that keeps the engine's own look, and
  text below its contrast limit. Then it runs the keyboard checks in the normal and the fallback mode, and a third
  time with the mix of features the Linux WebView has: one tab stop and arrow keys in the toolbar and the tab strip,
  the terminal keeping its keys, Escape and the return of focus for each dialog, panel and menu, the approval panel
  never approving by a key, and the password dialog. It exits 1 on any finding.
  `--only <text>` limits the views, `--no-shots`, `--no-keys` and `--no-lint` skip a part. Each run starts its own
  Vite server on a free port of 127.0.0.1 (`PARTNERIT_PREVIEW_PORT=<port>` chooses one), so runs from several
  checkouts or worktrees can go at the same time.
</details>

### Server

Server (`partnerit-server/`):

```bash
cd partnerit-server
npm install
cp .env.example .env                  # development only; edit the values. In production set them in the process environment
docker compose up -d db               # development PostgreSQL (matches DATABASE_URL in .env.example only after you set its password)
npm run migrate                       # brings the schema up to date; the server never migrates by itself
npm run create-admin                  # first administrator: asks for e-mail and password (hidden), prints the TOTP key
npm run build                         # Nuxt 4, output in .output/
npm run check:i18n                    # the English and Polish catalogues: the same keys and placeholders, every key used, every used key present
npm run check:contrast                # the colour roles of the pages against the WCAG contrast limits, light and dark theme
npm run typecheck                     # Nuxt type check of the server and the pages (vue-tsc, TypeScript 6)
npm run preview:pages                 # the pages with made-up data, English on :38493 and Polish on :38494 (needs Docker; see "Pages of the server")
npm run shots                         # screenshots of every page and state of a running preview, into tmp/shots/ (needs Chromium)
npm run rebuild-models                # empties the read models of the manager views and folds every stored item again
npm run test:e2e                      # PostgreSQL container + production build + login flows, synchronisation, manager API, registry (needs Docker)
NITRO_HOST=127.0.0.1 NITRO_PORT=3000 node .output/server/index.mjs   # run; GET /api/health reports database and schema state
```

Configuration (environment): `DATABASE_URL`, `AUTH_SECRET` (at least 32 random characters, keep it stable: it encrypts
the signing keys in the database), `BASE_URL` (the public address), optional `TRUST_PROXY`, `REFRESH_REUSE_SECONDS`
(default 60) and `LANG`. The built server does not read `.env`. It refuses to start when the secret is missing or a
placeholder, and when the database schema is missing or differs from the build (run `npm run migrate` first).
Behind a reverse proxy set `TRUST_PROXY=true` and make the proxy overwrite `X-Forwarded-For` with the client address
(nginx: `proxy_set_header X-Forwarded-For $remote_addr;`); without that the rate limiter would see the proxy's address
for every client. The limiter is always on, regardless of `NODE_ENV`.

Administrators create users under `/admin/users`; each user gets a one-time invitation link (valid 72 hours), opens it,
chooses a password and enrols the authenticator application. The administrator never sees the password, and the page
shows the link once, in the answer to the request. The desktop application
uses `POST /api/auth/device/register` once per installation, then the standard authorization code flow with PKCE
(`/api/auth/oauth2/authorize` and `/api/auth/oauth2/token`, loopback redirect, the `resource` parameter
`urn:partnerit:api` on every request, scope `openid offline_access`); public keys are at `/api/auth/jwks`.
The authorization endpoint ignores any existing browser session and any `prompt` or `max_age` the client sends: every
authorization shows the login page (naming the device that asks) and needs a new password and TOTP code in that flow, so
a device can only be enrolled by the user typing them. Renewal with the refresh token needs no browser.

### Pages of the server

Everything a person does on the server is a page under `partnerit-server/app/`. The pages are in English or in
Polish by the server's `LANG`, light or dark by the system's setting, and usable with the keyboard alone. Times are
shown in UTC.

| Address | Who | What it shows |
|---|---|---|
| `/login` | everybody | sign-in: e-mail and password, then the code of the authenticator application. Opened by the desktop application, it names the device that asks before anything is typed |
| `/setup` | everybody | first-login setup from the invitation link (password, then the authenticator application with the key to type by hand), and the enrolment of the second factor for an account that has none |
| `/incidents`, `/incidents/<device>/<id>` | all roles | incidents of the secret-leak control with filters, sorting and paging; one incident with the history of its states. An output that was too large to check is shown as "not checked", not as a detected secret |
| `/incidents/report` | all roles | the incidents of a period as a report: totals and tables by state, rule, route, user and system; printable (the browser's print) |
| `/audit`, `/audit/<device>/<number>` | all roles | the uploaded audit records; one record as stored, its place in the device's chain and the break it caused, if any |
| `/audit/chains` | all roles | the state of each device's chain: intact, or broken at which record and why |
| `/issues`, `/issues/<device>/<database>/<id>` | all roles | the Beads issues of every database; one issue with its events |
| `/knowledge`, `/knowledge/<system>` | all roles | systems with their hosts, current facts (and their history) and documents |
| `/knowledge/documents/<document>`, `…/versions/<n>` | all roles | the versions of a generated description (hash and size; the text is not uploaded) and the notes |
| `/knowledge/registry`, `/knowledge/downloads` | all roles | the registry of systems of every station, with the other systems each host is in ("also in", information) and the prefixes used by two systems (collisions); who downloaded which system's description |
| `/flags` | `admin`, `manager` | what the synchronisation intake flagged: a repeat with other content, a break of an audit chain, a refused payload |
| `/admin/users`, `/admin/users/<id>` | `admin` | accounts: create with an invitation, roles, a new invitation, ending sessions, ban, delete, the user's devices |
| `/admin/devices` | `admin`, `manager` | the desktop applications that signed in; revoking one. Deleting a user revokes all their devices and refresh tokens; the devices stay in the list, revoked, with the user shown as absent |
| `/admin/settings` | `admin`, `manager` | the lifetime of the offline ticket |

An `operator` opens the same views as a manager and the server limits them to what the operator's own devices
uploaded. The navigation shows only the views of the signed-in user's roles, but it is not the guard: the server checks
the role on every request, and a page opened without the role says which roles the view needs and which the user has.
The first address after signing in is the users list for an administrator and the incidents for everybody else. The
filters, the sorting and the page of a list are in the address, so a filtered list can be bookmarked and sent to a
colleague.

Looking at the pages without a deployment (needs Docker; everything listens on `127.0.0.1` only and is removed when
the preview stops):

```bash
cd partnerit-server
npm run preview:pages                 # PostgreSQL container partnerit-preview-pg, production build, English on :38493, Polish on :38494
npm run preview:pages -- code manager # address, made-up password and current code of a preview account
                                      #   (admin, manager, operatorA, operatorB, lead, banned)
npm run preview:pages -- rebuild      # after a change: build again and restart the servers, the data stays
npm run preview:pages -- stop         # from another terminal; Ctrl-C in the first one does the same
npm run preview:pages -- --dev        # `nuxt dev` instead of the build (one language: PREVIEW_LANG)
```

The preview loads its data (`tests/preview-data.mjs`) through the real endpoints: accounts of every role and state,
devices, incidents, audit records with a chain break, issues, systems with facts and documents, a registry with a host
in two systems, another station's record of the same machine and a prefix collision, and flags. All of it is made up: hosts are in `example.test`, the passwords are visibly fake.

`npm run shots` (with the preview running) drives a headless Chromium with a fresh temporary profile over every page
and state listed in `scripts/screenshots-manifest.mjs`, signed in as each role, and writes the pictures to `tmp/shots/`
(ignored by git): the light and the dark theme at 1280×800, a 390×844 window, text at 200 %, forced colours, the
Polish server and the print layout of the report. It also checks each page for sideways scrolling, the order of the
headings, landmarks, controls without a label or a name, tables without header cells, raw catalogue keys, text that is
cut off and targets smaller than 24 px (`tmp/shots/checks.txt`), and with `--keyboard` walks each view with Tab and
records the focus order and whether each stop shows the focus (`tmp/shots/keyboard.txt`). `--only <name>` and `--variants <list>` limit
a run; `--strict` exits 1 when a check found something. Run it through `scripts/run-limited.sh`.

### Manager API and read models

The manager's views read two things the synchronisation intake keeps: the raw items (`sync_item`, one row per uploaded
item, untouched) and **read models**, tables folded from those items for filtering, sorting and paging. The intake folds
the items it has just stored in the same transaction (a repeated upload stores nothing and changes nothing; a failure of
the folding is logged and does not refuse the upload). Every model can be dropped and rebuilt from `sync_item` alone:
`npm run rebuild-models`, and `npm run migrate` ends with the same rebuild when the models are missing or built by other
rules, which carries existing data over. The rebuild blocks the intake while it runs (one transaction). The pages of the
server ("Pages of the server" above) read this API and nothing else. The downloads of systems' descriptions by devices
(`registry_download`) are a record of their own, not a model: a rebuild keeps them.

<details>
<summary>The read models, their folding rules and why they are tables</summary>

| Stream | Model (tables) | Folding rule |
|---|---|---|
| `incidents` | `incident`: one row per (device, incident id) | the newest item by number decides the state (`open`, `confirmed`, `dismissed`, with who and when); an incident item the intake refused is a row with `rejected_rule` and nothing else; the marker and the correlation key are not kept; the history of states is read from `sync_item` |
| `audit` | `audit_record`: one row per item | the fields a manager filters by (time, kind, user, device, conversation, system, host, session, tool, outcome); the chain state per device comes from `sync_stream` and the `chain_break` flags |
| `beads` | `beads_database`, `beads_issue`: one row per (device, database, issue) | events merge the issue's fields; a delete hides the issue; an event at or below the database's journal position is ignored; a complete export (`snapshot` ... `snapshot_end` with every part) replaces every issue of the database and sets the position; an export without its end is ignored |
| `kb` | `kb_system`, `kb_system_user`, `kb_host`, `kb_fact`, `kb_note`, `kb_document_version` | facts are kept in every version, the current value of a key is the latest version that is not gone; a host is in every system it has a current placement in (`registry_placement`), so it may be in several; a document version is a regeneration (hash and size) |
| `registry` | `registry_system`, `registry_host`, `registry_placement`, `registry_fingerprint`, `registry_address` | the registry of every station: a system's prefix, area and creator come from its earliest creation (a creation before an attach of another station), its name from the latest rename (a name copied by an attach counts only when nothing else is known); a host's machine name is the latest by time, and each placement (host, system) is the latest change of that pair; fingerprints and addresses are sets. Every rule compares (time, item) and so does not depend on the order in which the stations' uploads arrive. Nothing is merged: one prefix on two systems stays as it is and is reported as a collision; one machine in several systems is the normal case and is reported as information ("also in") |

Why tables and not queries over `sync_item`: the Beads fold and the incident state need the items of several rows and an
order, so a query would repeat the fold on every page view; for audit the rows are one to one with the items, but the
fields live inside a JSON payload, and a manager filters on nine of them, so plain indexed columns are cheaper than nine
expression indexes. The models are small next to `sync_item` (no payloads). Where a view needs the raw items (the history
of an incident, the events of an issue), it reads `sync_item` through an index.
</details>

All routes are `GET`, JSON, version `"v":1`, and need a signed-in user with the second factor. `admin` and `manager` see
everything; an `operator` may call the same routes and sees only what their own devices uploaded; a user without a role is
refused (403), a caller without a session gets 401. A list takes `page` (from 1), `limit` (1 to 200, default 50), `sort`,
`order` (`asc` or `desc`) and its filters, and answers `{v, items, page, limit, total, sort, order}`. A bad parameter (also
an unknown one, a repeated one, a value that is too long) is `400` with a short `message`, an unknown record `404`.
Times are ISO 8601. The comment at the top of each handler under `server/api/manager/` has the full description.

<details>
<summary>The routes under <code>/api/manager/</code> with their filters</summary>

| Path | Filters (besides paging) | Answer |
|---|---|---|
| `/api/manager/incidents` | `state` (open, confirmed, dismissed, rejected), `rule`, `route`, `user`, `device`, `conversation`, `system`, `host`, `from`, `to`, `reached_model`, `reached_host`, `reached_disk` (yes, no, unknown); sort `detected_at`, `received_at`, `state`, `rule`, `route`, `user` | one row per incident: state, who decided and when, rule, route, user, device, conversation, system, host, session, origin, what it reached, occurrences |
| `/api/manager/incidents/<device>/<id>` | | the incident and the history of its states |
| `/api/manager/incidents/summary` | `from`, `to` and the filters above | counts in total and by state, rule, route, user, system |
| `/api/manager/audit` | `from`, `to`, `kind`, `user`, `device`, `conversation`, `system`, `host`, `session`, `tool`, `outcome`; sort `ts`, `received_at`, `kind`, `user`, `device` | the records without their `data`; a refused record is a row with `rejected_rule` |
| `/api/manager/audit/chains` | `broken=1`; sort `device`, `stored` | per device: stored, `continuous_to`, the breaks (number and reason), the head hash |
| `/api/manager/audit/<device>/<number>` | | one record as stored, and the chain break it caused, if any |
| `/api/manager/issues` | `system`, `database`, `device`, `status`, `priority`, `assignee`, `type`, `label`, `q` (title), `include_deleted`, `updated_from`, `updated_to`; sort `updated_at`, `created_at`, `closed_at`, `priority`, `status`, `title`, `assignee`, `id` | the issues of every database |
| `/api/manager/issues/<device>/<database>/<id>` | `page`, `limit`, `order` page its events | one issue, its database's journal position and its events (the database id has a colon: percent-encode it) |
| `/api/manager/knowledge/systems` | `q` (part of the id); sort `last_seen_at`, `first_seen_at`, `system_id` | systems with the number of hosts, current facts, documents and notes, and from the registry their `name`, `prefix`, `area` and `collision` (true when another system uses the prefix; null and false when the registry has no such system) |
| `/api/manager/knowledge/systems/<system>` | | the system, its hosts (with `machine_name`, `addresses` and `fingerprints` from the registry), the first 100 current facts and its documents |
| `/api/manager/knowledge/registry` | `q` (part of the name, prefix or id), `collisions=1`; sort `last_seen_at`, `first_seen_at`, `name`, `prefix` | the registry: systems with name, prefix, area, creator, hosts (machine name, addresses, fingerprints, and `system_ids`: every system the host record is placed in), `shared` (another station's record of the same machine, by fingerprint and name, placed in another system: information, not a collision; a clone with another machine name is not one) and `collision` (the same prefix on two systems, with both identifiers) |
| `/api/manager/knowledge/downloads` | `system`, `device`; sort `at` | who downloaded which system's description, from which device, when |
| `/api/manager/knowledge/systems/<system>/facts` | `host`, `key`, `prefix`, `q`, `history=1`, `include_gone=1`; sort `key`, `collected_at` | the current value of each key (or every stored version) with its command and date |
| `/api/manager/knowledge/documents/<document>` | | the versions of a document (hash, size, time) and its notes |
| `/api/manager/knowledge/documents/<document>/versions/<n>` | | one version, the one before it, whether it differs, the notes up to its time |
| `/api/manager/settings/ticket-lifetime` | `GET`, and `PUT {"seconds": 60 to 2592000}` | the lifetime of the offline ticket; `admin` and `manager` only (the same handler is at `/api/admin/settings/ticket-lifetime`; the other administrator routes stay admin-only) |
</details>

Two routes serve the application, with the device's access token like `/api/sync/batch` (any user with a registered
device; a revoked device is refused): `POST /api/sync/registry/lookup` (`{"v":1, "fingerprints":[{kind, value}]` (1 to
20)`, "machine_name"}` → the systems that hold a host with one of the fingerprints, with name, prefix, area, the collision
flag (another system uses the prefix) and, per matching host, its machine name and when and by whom it was last seen) and
`GET /api/sync/registry/systems/<system>?page=&limit=` (the registry entry, its hosts, the current facts with command and
date, 500 at most per page, and the notes of the system's and its hosts' documents; the first page is recorded as a
download). The comment at the top of each handler under `server/api/sync/registry/` has the wire format.

What the application does not upload, so no view can show it: the text of a generated knowledge document (only its hash
and size; a station that attaches to a system regenerates the document from the facts and notes). Systems of an older
application have no name (a page shows the system id). A Beads database that two stations both hold appears once per station.

### Logo and icons

The mark is two prompt chevrons on a blue square: the person's in front, the partner's one step behind. Its SVG
masters are in `branding/`: `partnerit-icon.svg` (the app icon on the macOS grid), `partnerit-icon-full.svg` (full
bleed), `partnerit-icon-16.svg` (drawn on the 16 px pixel grid), `partnerit-icon-mono.svg` (one colour) and the lockups
`partnerit-lockup-light.svg` and `partnerit-lockup-dark.svg` (mark and wordmark, the text outlined). No raster is drawn
by hand: `scripts/run-limited.sh branding/build.sh` rebuilds the window's icons in `partnerit-app/src-tauri/icons/`
(PNG, an `.ico` that carries the 16 px drawing, an `.icns`), the server's `favicon.svg` (the 16 px drawing) and
`apple-touch-icon.png`, the lockup PNGs and `branding/contact-sheet.png` (the three concepts drawn for the mark and the
chosen one, at 16 to 256 px on a light and a dark taskbar). It needs `rsvg-convert`, ImageMagick 7 and `python3` and
downloads nothing; `branding/build.sh --outline` first outlines the wordmark again from `branding/src/lockup.svg`, with
Inkscape and the Adwaita Sans font. After changing a master, run the script and commit the masters and the rasters
together. The `.icns` and the Windows icon have not been looked at on macOS or Windows yet. The lockup heads the
window's start, sign-in and first-start screens and the server's sign-in page and top bar; it is drawn inline by
`BrandLockup.vue` (one copy in `partnerit-app/ui/src/components/ui/`, one in `partnerit-server/app/components/`), with
the wordmark in the text colour of the theme and, in forced colours, the one-colour mark. Those two files copy the
paths of `partnerit-lockup-light.svg`: update them when the lockup master changes.

## Tips & Tricks

- Run builds, tests and benchmarks through `scripts/run-limited.sh` (memory cap 4 GiB by default, `-m 6G` for a
  release build of the window): a runaway process is then killed alone, with exit code 137, instead of taking the
  whole terminal session down with it.
- Heavy builds (the window, the Nuxt server) run one after another: `scripts/run-limited.sh --heavy <command>` waits
  for a lock shared by every checkout and worktree; a cap above the default (`-m 6G`) implies it. The test scripts
  build this way, so two test runs started together do not build at the same time.
- Build tasks are in Beads: `bd ready` shows what can be picked up, `bd show <id>` shows the details of a work package.
- The installed `bd` and the `bd` bundled with the application have different database schemas. Do not open the
  application's databases with the installed `bd`, or the other way round.
- Results of the technical spikes are in `docs/spikes/`; their throwaway code was removed after the findings were recorded.

### Keyboard in the window

A terminal keeps its own keys: Tab, Escape, the function keys and every Ctrl or Alt combination go to the program in
it. The window takes only what terminal programs leave free: Ctrl+Shift with a letter, Ctrl+Page Up or Page Down and
Ctrl+F6. The same list is in the window (Shortcuts in the status bar), and each tool shows its shortcut in its tooltip.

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
| Ctrl+Shift+D | In the tab of a remote desktop: take control, or give it back to the agents |
| Ctrl+Alt+End, Alt+Home, Alt+Page Up, Alt+Page Down | While you control a remote desktop: Ctrl+Alt+Del, the Start menu, switch programs |
| Ctrl+F6, Ctrl+Shift+F6 | Next or previous part of the window: tabs, tools, account, side panel, work area, status bar |
| F6, Shift+F6 | The same, when the keyboard is not in a terminal |
| Ctrl+Shift+C, Ctrl+Shift+V | Copy the selection in a terminal, paste into a terminal |
| Ctrl+Shift+? | The list of shortcuts |
| Escape | Close the panel, view, menu or dialog that has the keyboard |

- The tab strip and the toolbar are one Tab stop each. Inside them the arrow keys, Home and End move; in the tab strip
  the arrow keys also select the tab, Enter gives the keyboard to its terminal and Delete closes the focused tab.
- When a panel, view, menu or dialog closes, the keyboard goes back to where it was, or to the terminal.
- No key decides an approval from outside the panel. Ctrl+Shift+A opens the panel with the keyboard on Cancel; Approve
  has to be reached and pressed on purpose.
- While a dialog is open, the window's shortcuts do nothing: the dialog has the keyboard.
- The first-start choice of the work mode is one group of two radio buttons: Tab reaches it, the arrow keys or Space
  choose, Enter continues. Nothing is chosen in advance. The settings have no shortcut of their own: they are in the
  account menu (Ctrl+F6 moves to the account button, Arrow Down opens the menu). In the question before a change of the work mode the
  keyboard starts on Cancel, and Escape cancels.
- The middle mouse button on a tab closes it; the wheel over the tab strip scrolls it.

## Project status and plan

The approved plan, the owner's decisions and the stages are in [`docs/PLAN.md`](docs/PLAN.md); the results of the
technical spikes are in [`docs/spikes/`](docs/spikes/). Open work is tracked in Beads (`bd ready`, `bd list --status
open`). Among the open work packages: the
installers (`job-z2r`).

## For coding agents

Read [`CLAUDE.md`](CLAUDE.md) first: the rules of the project, the models that carry out its work packages, how
changes are verified, the security rules and the language rules. [`docs/agents.md`](docs/agents.md) says how to brief
a subagent.

## Licence

PartnerIT is free software under the GNU Affero General Public License, version 3 (AGPL-3.0): see
[`LICENSE`](LICENSE). The source is published at https://github.com/PartnerIT-pl/partnerit. Third-party components
(for example the bundled `bd`) keep their own licences. Every first-party Cargo and npm manifest declares the SPDX
identifier `AGPL-3.0-only`.
