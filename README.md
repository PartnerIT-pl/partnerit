<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/partnerit-lockup-dark.svg">
    <img alt="PartnerIT" src="branding/partnerit-lockup-light.svg" height="56">
  </picture>
</h1>

A desktop application in which AI coding agents that run in a terminal (Claude Code, GitHub Copilot CLI, Codex CLI,
OpenCode, Pi, Grok Build and Antigravity CLI)
work on your servers in sessions you can see. You type the passwords, you approve the risky commands, and every step
goes into an audit log. Built for IT administrators and DevOps engineers: a desktop window, and an optional server
where the team signs in and a manager reads the audit, the incidents, the issues and the knowledge base.

[![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-blue)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/PartnerIT-pl/partnerit)](https://github.com/PartnerIT-pl/partnerit/releases/latest)
![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-agent-approval-dark.png">
  <img alt="The window with a Claude Code tab and the Approvals panel: a held rm -rf of Claude Code on web-01.example.test, with the time left until it is refused, its measured impact, 1284 files to delete, and the buttons Refuse and Approve" src="branding/screenshot-agent-approval-light.png" width="720">
</picture>

**[▶ Watch the demo on YouTube](https://youtu.be/fbE28KIEt5o)** (about 5 minutes): Claude Code works on a Linux server, a
Windows desktop over RDP and a Kubernetes cluster, in sessions you can see.

## Install

PartnerIT has two parts. The *window* (package `partnerit`) is the interface. The *core* (`partnerit-core`) is the
program behind it that runs the terminals, the agents and the guards, on this computer or on a jumphost. The window
recommends the core and does not require it, because a window's cores can all be on other computers.

| System | Architectures | How |
|---|---|---|
| Fedora, RHEL, Rocky, Alma | x86_64, aarch64 | signed DNF repository (below) |
| Debian, Ubuntu, Raspberry Pi OS | amd64, arm64 | signed APT repository (below) |
| Arch Linux | x86_64, aarch64 | signed pacman repository (below) |
| Other Linux | x86_64, aarch64 | AppImage of the window on the [releases page](https://github.com/PartnerIT-pl/partnerit/releases/latest) |
| Windows | x86_64 | installer `PartnerIT_<x.y.z>_x64-setup.exe` on the [releases page](https://github.com/PartnerIT-pl/partnerit/releases/latest) |
| macOS | | not published |

**With an AI agent.** Paste this into a coding agent that runs commands on your computer. It shows each command that needs
administrator's rights before it runs, checks the project's key and signatures, and never needs your password:

> Install and configure PartnerIT on this computer. Follow the instructions in
> https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/AI_INSTALL.md

The Linux packages need glibc 2.35 or newer (Ubuntu 22.04 and later); after installing, the system's updater keeps
them current. An upgrade of `partnerit-core` restarts the running cores of the machine (through systemd, or by
stopping a core that a window started), which ends their terminals and agents; the next link starts the new version. The
restart comes a few seconds after the package manager has ended, so you can run the upgrade in a PartnerIT terminal; it
waits for at most two hours, and a line in the package manager's output names the cores. A window that is open
meanwhile links the core again by itself, on this computer and, with a core of v0.3.0 or newer, on another
one; a core that somebody stopped stays stopped until "Try again".

**Updates from the window.** A released window asks GitHub for the newest release of this repository only when you press **Check for updates**
in the status bar, never by itself (`api.github.com/repos/PartnerIT-pl/partnerit/releases/latest`). The request carries a generic program name and nothing
else about you or the computer beyond what every HTTPS request shows, the computer's address; a development build does
not ask. The status bar shows the window's version and, beside it, what the last check found: that it is up to date, or that
GitHub was not reached, which is normal on a computer without internet access, or did not give the newest version; you can press again
at any time, and a check that fails does not take back a release found before. The button becomes **Update to <version>** when a newer release exists, **Restart to use <version>** when another version is
installed already. The tooltip of the core button gives the
core's version, and an arrow marks a core that needs its own update, which its menu offers; a core older than the window is marked
without a check. The update follows how the
window is installed, and asks before it starts: it lists the linked cores that would no longer be compatible with the
window, because the window links only a compatible core. **What's new?** beside the version opens the notes of the
version you run, read from its GitHub release when you press it (a development build has no release, and says so).

| Installed as | How the window updates |
|---|---|
| Windows installer | downloads the release's installer, checks its SHA-256 against the release's signed checksum file and runs it; Windows shows the UAC prompt only when PartnerIT is installed outside the account's folder (for example in Program Files), under the name Windows PowerShell, which then runs its own copy of the installer, checked again after your answer; a PartnerIT started as administrator runs such a checked copy without a prompt |
| deb or rpm package | the package manager under polkit, which asks for an administrator's password in its own window; from the project's repository, or from the release's checked package files when the repository is not set up (root checks and installs its own copies of them) |
| Arch Linux package | opens a terminal tab on this computer with `sudo pacman -Syu` typed but not run (pacman supports no partial upgrades); you check it and press Enter; the window restarts when pacman has ended |
| AppImage | downloads and checks the new AppImage and puts it in place of the old file, under the same name; a folder your account cannot write is left alone |
| a deb or rpm system without polkit | the same terminal tab, with the `sudo` form of the package manager's command |
| built from source, macOS, the AUR packages | the release page |

The core on the same computer is updated together with a package or installer window that carries it, which ends its terminals and
agents; the window then closes and starts its new version, also after an update by the command in the terminal tab, once the
package manager has ended (within two hours of opening the tab). When a system updater or a command elsewhere upgrades
the window's package, the window goes on in its old version and the status bar offers **Restart to use <version>**: a dialog says
what a restart does, and the window restarts only when you confirm. After a restart the window opens without its tabs. For a core on another computer the window never runs a
privileged command: its update command, for the way that core is installed, is typed into a new terminal tab on that core
for you to check and run (sudo asks there), or, when the core no longer links because its version is not compatible,
shown for you to copy. For a core installed from a release file that command first checks the signature of the checksum file with `gpgv` against the project key built into the window, then the checksums; it needs `gpgv` on that computer and stops with a message when it is missing. The window's core installer checks the package that adds the PartnerIT repository with the same key before it installs it. A core installed by the window's core installer is updated by running the installer for that computer again.

**Checking a download by hand.** From v0.2.10 on, every checksum file of a release (`SHA256SUMS-linux`,
`SHA256SUMS-linux-arm64`, `SHA256SUMS-windows`, `SHA256SUMS-server`) has a detached signature `<file>.asc` made with the
project key, the same key that signs the package repositories (fingerprint under dnf below). When the window updates
itself or installs a core on another computer from a release file, it checks that signature with the key built into it
before it trusts a downloaded file. By hand:

```bash
curl -fsSL https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/packaging/partnerit.gpg.asc | gpg --import
gpg --verify SHA256SUMS-linux.asc SHA256SUMS-linux   # "Good signature", key BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3
sha256sum -c --ignore-missing SHA256SUMS-linux
```

<details>
<summary><b>Fedora, RHEL, Rocky, Alma</b> (dnf)</summary>

```bash
sudo dnf install https://partnerit-pl.github.io/partnerit/partnerit-release.rpm   # adds the signed repository
sudo dnf install partnerit            # the window and, recommended, the core; or partnerit-core alone
```

The first `dnf` command asks you to confirm the project key:
`BE95 BD2F E561 FCF3 B985  80D3 5E04 87A3 C99A 2DA3` (RSA 4096, valid until 2029-12-10; also
[`packaging/partnerit.gpg.asc`](packaging/partnerit.gpg.asc)). `dnf` checks the signature of every package and of the
repository metadata. Leave the core out with `--setopt=install_weak_deps=False`.
</details>

<details>
<summary><b>Debian, Ubuntu, Raspberry Pi OS</b> (apt)</summary>

```bash
curl -fsSLO https://partnerit-pl.github.io/partnerit/partnerit-release.deb
sudo apt install ./partnerit-release.deb    # adds the signed repository
sudo apt install partnerit                  # the window and, recommended, the core; or partnerit-core alone
```

`apt` checks the repository's signed `InRelease` file. Leave the core out with `--no-install-recommends`. 32-bit
Raspberry Pi OS is not built; the packages are for arm64.
</details>

<details>
<summary><b>Arch Linux</b></summary>

```bash
curl -fsSL https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/packaging/partnerit.gpg.asc | sudo pacman-key --add -
sudo pacman-key --finger BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3   # compare with the fingerprint under dnf
sudo pacman-key --lsign-key BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3
printf '\n[partnerit]\nSigLevel = Required\nServer = https://github.com/PartnerIT-pl/partnerit/releases/download/arch-$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu partnerit partnerit-core   # partnerit alone for cores on other computers
```

`partnerit-core` is an optional dependency of `partnerit`; `tigervnc` (display
sessions), `xorg-xrandr` (sizes them to their programs) and `polkit` (the front
listener) are optional dependencies of the core. The AUR packages `partnerit-bin` and `partnerit-core-bin` are not on the AUR; install from the pacman repository above.
</details>

<details>
<summary><b>Windows</b></summary>

Windows on x86_64 only. A release has the window's installer, `PartnerIT_<x.y.z>_x64-setup.exe`, and the core
alone as `partnerit-core-v<x.y.z>-x86_64-pc-windows-msvc.zip` (v0.2.3 and later, except v0.2.4, which has no Windows
files; releases up to v0.2.2 carry only the core).

The installer installs for the account that runs it, without administrator's rights, into `%LOCALAPPDATA%\Programs\PartnerIT`, and downloads WebView2 when
Windows lacks it. Its one
optional component, **PartnerIT core**, is ticked by default; untick it when the window only links cores on other
computers. `/S` installs silently, `/NOCORE` leaves the core out, `/D=<folder>` sets the folder. The uninstaller keeps
the core's data (its audit log and settings).

For a Windows jumphost, or a computer that only needs the core, extract the core `.zip` into
`%LOCALAPPDATA%\Programs\PartnerIT`, where a window linking the core over RDP looks for it, or let the window install
it (see [Installing the core on another computer](#installing-the-core-on-another-computer)). A core on Windows runs
in the account's sign-in session: signing out ends it, and its welcome tells the window that it does not outlive the
sign-out.
</details>

<details>
<summary><b>The server</b> (container image)</summary>

Each release has the image `ghcr.io/partnerit-pl/partnerit-server:<version>` (amd64 and arm64; `<version>` is the
release tag, for example `v0.2.5`) and a compose file,
`partnerit-server-compose-<version>.yml`, that runs it with PostgreSQL and lists every variable the server reads.
Edit the three values marked `CHANGE THIS` (`POSTGRES_PASSWORD`, `AUTH_SECRET`, `BASE_URL`), then:

```bash
docker compose -f partnerit-server-compose-<version>.yml up -d     # migrates the schema before every start
docker compose -f partnerit-server-compose-<version>.yml run --rm server node scripts/create-admin.mjs
```

To update, download the compose file of the new release and run the first command again with it: it pulls the new image
and migrates the schema. The file of a release publishes the port on `127.0.0.1` again, so a server that other machines
reach keeps `PARTNERIT_BIND=0.0.0.0` (and the other values you edited) in a `.env` file next to the compose file, where
a new file does not overwrite it.

The server's port is published on `127.0.0.1` only, so it is reachable from the machine itself (a reverse proxy on the
host, or a browser there). To reach it from other machines, set `PARTNERIT_BIND=0.0.0.0` (or the address of one network
interface) in the compose file or in a `.env` file next to it, and `PARTNERIT_PORT` to change the port number; a reverse
proxy in another container of the same compose network reaches the server as `server:3000` and needs neither. Windows and
cores on other machines accept only an `https://` address, so put a reverse proxy with TLS in front of the server for them.

`AUTH_SECRET` must be at least 32 random characters and stay stable: it encrypts the signing keys. Behind a reverse
proxy set `TRUST_PROXY=true` and make the proxy overwrite `X-Forwarded-For` with the client address, or the rate
limiter and the per-address cap of unfinished device registrations see the proxy's address for every client. Administrators create users under `/admin/users`; each user gets a
one-time invitation link (valid 72 hours) to choose a password and enrol the authenticator.
A new invitation for an existing account, "end sessions" and a ban end everything issued to that account before: earlier
invitation links, browser sessions, refresh tokens, and the access tokens and window keys this server checks (a window key
works again after the next login through its window). A core that checks its ticket offline keeps working until the ticket
expires, which is at most the offline ticket's lifetime (24 hours by default).

The pages are in English or Polish (by the browser, or by the user's choice in the account panel), light or dark, and
usable with the keyboard alone. `admin` manages users, roles, devices and settings and reads everything the devices uploaded;
`manager` reads everything the devices uploaded, revokes devices and sets how long a device may work offline; `operator`
reads what their own devices uploaded; a system counts as theirs when their account reported it first or their device downloaded its description (the way an adopted system is attached; deleting the system on their core ends it), a host record when their account reported it first or its first reporter placed it in a system they may read, so an item that only names another account's system or host gives no right to read it. Only its first reporter's account changes a host record (names, addresses, fingerprints, workspace, marks), and only a core's first reporter reports that core's connections. The first reporter is the first among the accounts that still exist: when an account is deleted, the records it reported pass to the next account that reports them. A download gives a host's facts, including the agents' facts, as the host's or the system's first reporter stated them.

| Address | What it shows |
|---|---|
| `/incidents`, `/incidents/report` | incidents of the secret-leak control: which tool worked on which file or command, and on an incident's page the lines around the secret with a mark in its place (the secret itself is never sent to the server); a printable report of a period |
| `/audit`, `/audit/chains`, `/audit/delegations` | the uploaded audit records, the state of each device's hash chain, and the delegated sign-ins |
| `/issues` | the Beads issues of every database |
| `/knowledge`, `/knowledge/registry` | systems with their hosts, facts and documents; the registry of every station |
| `/knowledge/records` | Kubernetes clusters and cloud accounts: what each is, its part in every system, the production mark, the cores that reach it |
| `/flags` | what the synchronisation intake flagged |
| `/admin/users`, `/admin/devices`, `/admin/settings` | accounts, invitations and window keys; the cores that signed in; the offline ticket's lifetime |

The pages read the JSON API under `/api/manager/`; the comment at the top of each handler in
`partnerit-server/server/api/` describes its route.
</details>

**First start.** Start PartnerIT from the application menu and choose **Standalone**: no server, no login, nothing
uploaded. The window opens with three ways to begin: a terminal, an agent, a connection to a host. "Start an agent"
(Ctrl+Shift+N) runs Claude Code, Copilot CLI, Codex CLI, OpenCode, Pi, Grok Build or Antigravity CLI, which you install
and log in to yourself.
Ask the agent to work on a server: it connects over SSH in a terminal you see, the window asks you for the password,
and a destructive command waits in Approvals.

## Status

PartnerIT is in pre-release (v0.3.0). On Linux, SSH work, approvals, secret redaction, the audit log and the server
work. Remote desktops (RDP, VNC), the built-in browser and the knowledge base work too, with the limits the
[feature table](#features) gives for each part. The PartnerIT core runs on Windows and launches Claude Code, Copilot
CLI, Codex CLI, OpenCode and Pi there; the guard denies `ssh` there as on Linux. macOS
builds are not published. The guards prevent mistakes; they are not a security boundary (see [Protection limits](#protection-limits)).

## What it does

- **Credentials stay with you.** An agent reaches a server through PartnerIT's SSH tools, in a terminal you can
  watch. The window asks you for the password, the one-time code and the host key; they go only to `ssh`, never
  through the agent or the model.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-sessions-dark.png">
    <img alt="The window with a shell tab and the Sessions panel: Claude Code is in control of web-01.example.test, whose shell is busy, with the background job tail -f /var/log/demo-app/access.log and its last command systemctl status demo-app; you have control of db-01.example.test and the agents are paused, with the button Give back control" src="branding/screenshot-sessions-light.png" width="720">
  </picture>

- **Risky commands wait for you, with their measured impact.** A destructive command such as `rm -r`,
  `git reset --hard`, a migration, `kubectl delete` or `aws ec2 terminate-instances` is held, whether the agent sends
  it to a server or runs it in its own shell, also inside `sh -c '…'`, `xargs` or `timeout`.
  PartnerIT measures what it would touch without changing anything, for example "Files to delete: 1284, about
  312.0 MB". Only your Approve lets it run, and only once; no answer within 10 minutes refuses it. This question, a
  password or host-key question and every other question with a time limit show the time left in small text beside
  their buttons.
  Approve, like every button here that allows something, takes a press only after it has stood still for a moment (its
  border is dashed until then), so a click meant for something else approves nothing.
- **Secrets are redacted, and every step is recorded.** A secret in a tool's output is replaced with a marker before
  it reaches the model, and each case becomes an incident for you to decide: a real secret, or not a leak. Tool calls, held commands and
  agent launches go into a local audit log whose records are linked by hashes, so a changed record shows as a break.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-audit-dark.png">
    <img alt="The Audit view, checked when it opened, with the filters Agent, Server and Time at the top. Each row says when, who and, where it has one, on which server, then what happened: a session opened on web-01.example.test, an agent stopped, clipboard text refused on win-01.example.test, and an approval not accepted because the session had changed, unfolded to show its fields" src="branding/screenshot-audit-light.png" width="720">
  </picture>

- **Agents remember the systems they work on.** Read-only collectors gather facts about each Linux host (over SSH)
  and Windows host (over RDP) into a knowledge base with a generated architecture description. Whatever an agent
  notices about the environment while it works, it records there as well. Each system has its own
  [Beads](https://github.com/gastownhall/beads) issue database in which the agents plan, track and hand over their
  work.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-systems-dark.png">
    <img alt="The Systems view: at the left the field Find and the systems Billing, Platform and Shop with their hosts, clusters and cloud accounts. Shop is shown: its prefix and its two system groups, retail and eu-west, its hosts, each with its address and Connect, and its clusters and cloud accounts, prod-eu with the namespaces shop and checkout, marked Production and working, shop-aws with the region eu-west-1 and the Azure subscription Shop production with two resource groups and the tag env=prod, whose logins have expired; then the first of its 8 open issues, with Show in Issues and New issue" src="branding/screenshot-systems-light.png" width="720">
  </picture>

- **A server for the team (optional).** Sign-in with password and TOTP, roles (`admin`, `manager`, `operator`), and
  shared views of the audit logs, incidents, issues and knowledge base that the desktop windows upload. Or run the
  window "Standalone": no login, no server, nothing uploaded.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-server-system-dark.png">
    <img alt="The server's page of the system Billing, marked with a prefix collision: its prefix, its workspace Client Aurora / Production, its system group and first and last seen times, links to its incidents, issues and audit records, and the first three of its four hosts with their addresses, SSH host keys or RDP certificate and the number of collected facts, each marked Duplicate keys with the host that has the same key" src="branding/screenshot-server-system-light.png" width="720">
  </picture>

**Agents.** PartnerIT starts the agent's own CLI in one of its terminals and gives it PartnerIT's tools through an MCP
server, hooks and instructions generated for that launch. Supported: Claude Code, GitHub Copilot CLI, Codex CLI,
OpenCode and the Pi coding agent (`pi`), installed and logged in on the computer where the core runs (not bundled).
PartnerIT has no agent loop of its own.
Copilot CLI with your own model providers (BYOK, `~/.copilot/providers.json`) works too: when that file exists, each
launch names it for Copilot (unless `COPILOT_PROVIDERS_CONFIG` is already set), without reading or copying it, so
its models can be used with `--model <provider>/<model id>`.
Grok Build (`grok`, formerly Cursor's CLI) is the sixth: "Start agent" offers it like the others, with
its login state, and the core starts it with the same MCP server, hooks and instructions. It works on Linux with `grok`
2.0.25 or newer; on a Windows core the account's `.grok\bin`, where grok's installer puts it, is among the places
searched for it. PartnerIT asks grok before
each start whether it will run the guard hooks, and refuses the start when it would not or when `grok` is older than 2.0.25.
Your login, your model settings and grok's variables for a company gateway or an identity provider (such as
`GROK_MODELS_BASE_URL`) reach the agent; a key in a variable of your own naming (`env_key` of a model) does not. Logins to MCP
servers stay in your own Grok home, so such a server asks for a login again and keeps it for that launch only. The older `cursor-agent` is not
supported; where only that one is installed, "Start agent" says so with the command that replaces it, `cursor-agent update --channel grok`; then log in once with `grok login`: grok
keeps a login of its own.
Antigravity CLI (`agy`, Google's) is the seventh. It works on Linux with `agy` 1.6.3 or newer: an older one is refused, a newer one
starts with a warning that names the tested versions. Before each start PartnerIT asks agy itself which hooks and rules it will use (`/hooks`,
`/permissions`), and refuses the start when the guard hooks or the plugin that checks prompts would not run. The launch adds a read-only
folder with PartnerIT's hooks, MCP server and instructions as one more place for agy to read; PartnerIT writes nothing to `~/.gemini`, and
your own hooks, rules and settings stay in use. Each hook runs in a shell wrapper that lets only a whole answer of PartnerIT through and
turns every other answer or a crash into a refusal; the check of prompts also has a time limit of 20 seconds, before agy's own limit of 30. The login is agy's own: your Google account, a Gemini API key (`GEMINI_API_KEY`) or a
company gateway (the `AGY_LLM_GATEWAY_…` variables, which reach the agent); a launch of an agent that is not logged in is refused with `agy login`.
agy connects tool servers in the background and gives its model none of their tools during the first message of a session, also when that message is
the issue you started the agent with. When it needs PartnerIT's tools, the agent asks you to send another one, for example "go on".
Google Cloud default credentials (`AGY_ADC_AUTH`) are refused. In an interactive launch, agy's own question about a command stays: a command
that PartnerIT lets through still asks you in agy's screen. A project's own MCP servers do not start in the launch, and a warning names them; in an interactive launch, when the project brings hooks,
a plugin or agents, agy asks you whether to trust the folder before anything of the project runs. When such files come into a project that had none
at the start (for example with `git pull`), PartnerIT stops the next turn and asks you to start the agent again. agy's `plan` mode and `strict` tool permission from
your settings apply in the launch; a mode that lets agy ask less (`auto`, `accept-edits`, `always-proceed`) does not, and a warning says so.
Codex CLI, OpenCode and Pi get the same MCP server, hooks and instructions, and "Start agent" lists them with their login state.

What a project folder brings for the agent's CLI does not run just because you start an agent there:
- OpenCode does not read the project's configuration itself. PartnerIT hands on the models, permissions, instructions (`AGENTS.md`,
  `CLAUDE.md`), skills, agents and commands, and leaves out what can start a program or change the guards: MCP servers, plugins,
  custom tools, providers, policies, formatters, commands with a shell line of their own and the like. A warning names what was left out. The
  skills and instructions are copies that PartnerIT checked and made when the session started, so a later change in the project counts from the next session on.
  In a pattern of `instructions`, `**` does not search `node_modules` and `.git`, and a pattern of your own configuration that PartnerIT cannot look for in the project is named in a warning.
  Links that lead out of the project, files that cannot be read and OpenCode's files above the project are left out too, with a warning. So are files with credentials (`.env`,
  private keys), what lies in `.git`, web addresses among the instructions and, in a folder that other accounts can write to, their files. A secret in any other of these texts is hidden in the copy. An
  `opencode.json` that cannot be read, or has a placeholder (`{env:…}`, `{file:…}`) in a place where PartnerIT cannot decide what it becomes, ends in a refusal that names the file.
- Copilot CLI asks you whether to trust the folder when the project brings hooks, plugins, extensions, language or MCP servers, skills,
  commands or agents that allow themselves tools (`allowed-tools`), or settings for Copilot that PartnerIT does not know to be harmless; a warning names the files. In any other project PartnerIT answers that question for you.
  The same goes for the folders below, because your answer counts for them too (not `node_modules` and `.git`). PartnerIT looks through them for at most 2 seconds and up to 100,000 folders; in a project that takes longer, for example on a slow network share, Copilot CLI asks you.
- The project's MCP servers are off in Claude Code (unless you approved them in your own settings), Copilot CLI, Codex CLI and OpenCode. One that is
  named like PartnerIT's own server in another case is always off, and Copilot CLI, which cannot turn off only that one, is not started. A project server named exactly
  `partnerit` ends in a refusal that says so, for every CLI that would read it.

## Protection limits

The guards protect against a mistake of a cooperating agent, against typing a command into the wrong prompt, against
conversations interfering with each other, and against credentials passing through the model. **They are not a
security boundary against a hostile agent with its own shell or against the user**: the agent runs under your account,
like the core and its terminals. A launch without working guards is visible in the window and to the manager.

- **Your own agent configuration is not checked.** An agent started from the window also runs with your plugins,
  hooks, skills and MCP servers; one of them can reach a server or a browser past PartnerIT's tools, leases and audit.
- **Agent session files are outside the redaction.** Claude Code keeps its transcript under `~/.claude/projects/`,
  `~/.claude/history.jsonl` and `~/.claude.json`, so a secret the agent saw before it was redacted for the model can
  stay there; headless launches use `--no-session-persistence`. Copilot CLI writes its session log into a launch
  directory under `$XDG_RUNTIME_DIR/partnerit/launches/` that only you can read and that is removed when the launch
  ends (`--sync-session=off`). Export commands such as `/share` write wherever you tell them.
- **What a workspace protects against.** A workspace keeps an agent's attention on one part of your systems: PartnerIT's
  tools show it only that part, and a connection to a known host elsewhere waits for your answer. It is a guard against
  mistakes, not a security boundary. An agent has its own shell under your account, so it can read files there, including
  PartnerIT's own data, your SSH configuration and your kubeconfig. PartnerIT also does not notice a connection made from
  inside a session you allowed (for example `ssh` from one server to another); a jump host set in your SSH configuration; a
  host it does not know yet (the agent connects without this question, and the host is added to the agent's workspace); a
  web or directly reached VNC address that belongs to a known host under another address; a `kubectl` or `aws` command in the
  agent's own shell for a cluster or an account of another workspace, which is at most corrected by its text; and the text of an earlier conversation that
  you resume in an agent of another workspace. An agent started without a workspace sees everything. To keep work strictly
  apart, use separate accounts or separate cores.
- **The web browser's checks come after the fact or by sample.** The browser does not show its own certificate before
  the decision, so an accepted certificate is compared with the browser's only when the page has loaded: the request
  that brought the page was already sent, and only the tab's own page is compared, not its frames, scripts or
  background requests. The local-browser mode's start check catches a browser policy that sends everything or loopback
  past the core, or that allows WebRTC over UDP, but not a proxy script that sends only some names directly,
  nor a policy that allows WebRTC over UDP for single sites: a page of such a site can learn your computer's address in the local network.
- **What a CLI does not let PartnerIT take back.** The error text of a failed call is checked for secrets, and one that is found is
  recorded as an incident, but Claude Code, Copilot CLI, Grok Build and Antigravity CLI take no replacement for that text, so the model
  has seen it. A result that PartnerIT could not check (the core does not answer within 5 seconds, or the result has too much in it) is withheld from the model
  where the CLI takes a replacement: the model reads why, and that the call itself ran. What Claude Code's `Monitor` tool prints reaches the model line by line without a check; its command is judged like any shell command, and one that prints a
  secret (for example `kubectl get secret`) is refused there.
- **Grok Build.** Its shell stays open between commands, but its hooks report the directory in which the conversation began.
  After a command that may have changed the directory (`cd`, `source` and similar), a held command is shown without a directory and
  without a measured impact. You can turn a hook off in grok's own `/hooks` view, also PartnerIT's. The output of a command that
  failed is recorded as an incident when it holds a secret, but grok does not let a hook replace it for the model.
  grok asks about `rm`, `chmod`, `kill` and `git push` itself, after PartnerIT's approval; a run without a screen (`-p`) then
  ends without running them. In an interactive launch PartnerIT marks the project folder as trusted for grok only when that turns on nothing but the
  project's skills and instructions. When the project, or a folder below it, has hooks, language servers, variables for the shell (`.envrc`, `env`), rules that let
  tools run without a question or other settings for Grok Build (such as a model or its address), or you once refused to trust the folder, grok asks you; "Yes" also turns those on.
  PartnerIT looks through the folders below for at most 2 seconds and up to 100,000 folders; in a project that takes longer, grok asks you too.
  When such files, or new MCP servers or plugins, come into a project that PartnerIT marked as trusted (for example with `git pull`), it stops your next prompt and asks you to start the agent again.
- **Antigravity CLI.** What a command prints in its first seconds, before agy moves a long command to the background, and the
  text of a tool's error reach the model without a check for secrets; a secret found there is recorded as an incident that does not
  claim the model never saw it. Output that comes later (the end of a command, a task's status, its log) is checked and
  redacted. Interactive shells and interpreters (`bash`, `python3 -i`), workflows (`run_workflow`), agent types that a file defines or can replace (agy's own
  `research` and `image-generator` among them; `self` and types defined in the conversation work) and a
  second agent session (`agy`, `agentapi`) are refused, because commands run through them would not meet PartnerIT's hooks. Input to a
  running program is allowed only for a task that the agent started in the same session with a command PartnerIT could read as a
  whole; what is typed to it is checked as a shell line, so input to a program with commands of its own (a database client, a script of the
  project) is not read as those commands. Your allow rules for commands in agy's own settings do not apply in a launch, so agy asks about more commands;
  a rule that you save with "always allow" is left out of the next launch, with a warning. A hook of yours that approves
  commands by itself takes away agy's own question, and you can turn any hook off in agy's `/hooks` view, also PartnerIT's.
  Windows is refused: the hook wrappers need `sh`. agy sends its own
  telemetry to Google, also with a key or a gateway.
- **Codex CLI's shell has no terminal.** Its `write_stdin` tool would type into a running program past the hooks, so
  each launch turns off the terminal mode of `exec_command`: a started program gets no input, and `write_stdin` can only
  read its output or interrupt it. Programs that need a terminal do not run in Codex's shell. A Codex launch also denies
  starting a bare shell or interpreter (`bash`, `python3`, `node`, `powershell`, `pwsh`, `cmd` without a script or
  command; `-NoExit`, `-NoLogo`, `-NoProfile` and `/K` alone do not count as one).
- **On a Windows core a command is read by two shells.** The hook cannot tell whether PowerShell, `cmd` or Git Bash
  runs a command there, so it reads it both as PowerShell and as a POSIX line and denies what either reading runs. Text
  that only one of them treats as data can therefore be refused: a heredoc line such as `ssh host`, or a quoted
  `'ssh'` at the start of a PowerShell statement. Not recognised: aliases and functions defined in the command, .NET
  and WMI calls that start a program, and a program name built from variables other than one literal assignment.
  The approval gate reads the command the same two ways: next to the POSIX rules it holds PowerShell and `cmd` commands
  such as `Remove-Item -Recurse`, `rd /s`, `Stop-Service`, `Stop-Computer`, `Format-Volume`, `reg delete` and
  `Clear-EventLog`. These are held without a measured impact; a PowerShell command with `-WhatIf` is not
  held. The `rd /s` and `del /s` forms of `cmd` and other programs (`shutdown`, `psql`) do not know `-WhatIf`, so it does
  not release them.
- **A cluster or cloud command is recognised by its text.** The rules see through options before the verb, full paths,
  `sudo`, `env`, `xargs`, `sh -c`, loops, `ssh` inside a session and a variable assigned in the same line. They do not
  know an alias (except `k`), a function, a variable set elsewhere whose name does not say the program (`$KUBECTL` does),
  a script file, text that another command than `echo` or `printf` pipes into a shell, what a manifest, patch or policy
  file contains, or another client of the same service (Terraform, k9s, a program with the provider's library,
  `docker run` of an image with the tool). `aws s3 rm` of one object is not held.
- **The correction of a `kubectl` command without a context is a help, not a guard.** In doubt the command runs: when
  `KUBECONFIG` is set in the line, when an option comes from a variable or a substitution, for a plugin or an unknown
  subcommand, and for `kubectl` in a script, over SSH or inside a container. The name of a cluster in a hold comes from the
  last check of its context; it never decides whether a command is held.
- **A destructive command is recognised by its text, too.** The rules read a line much as bash does, with its
  quotes, `$(…)` and here-documents, and see through `sh -c`, `eval`, `trap`, `xargs`, `find -exec`, `timeout`, `sudo`,
  `env`, `chroot`, `systemd-run` and similar wrappers, abbreviated options, and variables assigned in the line. They hold
  `find -delete` too. When the command word is a variable or a substitution that the line does not tell, the command is
  held only if its arguments give it away (`$X reset --hard`, `$X -rf build`). They do not know a function or an alias
  defined elsewhere, a script file, text that another command than `echo` or `printf` pipes into a shell, code for
  another interpreter (`python -c`), or a command that another program starts (`make`, `docker exec`). When the line does
  not tell the paths or the directory (also when Copilot CLI uses a shell again by its `shellId`), the command is held without a measured impact, and so is a line nested too deep to
  read.
- **A secret with nothing beside it is recognised by the command that printed it.** `kubectl get secret … -o
  jsonpath`, `aws secretsmanager get-secret-value` and similar commands (list under "Secrets" below) can print a bare
  value, so PartnerIT reads the command and hides what it prints, in the agent's own shell and in SSH sessions. It
  does not know a script file, an alias or a function defined elsewhere, another client (Terraform, k9s, `curl` to the
  provider's API, `docker run` of an image with the tool), a file written or a variable set by an earlier command, or
  `kubectl exec … env`. A ConfigMap, `helm get values`, `helm get manifest` and the environment of a pod are checked only for values that a
  name or a format gives away. Commands sent through the RDP tools are not read this way. In Copilot CLI's own shell
  such a value is recorded, but not hidden, like every other secret there; the output of a program that Codex CLI left
  running and reads later with `write_stdin` is not checked by its command. After a restart of the core, the log of an
  SSH background job started before it is checked by the ordinary rules only. When one line runs such a command and
  others, their output may be hidden with it.
- **Secret detection reads text only.** A secret visible in an image reaches the model unchecked and is not recorded:
  that includes the screenshots of `tmux_rdp_screenshot`, `tmux_vnc_screenshot` and `tmux_display_screenshot`, a PDF
  page returned as a picture, and text drawn in a picture or canvas of a web page (`tmux_web_screenshot` is refused
  while the page's text holds a secret). Hand text to the agent where you can: `tmux_rdp_exec` output and web page
  snapshots are redacted.

<details>
<summary><b>With a core on another computer (a jumphost)</b></summary>

- A remote core is an access boundary, unlike the guards. A link gives the person who holds a paired window key the
  operator's account on the jumphost and its network position. Every link is encrypted and proves a window key that
  was paired with that core (an SSH link also passes the jumphost's `sshd`). The front listener and the TLS code
  behind it are reachable before authentication: keep port 7443 behind the VPN, or leave the front disabled and use
  SSH.
- The guards are still not a security boundary. An agent on the jumphost has a shell on the machine that reaches the
  managed systems. The deny rules hinder `ssh`, browsers and `partnerit-core` in its shell and do not stop a hostile
  agent. The window key keeps an agent from acting as the window by mistake (answering its own approvals, taking the
  link, receiving a refresh token). A hostile agent with the account can still run `partnerit-core pair` or read the
  core's files; every pairing is recorded and shown to the next window.
- With no window attached nothing that needs the person happens: such steps are refused, not queued.
- Whoever controls the operator's account on the jumphost, and the jumphost's administrators, can read the core's data
  and can see passwords pass through the core's memory, as they could if you typed them into `ssh` there. The core
  marks itself non-dumpable on Linux (`PR_SET_DUMPABLE`), which keeps other programs of the account out, not an
  administrator.
- On a Windows jumphost, programs with a graphical interface need the core in the account's interactive session. While
  that session exists, whoever reaches the computer's console (for a virtual machine, its hypervisor's console) can see
  it once it is reconnected there.
- Single sign-on lets a signed-in core of the user ask the server for a code for another core of the same user. The
  request needs the window's signature, and the window key never leaves the workstation, so a ticket read from a core
  is not enough and an agent on a core cannot sign in another core. The window signs only for the device it knows the core
  by, and it names the person a new core is signed in as. The server records every delegation.
- Trusted X11 forwarding (`ssh -Y`) lets programs on the jumphost read your keyboard and screen; agent launches never
  get the display. Agent forwarding (`-A`) lets the tools use your keys for as long as the link lasts. Both are off
  unless you switch them on for a core.
- In the local-browser mode the pages of the managed network run in a browser on your workstation; only the network
  connections originate from the core.
- The model traffic of the agents leaves from the jumphost: it needs a route to the model provider and the agents'
  own login there.
</details>

## Features

| Feature | What it is | Status |
|---|---|---|
| Work mode | "Standalone" (no login, no server) or "Multi-user (server)", chosen at the first start, changeable in Settings | works on Linux and Windows |
| Agents in terminals | the agent's CLI started by PartnerIT, with PartnerIT's tools and guards | works on Linux; on a Windows core for Claude Code, Copilot CLI, Codex CLI, OpenCode and Pi, where the guard reads commands as PowerShell, `cmd` and Git Bash lines with Windows program names (`ssh.exe`, `C:\Windows\System32\OpenSSH\ssh`); Grok Build needs `grok` 2.0.25 or newer and is refused with an older one; Antigravity CLI works on Linux only, with `agy` 1.6.3 or newer |
| `tmux_ssh_*` | SSH in a visible session that one conversation holds at a time, prompt detection, background jobs, `su` with a password question | works on Linux (Unix targets); you take control by pausing the agents (Sessions panel or Ctrl+Shift+D) |
| Approval gate | holds a risky command, measures its impact read-only, Refuse or Approve | works for the SSH tools and the agent's own shell; also holds the actions of the RDP, VNC and web tools |
| Secret-leak control | detection (own rules and the provider rules of the Kingfisher catalog), redaction, an incident to decide (and to undo), a report for the manager | works on Linux; some Copilot CLI routes are only detected, not blocked |
| Audit view | what the agents and PartnerIT did on this workstation, with the integrity of the log | works on Linux; the log is a local file and has no export |
| Sessions panel | who has control of each session (you, an agent by its name, or nobody yet), the last command, background jobs, taking control (the agents wait) and giving it back; what waits for you stands first, with the agent that asks and what it needs, and a button beside the menu in the top bar counts it; the menu counts all sessions when nothing waits. The address stands beside a session's name when it does not plainly belong to it or two sessions have the same name; a display is listed only while a program runs on it; an agent's **Show** goes to its terminal. Closing the tab of an agent whose graphical programs still run asks first whether to leave them running; when the agent ended by itself, the same question waits here, and programs you keep are yours, with **Show** and **Close the programs** | works; lists SSH, RDP, VNC and web sessions |
| `tmux_rdp_*` | RDP built into PartnerIT: screenshots with a grid, mouse and keyboard, PowerShell with text results | works: sign-in with a local or a domain account through NLA (CredSSP with NTLM) when the server offers it; a server without NLA, such as xrdp, gets the password over TLS after you trust its certificate; Kerberos is not supported |
| `tmux_vnc_*` | VNC, directly or, on a Linux core, through an SSH tunnel (a Windows core opens no SSH tunnels and refuses `via`) | works with servers that offer VNC authentication, Apple Remote Desktop authentication or none; VeNCrypt and TLS servers are not supported |
| `tmux_web_*` | a browser for a system's web panels, driven by the agents with the same guards; optionally running on your own computer with every connection going through the core; a panel reachable only through an SSH host is opened through an SSH tunnel the core opens (`via`), a panel reachable only inside a Kubernetes cluster through a `kubectl port-forward` the core runs (`kubernetes`), a panel on a private AWS host through a Session Manager port forward the core runs (`aws_ssm`), a panel on a private Google Cloud instance through an IAP TCP forward the core runs (`gcp_iap`), and a panel on a private Azure VM through an Azure Bastion tunnel the core runs (`azure_bastion`), all keeping its real address | works with Chrome, Chromium or Edge on a Linux core and Chrome or Edge on a Windows core; the local-browser mode starts the browser on your own computer (Linux or Windows; the window finds Chromium, Chrome or Edge on Linux and Chrome or Edge on Windows); a Windows core opens no SSH tunnels and refuses `via`; `kubernetes` needs `kubectl`, `aws_ssm` needs `aws` with the Session Manager plugin, `gcp_iap` needs `gcloud` and `azure_bastion` needs `az` with its bastion extension on the core (all four on Linux or Windows; closing the session ends the CLI and everything it started. On a Windows core `aws` and its plugin are ended at once, so the Session Manager session stays open on AWS's side until its idle timeout); you choose any of these ways for your own panel in the Connect dialogs (“How the panel is reached”), and your session's card, row and tab show the tunnel |
| `tmux_display_*`, display sessions | programs with a graphical interface on a core, in a desktop the core owns (Xvnc on Linux, the account's session on Windows), which agents and you can see and operate | works on Linux (Xvnc) and on Windows (the account's session, for agents only when no PartnerIT window runs in it: they could click its approvals); the programs open in separate windows |
| Files and clipboard | files to a web page's file chooser and kept downloads back (downloads that wait for your answer may take 256 MiB together in a session; more are cancelled); clipboard text of RDP, VNC and display sessions both ways, checked for secrets | works for web sessions and for RDP, VNC and display sessions |
| Several cores | the local core and remote cores reached over SSH, WSS or RDP, linked at once; every tab, question and hold stays with its core | works: the local core and remote cores are linked at once, with their own tabs, questions and holds |
| Installing the core on another computer | from "Add a core": probe the computer, ask how to install, run the installation with you watching | works for Linux and Windows computers |
| Login | OAuth 2.0 with PKCE on the server's own page; one login signs in every further core (single sign-on) | works on Linux and Windows |
| System identity | hosts recognised by their SSH host key or RDP certificate, grouped into named systems (a system can be deleted, and hosts moved to another system with their notes and issues), shared through the server | works |
| Knowledge base | systems and hosts agents add as they find them, collected facts, facts agents record during any work, a generated architecture description per system | Linux collectors run over SSH and Windows collectors over RDP without administrator's rights; `windows.features` needs an elevated administrator |
| Direct connections | your own sessions to a host from the Systems view or Ctrl+Shift+O, also to an address you type (the host is recorded after the login): the host's ways in (SSH, RDP, VNC, web panels) with where each comes from, a check of each and of the default ports, and an agent's request to take over your session, which you answer | works, also through a jumphost core |
| Kubernetes clusters in the knowledge base | the core finds the `kubectl` contexts of its computer and reads, with `kubectl` and read-only, what an agent needs to use the right cluster: version, rights, namespaces, workloads and what manages them (Argo CD, Flux, Helm), the repository and path of the Argo CD applications and Flux kustomizations that own them, storage and ingress classes, and the host names of ingresses and HTTP routes with the services behind them | agents link clusters and read them; in Systems you link a context, say which namespaces belong to which system, answer whether it is production, check, collect and delete; the server shows uploaded clusters read-only |
| AWS accounts in the knowledge base | the core finds the profiles in `~/.aws/config` (names and a few fields, no key), and for a profile that was linked checks with `aws sts get-caller-identity` which account it reaches, then reads the alias, the EKS clusters of the regions of a system and the resources that carry the tags of a system | agents link a profile with `kb_add_cloud_account` and read an account with `kb_collect` and `kb_system`, and you do the same and more in Systems; the server shows uploaded accounts read-only |
| Azure subscriptions in the knowledge base | the core finds the subscriptions in the Azure CLI's `azureProfile.json` (ids, names, tenant, how it logs in; no token cache is ever opened), and for a linked one checks with `az account show` and one `az group list` call that the login works, then reads the resource groups, the AKS clusters of the locations of a system and the resources of its resource groups (several may be named; a resource is in any of them) and tags; an AKS cluster is linked to the kubectl context with the same address | agents link a subscription with `kb_add_cloud_account` and `provider` azure, and read it with `kb_collect` and `kb_system`; the server shows uploaded subscriptions read-only like AWS accounts; on Windows the core runs `az.cmd`; the window's Systems view lists them as “Azure subscription”, links one from the subscriptions `az` knows, and shows the `az login` command when its login has expired |
| Google Cloud projects in the knowledge base | the core finds the projects in the `gcloud` configurations (`active_config`, `configurations/config_*`: project, region, zone, whether a person or a service account logs in; no credential file is ever opened), and for a linked one checks with one `gcloud projects describe` call that the login works and which project number it is, then reads the GKE clusters of the regions of a system and its Compute Engine instances that carry its labels (name, zone, network tags); a GKE cluster is linked to the kubectl context with the same address | agents link a project with `kb_add_cloud_account` and `provider` gcp, and read it with `kb_collect` and `kb_system`; the server shows uploaded projects read-only like AWS accounts; on Windows the core runs `gcloud.cmd`; the window's Systems view lists them as “Google Cloud project”, links one from the gcloud configurations, and shows the `gcloud auth login` command when its login has expired |
| Open issues | Beads, one database per system (and one per system group, and a general one), synchronised with the server; the view Issues (Ctrl+Shift+I) with an overview, a tree, filters by system and host, comments, changes, and "Give to an agent" | works on Linux |
| Workspaces | groups of systems and hosts, for example of one client, one inside another; Systems, Issues, Audit and Incidents each have a workspace filter, and an agent started in one is given only what is in it and asks you before it connects to a known host outside it; after a Refuse the agent's next calls for that host are refused without a question for a minute, longer after each further Refuse | works on Linux. On the server's pages the filter does not find the audit records and incidents of an SSH session by its host, only by the workspace its agent was started in |
| Server | users, roles, views of issues, incidents, audit and the knowledge base | works |
| Omarchy theme | on an Omarchy desktop the window follows the current theme's colours and light or dark mode | works on an Omarchy desktop |
| Update check and update in place | the window asks GitHub for a newer release only when you press **Check for updates** in the status bar, shows its version there (the core's is in the core button's tooltip), and updates itself (and the core on the same computer) the way it is installed; a core on another computer gets its update command typed into a terminal tab on it, or shown to copy ([Install](#install)) | works |
| Interface language | English, or Polish when the system language is Polish; the server's pages follow the browser or a per-user choice | works |

## How to use it

### Installing the core on another computer

A *core* (`partnerit-core`) holds the work: the terminals, the agents, the sessions, the guards and the audit log. The
window finds the core on this computer at every start. To work through a core on another computer (for example a
jumphost), open **Add a core** (on the first start or in Settings → PartnerIT cores) and choose "On another computer,
over SSH" or "On a Windows computer, over RDP". The form asks for the address (over RDP also the account) and whether to
link the core at every start; the `ssh` options, the port, a name and the forwarding are folded under it. When that
computer has no `partnerit-core` that can link with this window, the window offers to install the window's version
there. A core of another version whose link protocol is compatible (see "Window and core versions" below) is used as it
is.

First it checks the computer without asking anything: the SSH and RDP ports, then an SSH login with your keys, agent
and `~/.ssh/config` only, which reads the system, the architecture, the package manager and how root is reached. The
`ssh` options of the step (for example a jump host or a key) apply to every `ssh` the check and the installation run.
When the quiet login is refused, "Log in and check" logs in with questions; over RDP, "Sign in and check" signs in
once, and the window keeps that RDP connection (never the password) for the installation and for adding the core, so
the password is asked once for the whole wizard; a kept connection closes after 15 minutes unused after the check, 5
after the installation, when the installation fails or is cancelled, or when you leave the wizard. "Add without installing", offered while the check has not succeeded, adds the core as it is.

A line above the heading shows the steps known so far, and **Back** goes one step back, with what you typed (a
pairing code is the exception: it is typed again). Back undoes nothing on the other computer: after an installation ran,
the earlier steps say what is already done there. In the settings, Cancel leaves the wizard from every step except a running
installation.

When your account has no administrator's rights, the window asks how to install, with nothing chosen in advance:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-core-install-question-dark.png">
  <img alt="The core wizard asks how partnerit-core should be installed on build-01.example.test, where the account deploy has no administrator&#39;s rights (Debian 13, x86_64). A line above the question shows the steps: Where, Computer and Check done, For whom current, then Plan and Installation. Three choices, none selected: For deploy only, into ~/.local/bin; For all users, logged in as an administrator; For all users, through su with root&#39;s password. Buttons Back and Continue" src="branding/screenshot-core-install-question-light.png" width="720">
</picture>

- **for the whole computer**, through a second SSH login as an administrator's account you name, through `su -` with
  root's password over your own login, or through `sudo` as your own account;
- **for your account only**, without root: the release package is extracted into `~/.local/bin` and
  `~/.local/lib/partnerit-core`, and later updated the same way.

The installation then shows a plan: numbered steps, each with where it runs and its exact commands, run only after you
choose Install. The plan takes the first route that fits, and you may choose another with "Change…": the project's package
repository; the release file downloaded by the computer and checked against the signed `SHA256SUMS-<system>`; for a computer
without internet, the file downloaded by the window and sent over the same SSH login; or a file you pick yourself (with
the release's `SHA256SUMS-<system>` and its signature `SHA256SUMS-<system>.asc` next to it; without a checksum file the
wizard shows the file's SHA-256 and needs your confirmation). A checksum file that is not signed with the project's key
stops the installation before anything is copied, so releases before v0.2.10, which have no signature, are not installed
from a release file. A system with no published build gets
instructions only.

The steps run with their output shown as it comes, and a Cancel button; of a line longer than 64 KiB only the start is shown. When `sudo` or `su` asks for a password, the
question appears in the run's own view. `sudo` and `su` are taken only from the system's folders, and only when the
account that logged in cannot change them; otherwise the run stops before anything is asked:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-core-install-sudo-dark.png">
  <img alt="The installation on build-01.example.test running, 1 of 5 steps finished, with a Cancel the installation button. Between the progress bar and the step list the question Password for sudo asks for the password of deploy in an empty password field, says typed characters are hidden and the answer goes only to sudo or su and is never stored, and offers Cancel and Send. The steps: install curl and the certificates (done), set up the PartnerIT package repository (running), install the partnerit-core package, download, check and install the release file, check the installed core" src="branding/screenshot-core-install-sudo-light.png" width="720">
</picture>

The password goes over the SSH session to `sudo -S` (or to `su`) and is never put in a command line, the environment,
a file, a log, an event or an audit record.

A Windows computer reached over RDP gets the core `.zip` of the window's version, which the RDP session's PowerShell
worker checks and extracts into `%LOCALAPPDATA%\Programs\PartnerIT`, without administrator's rights. An installation
for all users goes into `%ProgramFiles%\PartnerIT` (the file is checked and extracted in a folder only administrators can
change), raised through the UAC prompt in your own session: the window shows
you the session and you answer the prompt yourself (Yes, or an administrator's name and password); the window never
presses a key in it and never sees the password. While the session is shown every key goes to Windows (Enter and
Escape answer No on the consent prompt); Ctrl+F6 leaves it, and only "Cancel the installation" stops the run. No, or no
answer within five minutes, installs nothing, and a Yes after four and a half minutes installs nothing either (the page
counts down to it).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-core-install-uac-dark.png">
  <img alt="The installation on win11.example.test waiting for the UAC prompt, 1 of 3 steps finished, with 4:30 left to answer and a Cancel the installation button. Below, the remote Windows session shows the prompt Do you want to allow this app to make changes to your device? for Windows PowerShell, verified publisher Microsoft Windows, with the buttons Yes and No and No selected. A note says every key goes to the session, Tab and Escape too, and Ctrl+F6 leaves it" src="branding/screenshot-core-install-uac-light.png" width="480">
</picture>

<details>
<summary><b>A core on a jumphost</b>: installing it by hand, starting on demand, pairing, the WSS front</summary>

A core on a jumphost makes every connection to the managed systems from the jumphost, so an operator who reaches only
the jumphost can work, and the window holds none of the work. One core runs per operator account, under that account,
so agents, `ssh` and browsers run as the person they act for. The core is not a service: a link starts it on demand
and it keeps running after the window and the connection end.

```bash
sudo apt install partnerit-core      # or dnf install partnerit-core; see Install for the repositories
partnerit-core --version
partnerit-core config show           # every effective setting and where it comes from
partnerit-core start                 # attaches to the account's core or starts it; the window's link does this itself
partnerit-core stop                  # ends every program the core started, tells the windows, exits
```

The package installs `/usr/bin/partnerit-core`, `bd`, `/etc/partnerit-core/core.toml` (SSH links on, WSS links off)
and the front listener's units, disabled: it enables and starts nothing, and the operator accounts need no `sudo`.
Install `tigervnc-standalone-server` (Debian, Ubuntu) or `tigervnc-server` (Fedora) for display sessions, and
`x11-xserver-utils` or `xrandr`, which sizes them to their programs; `apt` and `dnf` install both with the package unless you
turned recommended packages off. The agent
CLIs are installed and logged in on the jumphost, under each operator's account. Where logind kills a login's
processes at logout (`KillUserProcesses=yes`), an administrator runs `sudo loginctl enable-linger <account>` so the core
outlives the SSH login that started it; the window is told whether it does.

**SSH links** (on by default) need only a login to the jumphost and `partnerit-core` on the path of the account's
non-interactive logins or in `~/.local/bin`, `/usr/local/bin` or `/usr/bin`. The window runs the system
`ssh -T <destination>` and the core pairs by itself in that first login, so you type no code. `ssh`'s questions (host
key, password, passphrase, one-time code) open as a dialog in the window, which answers them in its own askpass mode,
so the window's computer needs no core for this. The window's computer needs the OpenSSH client 8.4 or later (on
Windows the optional feature "OpenSSH Client"): without it, or with an older one, the window refuses the SSH link
before running anything (`ssh_client_missing`, `ssh_client_unsupported`), as a core refuses its own SSH sessions; link
such a core over WSS instead. Switch SSH links off for a computer with `ssh = false` in
`/etc/partnerit-core/core.toml`.

**WSS links** (off by default) pair with a one-time code that the operator prints on the jumphost and types into the
window's registration form:

```bash
partnerit-core pair                  # a one-time code: 16 characters, 10 minutes, one window
partnerit-core windows list          # the paired window keys
partnerit-core windows revoke <key>  # the core closes that window's link within seconds
```

Revoking a window also ends the copy of the core's login it may hold: the core moves its login to a new token that the
window never sees and the server forgets the old one, while your other windows and the core stay signed in. A core that
is stopped, or that cannot reach the server, does it as soon as it can. A core that is not signed in any more cannot: the
copy then stays valid until somebody signs that core in again, or an administrator revokes the core on the server. The
core says so in its log, and the window in the list of cores. One exception: a jumphost's core keeps its login
only in memory, so after a restart it takes it back from a window that holds a copy. When a key was revoked and no such
window links within two minutes of the start, the core ends every copy, those of your other windows too, so that the
revoked window cannot use its own; you then log in again when the core's ticket runs out. An access ticket made with
that copy earlier stays valid until it runs out; to end that too, a manager revokes the core on the server's devices page.

The front listener serves WSS. An administrator names the accounts it serves (`[front]` with `group = "partnerit"` in
`/etc/partnerit-core/core.toml`), each of those accounts sets `wss = true` in `~/.config/partnerit-core/core.toml`,
and the administrator runs `sudo systemctl enable --now partnerit-core-front.service`. Keep port 7443 behind the VPN.
The front hands a connection only to an account that may log in: an expired or disabled account, and on Linux one whose
password must be changed, gets no core, also when its core still runs
([which accounts get a core](partnerit-core/packaging/jumphost.md#which-accounts-get-a-core)). On Linux
it needs polkit, which lets it start the accounts' cores.
On Windows the front is the service `PartnerITFront`, registered in an elevated prompt with
`partnerit-core front install --group "<an existing local group>"`, which also adds the firewall rule for TCP 7443;
`partnerit-core front uninstall` removes the service, the rule and the program.

</details>

<details>
<summary><b>Work mode, cores and login</b></summary>

**Work mode.** At the first start the window asks for "Standalone" or "Multi-user (server)"; change it later in
Settings. A change ends every terminal, session and agent of the local core, which restarts in the new mode.
Standalone keeps its data (audit log, incidents, knowledge base, registry, Beads databases) apart and never uploads it.
`PARTNERIT_WORK_MODE` pins the window's mode, and `lock = true` in `/etc/partnerit-core/core.toml` pins the core's.

**Server address.** The login screen has a field for it. The address starts with `https://`; `http://` is accepted only for
this computer (`localhost`, `127.0.0.0/8`, `::1`), in the window as in a core's configuration.
`PARTNERIT_SERVER_URL` overrides it. A core configured earlier with another `http://` address still starts, but
does not talk to the server: what already runs goes on, while new terminals, sessions and agents are refused once its login
runs out, and logging in works only after the address is changed. The window and the core's log say so.
`partnerit-core start --server` refuses such an address.

**Cores.** The window carries no core: it looks for `partnerit-core` next to its executable, at the
installed places (`/usr/bin`, `/usr/local/bin` on macOS, `%LOCALAPPDATA%\Programs\PartnerIT` and then
`%ProgramFiles%\PartnerIT` on Windows) and on `PATH`, and when it finds none it opens the core wizard. Remote cores are
kept in `cores.json` next to the window's `settings.json`, without any password, token or code. Several cores can be
linked at once; the *active* core (chosen in the core menu at the end of the status bar, F6 then Enter) is the one whose
sessions, agents and systems the window shows. Questions and approvals of every linked core are shown whichever core
is active, and each answer goes to the core that asked. Removing a core first revokes the window's key on it. In Settings →
PartnerIT cores each row says the state of the core's link first and offers "Use"; "Forwarding…", "Remove…" and "End all and
stop…" are in the row's "…" menu, and linking at every start, web pages and the agent CLIs unfold under it. "End all and
stop…" ends everything that core runs, after a question that lists what ends.

**Logging in.** "Log in" opens the server's own page in a separate view, where you type the password and the TOTP
code; the core never sees them. The view keeps nothing after it closes and reaches the server only through the core. It opens
the server's login address only, and only for a device that is no other core's of your list.
The local core keeps its refresh token in the workstation's key store (Secret Service, Credential Manager, Keychain).
For a core that only keeps the token in memory the window holds a copy there, and hands it to that core alone.

**Single sign-on.** When the window links a core that is not signed in, it asks another linked core of the same server
and user for a one-time code, signed with the window's key, and hands it to the new core. The server records every
delegation (`/audit/delegations`). A core that restarted, or whose ticket ran out, is signed in the same way. The person
logs in once at the core itself when:
- its device was revoked on the server; it then waits for that login, whichever core is signed in;
- you logged out. "Log out" ends the login of every linked core, and no core is signed in again until you log in to one of
  them; that login signs in the others. When a core could not be reached to be logged out, the login screen
  names it, the list of cores marks it, and both offer **Log out there too**;
- it names another device than at its last login, for example because it was installed again;
- it was never logged in, and only the core that would sign it in could say who you are: the window has no core on this
  computer that you are logged in to, and no second core of yours;
- it was never logged in and runs v0.2.11 or older, which cannot check whose login another core hands it: update it, or log
  in to it once.

The window keeps which core has which device in `core-logins.json`, next to `cores.json`, without any token. Two entries
of the list that lead to the same core count as one device: log in through the entry that had it first, or remove it. The
list of cores says that both lead to the same core and offers both steps. Removing one entry revokes the window's key on that
core, so the other entry has to be paired again; when the other one is this computer's own core, **Try again** on it is enough.

**While you work.** The core renews the ticket in the background, also with no window attached. When the server
cannot be reached, an expired ticket is retried for ten minutes; after them the window asks you to log in and new work
is refused, while what runs goes on and the next successful renewal needs no password; an administrator's revocation and "Log out" end everything
the core runs. Closing the window ends nothing: the core keeps its terminals, sessions and agents. When the window is
opened again, an agent left running has no tab; the Sessions and agents panel lists it with **Show**, which opens a tab
on it again, and **End**, which ends it in the core after a question.
</details>

<details>
<summary><b>Agents</b>: launch, your own configuration, what stays out</summary>

"Start agent" (under **+** in the top bar, or Ctrl+Shift+N) starts the CLI in a new tab, with PartnerIT's MCP
server on a private socket and a launch directory with hooks, instructions and deny rules. The CLI starts
`partnerit-core mcp-bridge` as its MCP server and `partnerit-core hook-bridge` as its hook command. Each agent tab
takes the title the agent gives its terminal, mostly a few words about its work (until it gives one, the folder it was
started in and the CLI); the Sessions panel, the approvals, the audit and the incidents name the agent the same way. The
tab shows whether the launch is guarded and says plainly when it is not. The window remembers for
each core the CLI and the directory started last, offers them on the start screen and in the dialog, and says there why
the choice would not start now, for example because the directory is gone. Closing the tab or logging out ends the agent;
closing the window does not, because the agent runs in the core (after the window is opened again, Show in the Sessions
and agents panel opens its tab again and End ends it). The working directory is the folder `PartnerIT` in
the home of the account that runs the core (`~/PartnerIT`, or `%USERPROFILE%\PartnerIT` on Windows), created when it
is missing, shared by all agents without a workspace (each workspace has a folder of its own in it); leave the directory field empty for it, or type another existing directory (`~` is
the home directory itself). Under the empty field the dialog shows that folder's path on the core in use, and says when it
will be created. Each CLI is shown with its mark in the dialog, in its agent's tab and wherever an agent is picked.

The core reports for each CLI whether it is installed (on the `PATH` of the account's login shell) and logged in,
without a model call. It never reads the files that hold only a login; of Copilot CLI's `config.json` it takes only whether an account is
named, and Grok Build's `config.toml`, which may hold a model's key, is copied for grok's own status command into a private temporary
folder that is removed right after it (what a crash leaves is removed when the core starts). A launch of a CLI that is not logged in is refused with the
command to run on that computer (for example `claude auth login`, `copilot login`, `codex login --device-auth`, `grok login --device-auth`, `agy login`).

An agent started from the window works as when you start the CLI yourself, with your plugins, hooks, permissions,
skills and MCP servers; PartnerIT adds its own on top. Your global `~/.claude/CLAUDE.md` and Claude Code's auto memory
stay out, and nothing is written into `~/.copilot`. What a *project* brings and you did not choose stays out, because
the agent may work in a repository you do not control: plugins enabled by the project's `.claude/settings*.json` and
the servers of its `.mcp.json` are switched off unless you enable them yourself, and a project's
`disableAllHooks: true` is overridden for Claude Code (Copilot CLI cannot be overridden: its tab then shows the launch
as not guarded). Broad permissions and `bypassPermissions` mode do not weaken the guards.

The agent's own shell may not reach around PartnerIT's browser: browsers, browser automation, DevTools ports and
opening a web address in your browser are refused; `curl` and `wget` stay allowed. Browsers and automation tools
are recognised by their own program and package names (with release channels such as `firefox-esr`); a program only
named like one, such as `./firefox-notes` or `selenium-tests`, runs.

On each system the agents plan their work in its Beads issues: they read the open issues first, continue a matching
one or create one, claim it, note progress and close it with what was done and how it was checked; what they leave
unfinished stays open with a note for the next conversation.
</details>

<details>
<summary><b>SSH sessions, approvals, secrets and the audit view</b></summary>

**SSH.** `ssh` runs in one of the core's terminals; the questions of `ssh` and `su` (password, code, host key) appear
on the tab of the session that caused it, over its terminal, and name who asks. One conversation holds a session at a
time (others get a twin session or wait); a command with a secret runs, or waits for your approval when it is risky, and becomes an
incident. The terminal
protocol works with bash, zsh, dash, mksh, ksh93 and BusyBox ash; fish and tcsh are refused with a request to switch
to bash. The view of a session keeps the session's size (220 columns by 50 rows): in a smaller tab it scrolls, with the arrow
keys, Page Up and Down, Home and End while it is read-only; after **Take control** (Ctrl+Shift+D) those keys go to the session, the view follows
the cursor, and Tab from the bar above reaches the frame, which scrolls.

**Approval gate.** A held command has its impact measured read-only, on the server in the same session or in the
agent's working directory. The measurement never runs code of the project, so a migration is held with the name of the
command that lists what is pending, not with the list. In a POSIX shell, what cannot be measured (a directory that only `root` reads,
`~user`, `{a,b}`) is shown as not known, never as nothing. Only your approval lets the repeated call through, once, for exactly that command,
conversation and session; a session that changed since the measurement withdraws the approval. The agent's call
returns at once as a normal answer, not an error, so its CLI does not show it as a failed tool call: the first line
says that nothing has run and gives the approval id, and the agent waits for your decision with `approval_wait`. The
audit log records such a call as pending, and the Audit view shows it as held, not failed. A background job still
running when the agent's wait ends, a login still waiting for you and a session you have paused are answered the same
way. When an approved reboot or shutdown drops the connection, the session closes cleanly and the agent is told to
reconnect when the host is back. When the agent ends, its held commands are cancelled. A held command shows as a notification and a count on Approvals; the panel never opens
by itself, and the keyboard starts on Refuse. Both name the agent and the server. Once you have decided the last held
command, the panel closes and the keyboard goes back where it was; a list emptied any other way leaves the panel open. A hold that ends without your decision
(nobody answered in time, the agent ended, the session changed, another window decided) or before your decision arrived
leaves a notification with the command and the reason, which stays until you close it.

**Clusters and clouds.** The gate also knows the dangerous commands of `kubectl` (and `oc`, `k3s kubectl`, `microk8s
kubectl`, `minikube kubectl`), `helm`, `aws` and `eksctl`. Reading, dry runs and ordinary changes (`get`, `apply`,
`rollout restart`, `set image`, `s3 cp`) run without a question. Held are:

| Tool | Held |
|---|---|
| `kubectl` | `delete`, `drain`, `scale --replicas=0`, `replace --force`, `apply --prune` and `--force`, `rollout undo`, a `patch` that removes finalizers or sets 0 replicas, a `NoExecute` taint, `debug --replace`; `exec`, `debug` and `run` when the command inside would be held in a shell |
| `helm` | `uninstall`, `rollback`, `upgrade` with `--force` (`--force-replace`), or with `--reset-values` and no values file |
| `aws` | operations that start with `delete`, `terminate`, `deregister`, `remove`, `purge`, `stop`, `reboot` or `disable` (not tags, a processed queue message, a change set, or your own query or session); `s3 rb`, `s3 rm --recursive`, `s3 sync --delete`; single ones such as `kms schedule-key-deletion`; switching off deletion protection, backups, versioning or logs; opening a bucket, a snapshot, a database or a security group to everyone; scaling to 0 |
| `eksctl`, `az`, `gcloud`, `gsutil` | only the plainly destructive ones: `delete`, `purge`, stopping a machine, removal of more than single objects from storage (recursive, with a wildcard, `rsync` that deletes); `gcloud compute ssh`, `az vm run-command` and `aws ssm send-command` when the command inside would be held in a shell |

These commands are not measured: PartnerIT runs nothing against your cluster or account for a hold. The hold shows the
objects the command names and its context, namespace, profile or region, or says that it names none and so uses the
current one. When the command's context is linked to a cluster of the knowledge base, the hold also names the cluster and the
systems it belongs to, above the command ("Cluster prod-eu, belongs to Web shop"), with "Production" when a person confirmed
it and with the reason when the name may be wrong, for example because the context now leads to another server. For any other
context it says that PartnerIT does not know which cluster this is. The agent is told which command shows the effect without
an approval, for example the same one with `--dry-run=server`.

**The contexts of `kubectl`.** When the core starts and when you launch an agent, the core reads which contexts exist in
the files of `KUBECONFIG` and in `~/.kube/config`: the names of contexts, clusters and namespaces and the addresses of the API
servers. It runs `kubectl config view` for it and prints no other field, so no token, key or plugin argument reaches it, and
it contacts no cluster. A file that did not change is not read again, and without `kubectl` on the core nothing is read.
Each command is a record in the audit log ("Command run by the core to read a cluster or an account"). Agents get `KUBECONFIG`,
`AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AZURE_CONFIG_DIR` and `CLOUDSDK_CONFIG` as your login shell sets them, so
their `kubectl`, `aws`, `az` and `gcloud` use the same files as yours, and so do the commands and tunnels the core runs itself;
on Windows these are the account's own variables.

**Clusters in the knowledge base.** An agent that needs a cluster links its context with `kb_add_cluster`. The core then asks
the cluster who it is (version, the identifier of the namespace `kube-system`, the public certificate, the account's name),
so two contexts of one cluster become one record. The agent also says which namespaces belong to which system
(`kb_set_scope`). You are not asked: a new cluster shows as a notification, and every step is in the audit log. An agent only
adds, and only from the files above or a file you have linked a context of: `kubectl` runs the login program a file names, so
for any other file the agent is told to ask you to add it to `KUBECONFIG`. What an agent notes about a context by itself is
no link. When the core cannot tell whether a cluster is the recorded one (rebuilt, restored, a reused address), the agent is
refused and told to ask you.

**Clusters and accounts in the Systems view.** A cluster or a cloud account (AWS, Azure, Google Cloud) stands in the list like a host, with its own icon,
and on the page of every system it belongs to, with the part that belongs there, "Production", and the state of its login.
"Link a cluster or an account…" at the end of the list offers the contexts and profiles of this core that are not linked
yet, with a search by name or id, and names the files that could not be read; "Add a cluster or account…" on a system's page also offers what is linked already. The page of
a cluster or an account has:

- the contexts or profiles that lead to it, with the state of each login at the last check. An expired login shows the
  command to copy; you run it in a terminal, PartnerIT never does. "Unlink" in a row's menu forgets the way and leaves its
  file alone;
- its systems, each with its part: namespaces of a cluster; regions and tags of an AWS account; resource groups and tags of a
  subscription; regions and labels of a project. "The whole cluster" is a choice
  of its own, never an empty field;
- the production question: PartnerIT suggests the mark from a name, and it has no effect until you confirm it;
- "Check now" and "Collect now". Of what you do here, only these and linking contact the cluster or the cloud, and each says so.
  After a collection the page lists what each collector found and every command that ran;
- "Delete from PartnerIT…" in its menu, which says what goes, asks for the name, and does not touch the cluster or the account.

When the core cannot tell whether a cluster is the recorded one, linking it asks you: what is the same, what differs, what
could not be read, and what each answer does. Nothing is saved until you answer.

What an agent gets from it:

| Where | What |
|---|---|
| Its start instructions | one line per linked cluster (at most ten): the context to write, the systems and their namespaces, and short rules for small output. Nothing when the core has no context |
| `kb_system` | for each cluster of the system: the command to start with, the account's rights in the system's namespaces, the version, the workloads and what manages them (Argo CD, Flux, Helm: "change the source, not the cluster") |
| `kb_collect` with `cluster` | reads those facts now, without a terminal |
| `kb_targets` | the contexts of the core and its AWS profiles, Azure subscriptions and Google Cloud projects, linked or not, with the state of the login of the linked ones, in pages of 50 with a `filter` by name or id; with `verify` a check of one linked context, cluster, profile or account |

A linked cluster is contacted when an agent asks for its system and the last check is older than a day, and when an agent
asks for a check or a collection; a context that is not linked is never contacted. PartnerIT never logs in: when a login has
expired, the agent is told to ask you.

**A command without a context.** When the core has several contexts and at least one linked cluster, a `kubectl` or `helm`
command that names no context does not run in the agent's shell. The agent gets the list of clusters and the corrected command
instead. The same happens to a command that switches the current context, and to a context that now points at another server
than the checked one.

**The profiles of `aws`.** In the same way the core reads `~/.aws/config` (or `AWS_CONFIG_FILE`) in its own process, without
running `aws` and without contacting AWS: the names of profiles and, of each, the region, the account and role of an SSO
or role profile, and how it logs in (SSO, role, instance, helper program or keys). Keys, the text of a credential helper and
the SSO cache are never read; of the credentials file only the names of its sections. When a profile is linked, the core runs
`aws sts get-caller-identity` and `aws iam list-account-aliases` with that profile; a collection adds `aws eks list-clusters`,
`aws eks describe-cluster` and `aws resourcegroupstaggingapi get-resources`. Every call is read-only and free of charge; it
shows in CloudTrail as the profile's own. An expired SSO login is a state with the command for you to run: PartnerIT never
starts `aws sso login`.

An agent that needs an account links its profile with `kb_add_cloud_account` and says which regions and tags belong to which
system (`kb_set_scope` with `account`, which only adds regions: a tag is given when the account is placed). It works like a
cluster: you are not asked, a new account shows as a notification, every step is in the audit log, and the agent is refused
and told to ask you for anything that takes a region, a tag or an account away; you do that in Systems. The start instructions list linked accounts
in the same index as clusters (`aws --profile … --region …`, the systems and their regions). `kb_system` gives each system
the command to start with, the state of the login (with the command for you to run when it has expired), its regions and
tags, the EKS clusters and the resources of its tags only, and for an EKS cluster the account it belongs to. `kb_collect` with
`account` reads them now. A held `aws` command that names a linked profile says which account and system it acts on; a
command without `--profile` is not refused, because it is right with an instance role.

**The subscriptions of `az`.** Azure works like AWS, with the Azure CLI. The core reads `azureProfile.json` in `~/.azure` (or in
`AZURE_CONFIG_DIR`) in its own process, without running `az`: the id, name and tenant of each subscription, which one is the
default, and whether a user or a service principal logs in (never the user name). The token caches of the same directory
(`msal_token_cache*`, `accessTokens.json`, `service_principal_entries*`) are never opened. Without `az` or the file nothing is
read. `az account show` only reads that file and contacts nothing, so linking a subscription runs one more command that asks
Azure, `az group list` (only a count); a login that may not list resource groups still counts as a working one. A collection
adds `az group list`, `az aks list` and `az resource list`. Every command is read-only, names only the fields it needs
(`--query`), always carries `--subscription <id>`, and is a record in the audit log ("Command run by the core to read a cluster
or an account"). An expired login is a state with the command for you to run (`az login`, with the tenant): PartnerIT never
starts a login, and never runs `az account get-access-token`.

An agent links a subscription with `kb_add_cloud_account` and `provider` azure (`profile` is the subscription's id or name) and
says which locations, resource group and tags belong to which system with `kb_set_scope`. `regions` are Azure locations
(`westeurope`), and they are matched against each resource's own location, not against the location of its resource group
(a group created in `westeurope` can hold resources in other locations). A system names its resource groups in `resource_groups`, a field of its own, up to 16: a resource belongs to the system when it lies in any of them and has every tag (groups are alternatives, tags are all needed); the core asks `az` once for each group. Without groups every group of the subscription counts.
The start instructions list a linked subscription in the same index (`az ... --subscription <id>`); `kb_system` gives each
system its subscription, resource groups, AKS clusters and the resources of its part only, and for an AKS cluster the
subscription it belongs to. An AKS cluster is linked to the registered cluster with the same API server address. The rest (an
agent only adds to a scope, you are notified, refusals) is as for AWS. A web panel on a private VM of a linked subscription is
opened through an Azure Bastion tunnel the core runs (`azure_bastion`, see "A panel on a private Azure VM"). On Windows the core runs `az.cmd`.

**Hundreds of subscriptions, projects or profiles.** One login of a large organisation can see hundreds of them, most of them not
yours. The rule is the same for Azure, Google Cloud and AWS. The agent's start instructions have one line: how many are not linked
and how to look for one. `kb_targets` answers with at most 50 at a time, the linked accounts first, with the total and the call
for the next page; `filter` finds one by words of its name or a part of its id, also a cluster or a context. Azure subscriptions that `azureProfile.json`
calls disabled, deleted or expired are left out, with their number, unless the agent asks for them; a linked account is always
listed. At most 2000 of each are read, and the window's "Link a cluster or an account" offers all of them: type part of a name or an id to search. A disabled subscription is marked "Disabled" and listed last. What PartnerIT does not decide for you: which of them are yours. The files do not say on
which subscriptions you have a role of your own and which you see only through a group or a role higher up, and PartnerIT does
not ask the cloud for role assignments. It also does not limit what an agent may link: an agent links the one its work needs,
you see a notification, and "Unlink" takes it back.

**The configurations of `gcloud`.** Google Cloud works like AWS and Azure, with the Google Cloud CLI. The core reads the
directory of the CLI (`CLOUDSDK_CONFIG`, else `~/.config/gcloud`, on Windows `%APPDATA%\gcloud`) in its own process, without
running `gcloud`: the file `active_config` and the files `configurations/config_<name>`. Of each configuration only four keys
are looked at, the project, `compute/region`, `compute/zone` and whether the account is a service account or a person (the
name of the account is dropped as it is read). `credentials.db`, `access_tokens.db`, `legacy_credentials/` and
`application_default_credentials.json` are never opened, and a link in place of a configuration file is not followed. Without
`gcloud` or the directory nothing is read. A project is known by its **id**: the id is what every command names
(`--project <id>`), what the held-command text recognises, and the same project can stand in several configurations (a `prod`
and an `admin` with another login). `kb_add_cloud_account` with `provider` gcp takes the id, or the name of a configuration that
names exactly one project; the link is stored under the id. A configuration names a project but does not prove that the login
works, so linking runs one command that asks Google, `gcloud projects describe`: it gives the project's number (what identifies
the account in the registry) and shows an expired login.
Commands run with the person's *active* configuration, so its login is the one that is tested; PartnerIT never changes it.
A collection adds `gcloud container clusters list` and, for each system that names labels, `gcloud compute instances list
--filter labels.…`. Every command is read-only, prints only named fields (`--format json(<fields>)`; a whole cluster object
holds the credentials of the legacy basic authentication), always names the project, has no prompt, and is a record in the audit
log ("Command run by the core to read a cluster or an account"). An expired login is a state with the command for you to run
(`gcloud auth login`); PartnerIT never starts a login, and never runs `gcloud auth print-access-token`. A command that waits
for a code or a browser is stopped after its time limit and shown as a login that waits for a person.

An agent says which regions and labels belong to which system with `kb_set_scope` (`regions` are regions such as `europe-west1`,
not zones, because the facts of a collection are filed by region; `tags` are the labels of the resources). Instances are read
only with the labels of a system, a GKE cluster belongs to a system's labels when its own labels match. An instance is kept with
its zone and its network tags; a web panel on such an instance is opened through an IAP TCP forward the core runs
(`gcp_iap`, see "A panel on a private Google Cloud instance"). The start instructions list a linked
project in the same index (`gcloud ... --project <id>`); `kb_system` gives each system its project, GKE clusters and the
instances of its part only, and for a GKE cluster the project it belongs to. A GKE cluster is linked to the registered cluster
with the same API server address. The rest (an agent only adds to a scope, you are notified, refusals) is as for AWS. Not done:
Cloud Asset Inventory (other kinds of resources), a zone as a field of the scope, IAP tunnels for anything but a web panel
(SSH or RDP through IAP). On Windows the core runs `gcloud.cmd` and reads `%APPDATA%\gcloud`.

**Clusters and accounts on the server.** Knowledge, "Clusters and accounts" lists what the cores uploaded, with filters by
kind, provider and system. The page of one record says what it is and whether its identity was confirmed, which part of it
belongs to each system, whether a person confirmed the production mark, which cores reach it and the state of their login at
the last check, and which other records may be the same cluster and why. What runs in it (namespaces, workloads and what
manages them, GitOps sources, host names, storage classes, EKS clusters, resources) stands on the page of each system, beside
its hosts. The pages change nothing, and the server contacts no cluster and no account. An operator sees only the systems they
may read; the others are counted.

**Secrets.** `partnerit-secrets` has 64 rules for keys, tokens, passwords in configuration, URLs and command lines,
Kubernetes `Secret` objects, Cisco and Juniper configurations, SNMP communities, SQL account statements, Redis and
PowerShell. It also recognises a password given to a program on its standard input (`echo … | sudo -S`, `chpasswd`) or in
an option that does not say so (`openssl -k`, `ldapsearch -w`, `psexec -p`). Next to them run 505 rules of the [Kingfisher](https://github.com/mongodb/kingfisher) catalog, which know the
token and key formats of single providers (cloud, CI, payment, chat and AI services); where both find the same value,
our own rule names it. Nothing is sent anywhere to check a finding. `catalog-exclusions.tsv` in that crate lists the
catalog's rules that do not run, with the reasons (noise, duplicates, identifiers that are not secret, rules about file
names). A secret written with escapes is found too (`\u0026`, `\/`, HTML entities, a JSON or YAML document inside a JSON
string), and so is one in UTF-16 text, which Windows PowerShell writes to files. Base64 is decoded only where the text
names it: `base64 -d`, `FromBase64String`, `-EncodedCommand`, and key and registry fields of Kubernetes secrets.

Four more rules know a secret by the command that prints it, because the output alone does not say what it is:

- Kubernetes: `kubectl` and `oc get secret` with `jsonpath`, `go-template`, `custom-columns` or a filter such as `jq` or
  `grep`, `create token`, `config view --raw`;
- AWS: `secretsmanager get-secret-value`, `ssm get-parameter --with-decryption`, `configure get` of a key,
  `configure export-credentials`, `sts assume-role`, `eks get-token`, `ecr get-login-password`, `kms decrypt` and others;
- Azure and Google Cloud: `az keyvault secret show`, `az account get-access-token`, `gcloud auth print-access-token`,
  `gcloud secrets versions access` and others; for any other `aws`, `az` or `gcloud` command an expression that takes only a
  field named like a credential and prints it without the name (`--query UserPoolClient.ClientSecret --output text`).

An expression (`jsonpath`, `--query`, `jq`) lets an answer through only when it is known to leave no value: names of keys,
lengths, metadata. What PartnerIT does not understand is hidden. The command is followed through pipes, variables, `$(…)`, `sh -c`, files written and read in the same line, and `ssh` or
`kubectl exec` inside a session. In an answer with names only the values are hidden; names, ARNs, versions, dates and
error messages stay. Nothing is hidden or recorded when the value does not reach the agent (`| wc -c`, `> file`,
`P=$(…)`, `| docker login --password-stdin`). A value hidden this way keeps its number and is hidden again when a later
output of the same conversation or SSH session shows it, also in its base64 form; PartnerIT keeps only a keyed digest of it
in memory. This works for values of 8 characters and more that do not read like an ordinary word or a host name.

The detection writes incidents that never hold the secret. An incident also records what the format alone says, checked
offline (`valid`, `invalid`, `expired` or `unknown`): the checksum of classic GitHub and npm tokens and of newer Azure
keys, the structure of JSON Web Tokens with their expiry and of PyPI tokens, the alphabet of AWS key ids. It is a hint
that hides and dismisses nothing, and `valid` does not mean that the credential works. The window's Incidents view and the
server's incident pages say it in words, for example "Very probably a real secret"; for `unknown` they show
nothing. Example credentials from the
providers' own documentation (AWS `…EXAMPLE`, the Azure emulators' keys) are not reported. Everything the SSH tools
return is redacted; the agents' reads of credential files (private keys, `.env`, cloud credentials, `.netrc`, `.pgpass`, kube
configs) are denied, also a search that names them in its file pattern; their own tools' output is redacted (for Copilot CLI only the output of `view` and of MCP tools;
its other tools are only detected). A Claude Code prompt with a secret is blocked, a Copilot CLI one only
detected. A tool output over 4 MiB is withheld from the model. The visible terminal shows output unredacted.

A secret in a command that an agent sends does not stop the command, in a session or in the agent's own shell: it runs, waits for
your approval or is refused as it would without the secret, and one incident records it. Claude Code, Codex CLI, Grok Build and the session tools also
tell the agent how to pass the value more safely next time. Records, the server and the approval question have a marker in the
value's place. When such a command waits for your approval, the question shows the original under it while the core still
has it in memory, so you see the fragment and the possible password before you decide; the incident then says whether the
command ran, was waiting for you or was refused. Still refused: a secret in a note, an issue, the clipboard or a file for a session, text at a password prompt of a
terminal, and, on a remote desktop, typed text that is nothing but a secret. Password fields of web pages are yours to fill; the question names
the site the value goes to. When the field is in a frame of another site, the question names both that site and the page around it, and
says that the frame gets the value. When the browser cannot confirm whose frame it is (a sandboxed frame), or the page itself
is sandboxed by its server, a warning says so. The
question about files for a page does the same.

The Incidents view says what was found, where and who saw it, for example "GitHub token in a command on
web-01.example.test. Fix the login form · Claude Code saw it." (an agent is named as its tab is titled, and by its CLI
and the start of its conversation's id once the tab is closed). Under it stand the tool and the file or command it worked on, and the lines in which the value
was found, with their numbers and the value marked and readable, so you can tell whether it is a real password and which
one. You decide "Real secret" or "Not a leak"; each button says what follows. The original lines are only in the core's
memory and only while the incident is open: they are written nowhere, the server never gets them, and the audit log
records once per incident that you looked. After the decision, after you sign out, after the core restarts and for the
incidents before the 200 newest, the same place shows the redacted lines and says why the value is missing.
The incident then leaves the open list, and in its place the view says what to do next (change the secret) and offers Undo.
Under "All" every decided incident has Undo. A decision and its undoing are both in the audit log. Details shows the rule,
the route and the rest of the record, and "Show in the audit" opens the audit on the minutes around it.
A tool result with more than 100 different secrets gives 100 incidents and one more for all the others; they do not name
the file or command, and they have no redacted lines to show later. The core keeps the 2000 newest incidents; when it needs
room, the oldest decided ones go first, and the audit log still has a record of each.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-incidents-dark.png">
  <img alt="The Incidents view with All selected. An output of a Copilot CLI tool was too large to check; an AWS secret access key stood in a command's output on web-01.example.test: the command, six numbered lines of its output with the made-up value marked, who saw it, and the decisions Real secret and Not a leak with what follows from each; below them starts the incident of a GitHub token in a command" src="branding/screenshot-incidents-light.png" width="720">
</picture>

**Audit view.** This workstation's audit records, newest first, with live updates. Each row says when, who (an agent, you
or PartnerIT itself) and on which server, then what happened and how it ended; a record about a cluster or a cloud account
names that instead. Choose the agent, the server and the time (the last hour, today, yesterday, 7 days or an exact range) at the top; text, session, kind and outcome are under "More
filters". A choice takes effect at once, the filters in effect stay in sight, and "Clear filters" removes them all. Open a
row for every field of its record and its JSON. The hash chain is verified when the view opens: "Verified" at the top opens
the result and "Check again", and a failed check is a warning over the list. A detected secret is shown by its rule and route, a
command with a marker in the secret's place, and a blocked text by the kind of secret in it, never with text. A
record of an SSH, RDP, VNC or web session names the server it is about (its host, for SSH and web also a port that is not the usual one;
never a user name, path or query), so the log can be filtered by server; records written before 2026-12-16 name none. Every
kind of record the application writes has a name in English and Polish, and a record that says something was refused or
failed has an outcome, so the filters "Refused" and "Failed" find it; `npm run check:i18n` in `partnerit-app/ui` reads the
kinds from the Rust sources and fails when one lacks a name or an outcome. The
records of every device are on the server's `/audit` pages, which show and filter by the same server, and the manager's
incident report is `/incidents/report`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-server-report-dark.png">
  <img alt="The server's incidents report: 81 incidents (78 detections, 2 outputs too large to check, 1 refused by the server), 99 occurrences, and bar tables by state (41 Real secret, 20 open, 19 Not a leak, 1 refused) and by route, from the result of a tool, the tool of Claude Code and the prompt of the user down" src="branding/screenshot-server-report-light.png" width="720">
</picture>
</details>

<details>
<summary><b>Remote desktops and the browser</b></summary>

**RDP** (on IronRDP): the certificate is decided by its fingerprint, and credentials are asked only after the
certificate is trusted. Screenshots with a coordinate grid, mouse, keys, text, clipboard, a private per-session drive,
and PowerShell through a worker with text results. Sign-in is with a local or a domain account through NLA (CredSSP
with NTLM) when the server offers it; a server without NLA, such as xrdp, gets the password over TLS after you trust its
certificate. Kerberos is not supported.

Text that an agent types on a desktop, over RDP or VNC or in a display session, is judged as the whole line when the agent presses Return, and the
question shows that whole line. After a key, a click or an interruption that may have changed the line in a way PartnerIT cannot
follow (the shell's history, a paste, a completion, your own typing), what is on it is not known, and Return waits for your
approval and says so. Plain typing and Return are not held for that. A line typed into a terminal or an editor drawn in a
web page is judged the same way; filling in the fields of a form is not.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-rdp-dark.png">
  <img alt="The window with the Windows desktop of the RDP session ai-win-app01 in a tab, view only: the bar says the agents have control, with the button Take control. The Sessions panel lists the sessions, each with its host, its account and who has control; Claude Code is in control of WIN-APP01, whose card has the buttons Show and Take control, and db-01.example.test, which you control, has Show and Give back control" src="branding/screenshot-rdp-light.png" width="720">
</picture>

**VNC** (on `vnc-rs`): VNC authentication, none, or Apple Remote Desktop (account name and password). VNC is not encrypted. PartnerIT connects from the core directly to
any address, and says that the desktop and every key cross the network readable; for a server that has SSH it opens an
SSH tunnel instead (`via`), which the agents are told to prefer. VeNCrypt and TLS servers are not supported.
On the core's own computer a port on which another person's account listens is refused before a password is asked for
(on Linux and on a Windows core; on macOS the owner is not known and nothing is refused). On a Linux core `via`, signed
in as that account, reaches it; a Windows core opens no SSH tunnels and refuses `via` for VNC too.

In the Sessions panel each desktop has **Show** (a tab where nothing you type is sent while the agents have
control) and **Take control** (Ctrl+Shift+D; the agents pause and your mouse and keyboard go to the session; Ctrl+Alt+End
sends Ctrl+Alt+Del) or **Give back control**. The menu "…" of the row has the audit of the session, **Hand over** (to an
agent) and **Disconnect**; its address, system and tunnel unfold under its state. Only what changed on the screen
travels, and a slow link gets a coarser picture until it recovers. When Windows holds an agent's RDP logon because
another account is signed in, the agent is told why and asks you first.

**Web** (`tmux_web_*`): PartnerIT starts an installed Chrome, Chromium or Edge headless with a fresh profile that is
removed when the session ends. Sites see the browser's ordinary user agent, not its headless one, because some
sign-in pages give a headless browser no session cookie and then ask you to allow cookies. Every site new to a session, a certificate, a password, a one-time code and an HTTP
login are questions in the window, and their answers never reach the agent. The agents read the page as text and
click, type, select and answer dialogs; a click or a key that presses Delete and the like waits for approval with a
picture of the element. What counts is the button that is really pressed: the one under the click (also one drawn without
a button's role, by its text) and the one Enter submits a form with. For an element in a frame of another site the
question names that site. When you have control and a script of the page opens a dialog, its bar names the site that asks, also when
that is a page in another tab than the one you see. The approval of a risky answer to a page's dialog shows the text
the agent would enter. Secrets on a page are redacted. What you type while you have
control is not shown to the agents: a field you edited, a rich-text editor included, says only that you edited it, also
after going back to the page, its text is left out of the names of other elements, and screenshots cover it. A password
you entered is also left out wherever the page repeats it: in its text, title, dialogs and lists. While you have control the agents are not
told which page you are on, and at any time they get a page's address without its query, where a form or a login puts what
was entered. What a page prefilled by
itself stays readable, except when you typed on it before it had finished loading. A page that
draws the text itself, as a terminal or a code editor in the page does, still shows what you typed there. An accepted certificate is checked again against the certificate the
browser itself received once the page loads; when they differ, the tab is emptied and you are asked about the
browser's certificate. When you accept a changed certificate, the earlier one is no longer accepted in any open
session. A page that navigates by itself all the time gets at most 60 audit records a minute, and one
more says how many were left out. "Show" opens the page in a tab where you can take control. On a Windows
core the browser starts too (Chrome or Edge); the browser and its helpers end with the session or with the core.

**A panel behind an SSH host** (what you would reach with `ssh -L`): `tmux_web_open` takes `via`, the SSH account and
host, and the agents are told to use it instead of a tunnel of their own. The core opens the SSH tunnel as it does for
VNC: its host-key and password questions are yours, in the window, and the agent never sees them. The browser keeps the
panel's real address, so its certificate is checked (and asked about) for that name, and virtual hosts and cookies work
as they do on the panel's own network; only that host and port go through the tunnel, every other site the page uses is
reached from the core directly, but a private or local address only when that site is itself approved in the session.
With `to` the SSH host connects to another name or port (for example its own
`localhost:8443`). When an agent asks for a tunnel, of this kind or one of those below, that ends elsewhere than the address
says, you are asked before the page opens: the question names the tunnel and its end, and your yes counts for that address
and that end until the core stops. A tunnel to the address's own host and port, and one to a service, an instance or a
virtual machine by its internal name in the cluster or the cloud, needs no question. The questions for a password, a login
or a file, the approvals and the agents' results name the end as well, and a certificate you accept behind a tunnel counts
only for the same end. The tunnel shows under its session in the Sessions panel data, ends with the session, and ends the
session when it drops; the audit log has its opening and closing (`ssh_forward_opened`, `ssh_forward_closed`) and the
session's `web_opened` names it. The knowledge base records the way in with `via`. A panel you open yourself from a
host's web access entry that has `via` goes through the tunnel the same way. The Connect dialogs offer it under “How the panel is reached”, and the session's card, its row and its tab show the tunnel; the local-browser mode routes the tunnelled connection the same way. A Windows core opens no SSH tunnels and refuses `via`.

**A panel inside a Kubernetes cluster** (what you would reach with `kubectl port-forward`): `tmux_web_open` takes
`kubernetes`, a kubectl context of the core with the namespace, the service (or a pod) and its port, and the agents are
told to use it instead of a port-forward of their own. The core runs `kubectl port-forward` itself, with the same rules
as an agent's kubectl commands: only a context linked to a cluster of the registry is used (an unlinked one is refused
with the advice to link it or ask you), a context whose file now names another server is refused, and a cluster outside
the agent's workspace is asked of you first. `kubectl` listens on 127.0.0.1 on a port it chooses; the core waits until
it is forwarding, starts it again on the same port when it ends on its own (at most three times in two minutes), and
otherwise ends the session. A forward that is still being opened has a card of its own in the Sessions panel, and "Stop
opening" in its menu "…" stops it. The session's card says for half a minute that the core started the forward again, and
which restart it was. A session whose tunnel ended on its own, and one an agent asked for whose forward did not open,
keeps its card for five minutes with the reason and what you can do about it, or until you press Dismiss; the same holds
for the cloud tunnels below. The browser keeps the address the agent gave: an ingress host that `kb_system` lists for
the service, or the service's DNS name; only that host and port go to the forward. The forward shows under its session
in the Sessions panel data (a `tunnel` row of kind `kubernetes`) and ends with the session; the audit log has its
command, its opening, restarts and closing (`kube_forward_opened`, `kube_forward_restarted`, `kube_forward_closed`,
`kube_forward_failed`), never kubectl's output. The knowledge base records the way in on the cluster's record: a web
entry with the URL and what the core forwards to (`kubernetes`, for example `monitoring/service/grafana:3000`); opening
that entry yourself uses the core's first linked context of the cluster. Unlike the SSH tunnel's private socket, the
forward's port on 127.0.0.1 can be reached by every local user of the core's computer while it is open, because
`kubectl` offers nothing else. The other way round, the session never sends anything to that port when another account
of the core's computer listens on it instead of the tool (on Linux and Windows; macOS does not tell whose it is); the
same holds for the AWS, Google Cloud and Azure tunnels below. The Connect dialogs offer it under “How the panel is reached”, and the session's card, its row and its tab show the tunnel.

**A panel on a private AWS host** (what you would reach with `aws ssm start-session --document-name
AWS-StartPortForwardingSession`): `tmux_web_open` takes `aws_ssm`, a linked AWS profile of the core with the instance
id and the port, and `remote_host` when the panel is on a host the instance reaches (an internal load balancer) rather
than on the instance itself; the agents are told to use it and never to start a Session Manager session of their own.
The core runs `aws ssm start-session` itself with the same rules as its other `aws` commands: only a profile linked to
an account of the registry is used (an unlinked one is refused with the advice to link it or ask you), a profile that
now reaches another account is refused, and an account outside the agent's workspace is asked of you first. An expired
SSO login is refused with the command you run (`aws sso login --profile <name>`); PartnerIT never starts a login. A
core without `session-manager-plugin` refuses with where to get it. The core picks a free port on 127.0.0.1, waits
until the plugin is listening, starts the session again on the same port when it ends on its own (at most three times
in two minutes), and otherwise ends the web session. On a Linux core, closing the session first asks the plugin to end its Session
Manager session and gives it up to three seconds for that, so it does not stay open on AWS's side; on a Windows core `aws` and the plugin are ended at once, so nothing listens on the port any more, but the Session Manager session stays open on AWS's side until AWS ends it at its idle timeout. The browser keeps the panel's real name; only that host and
port go to the forward. The forward shows under its session in the Sessions panel data (a `tunnel` row of kind
`aws_ssm`) and ends with the session; the audit log has its command, its opening, restarts and closing
(`ssm_forward_opened`, `ssm_forward_restarted`, `ssm_forward_closed`, `ssm_forward_failed`), never the output of the
CLI or the plugin, which names the Session Manager session. The knowledge base records the way in on the account's
record: a web entry with the URL and what the core forwards to (`aws_ssm`, for example `i-0123456789abcdef0:8080`);
opening that entry yourself uses the core's first linked profile of the account. As with `kubernetes`, the forward's
port on 127.0.0.1 can be reached by every local user of the core's computer while it is open. The Connect dialogs offer it under “How the panel is reached”, and the session's card, its row and its tab show the tunnel.
The account collection does not list EC2 instances (the agents find
the instance with a read-only `aws ec2 describe-instances`).

**A panel on a private Google Cloud instance** (what you would reach with `gcloud compute start-iap-tunnel`): a
Compute Engine instance without an external address, reached through Identity-Aware Proxy's TCP forwarding.
`tmux_web_open` takes `gcp_iap`, a linked Google Cloud project of the core with the instance's zone, its name and the
port; the agents are told to use it and never to start an IAP tunnel of their own. The core runs `gcloud compute
start-iap-tunnel` itself, with your active gcloud configuration and the same rules as its other `gcloud` commands: only
a project linked to an account of the registry is used (an unlinked one is refused with the advice to link it or ask
you), and a project outside the agent's workspace is asked of you first. An expired login is refused with the command
you run (`gcloud auth login`); PartnerIT never starts a login. A core without `gcloud` refuses with that. When IAP
refuses the login (it needs the role IAP-secured Tunnel User, `roles/iap.tunnelResourceAccessor`) or no firewall rule
lets IAP's range 35.235.240.0/20 reach the port, the refusal says which, and the agents are told not to change IAM or
firewall rules themselves. The core picks a free port on 127.0.0.1, waits until gcloud prints that it is listening,
starts the tunnel again on the same port when it ends on its own (at most three times in two minutes), and otherwise
ends the web session; on a Linux core closing the session ends gcloud with a termination signal first; on a Windows core gcloud and everything it started are ended at once. The browser keeps the panel's
real name; only that host and port go to the forward. The forward shows under its session in the Sessions panel data (a
`tunnel` row of kind `gcp_iap`) and ends with the session; the audit log has its command, its opening, restarts and
closing (`iap_forward_opened`, `iap_forward_restarted`, `iap_forward_closed`, `iap_forward_failed`), never gcloud's
output. The knowledge base records the way in on the project's account record: a web entry with the URL and what the
core forwards to (`gcp_iap`, for example `europe-west1-b/grafana-1:3000`); opening that entry yourself uses the core's
first linked project of the account. The project's collection already lists the instances that carry a system's labels,
with their network tags, so the agents can find the instance there. As with `aws_ssm`, the forward's port on 127.0.0.1
can be reached by every local user of the core's computer while it is open. The Connect dialogs offer it under “How the panel is reached”, and the session's card, its row and its tab show the tunnel.

**A panel on a private Azure VM** (what you would reach with `az network bastion tunnel`): a virtual machine without a
public address, reached through an Azure Bastion host's native-client tunnelling. `tmux_web_open` takes `azure_bastion`:
a linked Azure subscription of the core, the Bastion host's name and resource group, the VM's resource id and the port
on the VM; the agents are told to use it and never to start a Bastion tunnel of their own. The core runs `az network
bastion tunnel --name <bastion> --resource-group <group> --target-resource-id <VM id> --resource-port <port> --port
<local port> --subscription <id>` itself, with your `az` login and the same rules as its other `az` commands: only a
subscription linked to an account of the registry is used, the VM must be in that subscription (a VM that a Bastion host
reaches in another subscription's peered network is refused, so the workspace question and the records name one account),
and a subscription outside the agent's workspace is asked of you first. An IP address is not taken as a target: the
bastion extension tunnels to an address only on ports 22 and 3389. What the Bastion host needs, from Microsoft's
documentation: the Standard or Premium SKU with native client support turned on (Basic and Developer have no tunnels),
and the `bastion` extension of the Azure CLI on the core. A Bastion host without native client support is refused with
a sentence that says so; a core without the extension is refused with the command you run (`az extension add --name
bastion`): PartnerIT never installs an extension. An expired login is refused with `az login --tenant <tenant>` for you
to run; PartnerIT never starts a login. The core picks a free port, waits until az says the tunnel is ready, starts the
tunnel again on the same port when it ends on its own (at most three times in two minutes), and otherwise ends the web
session; on a Linux core closing the session ends az with a termination signal first; on a Windows core az and everything it started are ended at once. The browser keeps the panel's real name; only
that host and port go to the tunnel. The tunnel shows under its session in the Sessions panel data (a `tunnel` row of
kind `azure_bastion`) and ends with the session; the audit log has its command, its opening, restarts and closing
(`bastion_forward_opened`, `bastion_forward_restarted`, `bastion_forward_closed`, `bastion_forward_failed`), never
az's output. The knowledge base records the way in on the subscription's account record: a web entry with the URL and
what the core forwards to (`azure_bastion`, `<bastion resource group>/<bastion>/<VM resource group>/<VM>:<port>`, for
example `rg-net/bastion-1/rg-apps/grafana-1:3000`); opening that entry yourself uses the core's first linked
subscription of the account. A failure that shows only once a connection is made (the VM does not answer on the port, a
network security group refuses the Bastion host) is not reported by az, so the page simply fails to load. As with
`gcp_iap`, the tunnel's local port can be reached by every local user of the core's computer while it is open. Azure
Bastion is billed by the hour from the moment it is deployed. The Connect dialogs offer it under “How the panel is reached”, and the session's card, its row and its tab show the tunnel.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-browser-dark.png">
  <img alt="A browser tab of the window, view only while the agents drive it: the users page of a demo admin console at admin.example.test lists four operator accounts; above it the address of the page and the button Take control" src="branding/screenshot-browser-light.png" width="720">
</picture>

**The local-browser mode** (off by default; "Open web pages on this computer", unfolded under each remote
core in Settings) runs a core's browser on your own computer while the core stays in charge: the core drives it and opens
every connection the page makes, so the page reaches only what the core reaches. Sites approved in the session pass
(with the rest of the same registrable domain), as long as the name does not move from the internet to a private
address, or from anywhere to the core's own computer; a host whose resolved address is loopback, private, link-local or
carrier-grade NAT is refused; every other host waits for your answer. A page can have 20 questions open at once, a session can
ask about 100 hosts, and what goes beyond that is refused. Before the core gets the browser, the window
checks that it really sends its traffic through the core (a managed browser policy can override the switches PartnerIT
starts it with) and allows no WebRTC over UDP; otherwise the local browser does not start. Its profile lies in a fresh
directory only you can read. When the window's link breaks, the session's
calls are refused; the browser never moves to the core's computer.
</details>

<details>
<summary><b>Systems, knowledge base and issues</b></summary>

PartnerIT starts without any system. A host gets into the registry in three ways. An agent's first connection to it
records it by the fingerprint of its SSH host key (or RDP certificate) and announces it with a notification and a count
on Systems, never with a dialog that interrupts work. In the Systems view (Ctrl+Shift+K) you name a new system (name,
issue prefix, and optionally its system groups: systems of one group share a description and an issue database, and a system may be in up to 16 groups; type a group and press Enter or a comma, or pick one that other systems already have from the suggestions), assign the host to an existing one, attach it to a system another station already named, or decide
later. After an attach the window reports what it took from the server, what was refused and which secrets were replaced. Hosts that share a host key under different names (copies of one image) stay separate and are marked as clones. When a session shows a machine with the key of a known host but another name, with a key that several hosts share, or with a new key at a known address, PartnerIT asks "Is this the same machine?" on the session's card in the Sessions panel and on the host's page, with what the session shows beside what is known; for a new key or RDP certificate both fingerprints of that kind are shown, the one your answer would add and the one on record. Until you answer, nothing is recorded for the session and agents of a workspace cannot use the machine. A clone that also kept its name looks like one host with several addresses: "An address is another machine…" in the host's menu makes it a host of its own. A prefix is unique within its workspace: the same name and prefix may be used again in another one. The prefix `general` belongs to the issues of no system, so no new system gets it. The window and the server's pages then show the workspace beside a system that shares its name.
A Windows machine reached over both SSH and RDP is joined into one host when its collector (`windows.ssh_host_keys`) reads the machine's own SSH
host keys and an SSH connection has seen one of them at the same address (ports 22 and 3389). Keys that a machine only reports join nothing:
they stay a fact about it, and the agent is told what would show that the two are one.

In the second way you write it down yourself: **Add host** in the Systems view takes an address and a port, and, when
they help, the name to show, the name the machine reports and the system. Nothing connects. **Add system** makes a
system without a host. When a similar system or host exists, the form names it and you choose: open the existing one,
or add another. A host added by its address alone can be told from another one at the same address only by its machine
name, so the form then asks for one. Both can be edited later from the menu on their page. The prefix of a system can
change too: its issues then get new identifiers, the form says so before you save, and the old identifiers still lead to
them. The address and the machine name of a host can change until a connection has
identified it.

The third way needs no connection either: an agent that finds a system or a host (in an inventory, a configuration, a
monitoring panel, or because you named it) adds it by itself with `kb_add_system` (name, issue prefix, optional `areas`, the list of its system groups,
reason) and `kb_add_host` (address and port, optional machine name and system, where it was found), and can write
notes, facts and issues for it in the same conversation. What an agent in a workspace adds is in that workspace. `kb_add_host` also places a known host in a system. You are
not asked, but told: a notification, the count on Systems until you open the view, and a record in the audit log; the
Systems view shows which agent added the entry, when and why. An agent cannot rename or delete a system, delete or merge
hosts, or take a host out of a system. When a similar system or host exists the tool refuses and lists it; there is no
limit on how many systems or hosts one conversation adds. A host nobody has connected to, added by an agent or by you, is marked "Not
connected yet". Its first connection to the same address and port
completes the same record with the host key or certificate, so its notes stay; that connection still asks you about the
unknown key as always. When a machine with another name answers at the address, it becomes a host of its own and the
added one keeps waiting.

**Issues** (Ctrl+Shift+I) shows the issues of every database of the core in use: an overview with numbers and what is ready
to start, a tree by parent and dependency, and the lists Ready, Open and All, with a search and filters by system, host,
state, type and priority. An issue opens beside the list with its description, comments and dependencies; you can create,
edit, comment, close (with a reason) and reopen it. What an agent created is marked with the agent. The text of an issue is
shown as plain text, because an agent may have written it: no links, no images. **Give to an agent…** opens Start agent with
the issue, which becomes the agent's first task. The page of a system and of a host in Systems lists its open issues and
starts a new one with the system and the host filled in. Dependencies between issues can be read there, not changed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-issues-dark.png">
  <img alt="The Issues view narrowed to the workspace Client Aurora / Production, with 4 open issues outside it. At the left the 8 open issues of Shop with their priorities and, where they are about one, their host. At the right the first one, shop-12, an expiring certificate on web01.example.test that Claude Code reported: Ready, critical, with the buttons Give to an agent, Edit and Close issue, its description, when it is done, the issue that waits for it and the start of its comments" src="branding/screenshot-issues-light.png" width="720">
</picture>

An issue can be about one host of its system: the agent names the host when it creates or updates the issue (`bd` with
`host`), the issue gets the label `host:<short id>`, and lists can be filtered by it. The host must be in that system. The
lists of open issues an agent gets name the host, also when it has left the system since or its record was merged.

`kb_collect` runs read-only collectors through the host's guarded SSH session, visible in the terminal and audited
command by command, or on Windows through the RDP session's PowerShell worker. Whatever an agent notices about a host's
or a system's architecture while it works, over any channel, it records with `kb_fact`, with the date, the session,
the channel and the basis; a collected value of the same key wins and a differing one is marked as a conflict. A fact
with a secret is refused. A note, or the basis of a fact, may take up to 200,000 bytes; how many systems, hosts, clusters or accounts
an agent adds in one conversation, and how many namespaces, regions or tags a system has, is not limited. When a tool refuses a call or cuts a
result, its answer tells the agent the reason, the limit and what to do instead. Facts recorded on one core reach the agents of the others through the server within minutes.
Every host also names the cores it is reached from, and the agents are told to connect from a listed core or tell you
which core to use.

The collectors fit Linux, FreeBSD and Windows hosts. `windows.features` reads the roles and features of Windows Server only
and needs an elevated administrator.
The Systems view (Ctrl+Shift+K) opens with the keyboard in **Find**: a few letters of a name, an address, a system or its
prefix and Enter show the host. Its page has the address, the ways in and the newest notes first, then the generated
document and the facts, and at the end **Manage** with the host's systems, the collection settings (only the collectors
that fit its operating system; the rest are under "Other systems") and the history. You can write notes of your own there,
and change or delete them; everybody else's notes are read-only. A note that holds a secret is refused. When the note
was changed on another device meanwhile, you see that version before you choose which one stays.

**Move to a system…** in the menu of a host's page moves the host to another system, one that exists or a new one made in
the same step, for example one with the same name and prefix in another workspace. To move several, choose them with the
boxes in the list of a system's hosts. Everything collected about the hosts goes with them, also the notes and the issues
that are only about them; under another prefix the issues get new identifiers, and the old ones still lead to them. An issue that also names a
host that stays, stays. Before the move you see what goes, what stays and why, which links between issues are cut, and
which running agents gain or lose access. A move that was interrupted is completed when the core starts next.

**Delete host…** in the menu of a host's page shows first what goes: its entry, its facts, ways in and notes. You type
the host's name to confirm. Issues about it stay, without its name, and so do the audit log and the trusted SSH keys. While
this core has an open session to the host, it cannot be deleted. A later connection to the machine adds it again.
A system can be deleted for good, whatever it holds: choose **Delete system…** in the menu of its page and type the
system's name to confirm (the core command is `registry_system_delete`). Its hosts go back to "Without a system",
and its notes, generated document, collection settings and issue database are removed on the core and, through the
synchronisation, on the server, which also refuses later uploads about it. Another core that still holds the system
keeps its own copy. On the server a deletion removes the system or the host record for everybody only when the person who
deleted it created it or is a manager or an administrator; from anyone else it removes only what that person's own cores
uploaded about it, and the system, its hosts, its notes and the other people's data stay (the hosts you unassigned while
deleting stay in the system for the others; the question before the deletion and the message after it say so when the window knows that you did not create the system). A deletion that the server accepted for everybody stays so, also when the role of the person who made it is taken away later or the account is removed.

Direct connections. A host in the Systems view lists its ways in: SSH, RDP, VNC and web panels, as you
entered them, as its configuration or a connection showed them, or as an agent suggested them, with where each comes
from and when, and the marks "to be confirmed", "values differ", "gone from the configuration" and "did not answer".
What another person's core or another of your own cores shared, and a route that an agent suggested, waits for your
confirmation on this core; your own entry stays yours when a different one arrives.
The connection dialog, and the list beside its Confirm button, name each value that waits, with where it came from; you confirm the values
shown, never one that is only listed as different. In a small window the dialog's button first brings them into view.
The core opens exactly what the dialog showed: when the way in changed in between, or got a value that waits for your
confirmation, it opens nothing and the dialog shows it again.
Check asks the core whether the address answers as that protocol. With more than one core linked, a list chooses the
core that Check and the probe run through (by default the core that lists the host); a result from another core is
shown marked "not stored" and is gone at the next reading; the first time a host is shown, the core checks its
default ports once and offers what answered (a host name is looked up as `ssh` would, so an alias of your `~/.ssh/config` works); when
it has nothing to add it says why: what answered is already listed, the name does not resolve from that core, the host
has no address, or nothing answered. Check, editing and retiring a way in are in the menu of its row; the probe can be repeated from the menu of the list.
**Add a way in…** records one yourself (no password field: the window asks for the
password when it connects); added from the Connect dialog, it is chosen there at once. "Ask an agent to find it" sends a prepared task, which you can edit first, to an agent
running in a tab on any linked core, as if you typed it and pressed Enter; or it starts a new agent on the core in use
(the CLI and directory last chosen in Start agent) and sends the task when its prompt is ready. A question the CLI itself shows (such as folder trust) holds
the task until you answer it; one that comes up while the task is being typed leaves the Enter to you, and so does an
agent whose screen does not show the typed task.
Connect (also Ctrl+Shift+O, from anywhere: pick a host by typing) opens your own session through the core you choose:
only your keys reach it, and no agent can use it. For a host the registry does not have, type its address in the same
field (`10.0.0.5`, `admin@web01:2222`, `https://…`): the last row offers to connect to it, and you choose the protocol,
the port and the account. A web panel can also be reached through a tunnel the core opens: under “How the panel is
reached” choose an SSH host, a Kubernetes service or pod, AWS Session Manager, Google Cloud IAP or Azure Bastion, and
only that way's fields appear (the port behind the tunnel defaults to the address's own, and the cluster's context or the
account's profile, subscription or project defaults to the one linked to the host's record). No credential is asked
there: the core uses the logins already on its computer, and when one has expired the dialog shows the command to run
in your own terminal (`aws sso login`, `az login`, `gcloud auth login`); PartnerIT never runs it. The session's card says
which tunnel it goes through and whether it is open, still opening, started again or closed, and why it ended. The core records the host only after a successful login (for VNC and web panels, once the
connection succeeds); a failed or cancelled attempt records nothing. While an RDP, VNC or web session
connects, the Connect dialog says what it waits for and steps aside for a question; Cancel (or Escape) stops the
attempt itself and brings back what you typed, as an error does. An SSH login runs on its own tab, with Cancel in the
bar over the terminal and, when it fails, "Change and try again"; its password question is shown there too, so the
other tabs stay usable. An agent that needs the session asks; you answer in the session's tab or the
Sessions panel, can share none or some of the last lines, and take the session back at any time (in its tab, or in the menu "…" of its row).

Issues: the agents' `bd` tool and the view Issues run a bundled, pinned `bd` 1.3.4, with one database per system, one
shared by the systems of a system group and a general one for issues of no system; allowed commands only and secrets refused. A read of a system that has no database yet returns an empty result, `unclaim <id>` gives a claimed issue back, and `--force` works on `close`, `update` and `unclaim` to override a refusal of `bd` (open children, a blocker, another actor's claim). The window uploads the journals to the server, which shows them on `/issues`.
</details>

<details>
<summary><b>Workspaces</b></summary>

A workspace groups systems and hosts, for example of one client, a project or an environment, and can hold further
workspaces (up to 8 levels in the application; the server holds at most 5000 workspaces, and 500 made by one person, and chains of up to 64 and ignores more; deleted workspaces do not count). Until you make the first one (**Add workspace** in the Systems view, offered once it holds a
system or a host) the window shows nothing else of them.

- **The Workspace filter** in Systems, Issues, Audit and Incidents, among each view's other filters, narrows that view to
  one workspace and those inside it; **All workspaces** shows everything again. Each view keeps its own choice, per core,
  while the window is open; Clear filters in Issues and Audit clears it too, and an audit or an issue opened from another
  place shows all workspaces. Issues of a system group or of no system, and audit records without a system, a host or an
  agent, show only under "All workspaces". Sessions, agents and questions are always all shown, with the name of their
  workspace. The number on Incidents counts every open one.
- **A host** is in each workspace of its systems; a host without a system has a workspace of its own. Moving a system, or a
  host that is in no system (the menu of its page), says first which running agents gain or lose it.
- **Equal names.** Two systems may have the same name and prefix in different workspaces, so their issues can have equal
  identifiers. Lists, choices and issues then name the system with its workspace.
- **Deleting** a workspace deletes nothing in it: its content moves one level up, and you see first what that is.
- **An agent** is started in a workspace or in none; the choice, offered in Start agent, stays for its whole life. Start agent
  is the only place where it is chosen. It proposes the workspace of the last agent you started there on the same core
  while the window is open (none before that), or the workspace of the issue's system when you give the agent an issue. Its tools give it
  only the systems, hosts, knowledge and issues of that workspace and of those inside it; issues of a system group only when the whole
  group is in it, and never the general ones. Display sessions are not narrowed. Before it connects to a known host
  elsewhere, you are asked on its tab and in the Sessions panel. **Allow the host** covers that host for every protocol and account until the agent
  ends; no answer within 5 minutes refuses it. When a web session reaches a new site on such a host, your answer covers
  only that site in that session. Logins and the approval of risky commands stay as they are.
- **With a server** the workspaces are shared: everybody in the organisation sees a change. On the server's pages the list of
  systems, the registry, the issues, the incidents and the audit log can be filtered by workspace; nothing is changed there.

</details>

<details>
<summary><b>The window and its keyboard</b></summary>

The terminal is the content; the rest is a thin frame: the tabs, **+** and one **Menu** at the top, the terminal of the selected tab,
and a status bar with the window's version (with **Check for updates**, or **Update to <version>** when the check found a newer release, or **Restart to use <version>** when it is installed already) and **What's new?**, the core in use, the synchronisation state, the work mode and the shortcuts. The window opens with a start screen (a
terminal, an agent, a connection), not with a terminal. When the tabs do not all fit, a button with their number lists
every one. In a window narrower than 1440 px the open incidents are an icon beside the Menu, and
below 1120 px so are the other buttons there. Incidents is coloured only while an open one is very probably a real secret or has already reached the
model, a host or a disk. The core in the status bar also says when another core has lost its link. The window follows the system's light or dark appearance and forced colours, and holds its
layout from 800 × 600 and at twice the default text size. A question of `ssh` or `su` says what is asked and for which
server, also when `ssh` asks for a server on the way (`ProxyJump`); a question about a host key or a certificate has the keyboard on Refuse, which is always the first button. When
a small window or large text leaves a part of what you decide about out of view (a command, a fingerprint, a warning), the button that
approves, removes, moves or connects says **Show the rest** and brings that part into view first; refusing works at once. One question is open at a time and stays until you answer it; the others wait, and it says how
many. When a question closes by itself while you answer it, what you typed is cleared and your keys go nowhere until you press Escape or
Continue. If you had typed nothing, they work again after a moment. A question that you did not cause, for example an agent's connection asking
for a password, does not take the keyboard while you type: a notification, or a line in the dialog you type in, offers it, Ctrl+F6
opens it, and it opens by itself 10 seconds after your last key or click in a terminal, a desktop or a field, or once you send the
form. While a connection of your own is being made it waits too, for at most 30 seconds, and the question of your connection comes first. The window runs in the system's WebView: WebKitGTK on Linux and
WebView2 on Windows.

Terminals, commands and paths use one monospace font: Cascadia Mono on Windows, DejaVu Sans Mono or Liberation Mono on
Linux, the system's own on macOS. The window contains Cascadia Mono for a Windows that lacks it. The terminal draws
every letter on whole pixels through WebGL, so equal letters look equal; where WebGL 2 is missing, or the graphics
driver drops it, the terminal goes on with a plainer drawing, in which the edges of equal letters can differ slightly.
Letters that are jagged in the whole window, on a Windows you reach through a remote desktop, can also mean that the
connection has font smoothing switched off: switch it on in the remote desktop client (in Remote Desktop Connection:
Experience, Font smoothing) and connect again.

The top bar has the tabs and, at its end, **+** and **Menu**. **+** opens a new tab: a new terminal on the core in use,
Start agent or Connect, each with its shortcut. **Menu** has the panels and views (Approvals, Sessions, Audit, Incidents,
Issues, Systems), each with its shortcut and its count, then Settings. In the server work mode it also shows at its top
who is signed in (the account, its roles and the core it signed in on or through) and ends with Log out; in the
standalone mode it has neither. Beside the menu stands, besides **+**, only what you should see without opening it: held
commands, sessions that wait for you and open incidents. Audit, Incidents, Issues and Systems each open as a tab of
their own at the end of the strip, one tab each, and close like any tab: its X, Ctrl+Shift+W, or Delete on the focused
tab (Escape in the view closes it too). Closing one ends nothing and asks nothing. A link to a view from elsewhere (the
audit of a session, the issues of a system) shows that tab with the new filter. These tabs are not kept when the window
closes. From a terminal, Ctrl+Shift+F6 goes back through the window to the menu: once, or twice with a side panel
open. Enter opens it.

The status bar says the work mode beside Shortcuts: "Standalone", or "Server" with the signed-in account's name (in a
window narrower than 1120 px the name is only in the tooltip). Its tooltip has the details, and pressing it opens Settings, whose first setting is the work mode.

A terminal keeps its own keys: Tab, Escape, the function keys and every Ctrl or Alt combination go to the program in
it. The window takes only Ctrl+Shift with a letter or `?`, Ctrl+Page Up or Page Down, Ctrl+F6 and Ctrl+Shift+F6.

On Linux and macOS a new terminal starts your shell as a login shell, as an SSH login does, so your profile files build
the environment (RVM, nvm, pyenv, conda) and no variable of the core's own `PATH` reaches it half-set. An agent's launch
keeps the core's `PATH`.

| Keys | What it does |
|---|---|
| Ctrl+Shift+T | New terminal |
| Ctrl+Shift+N | Start an agent |
| Ctrl+Shift+W | Close the shown tab |
| Ctrl+Page Down, Ctrl+Page Up | Next tab, previous tab |
| Ctrl+Shift+A | Open or close the approvals |
| Ctrl+Shift+S | Open or close the sessions |
| Ctrl+Shift+L | Show the audit tab, or go back to the tab shown before |
| Ctrl+Shift+X | Show the incidents tab, or go back to the tab shown before |
| Ctrl+Shift+I | Show the issues tab, or go back to the tab shown before |
| Ctrl+Shift+Y | Open or close the synchronisation (server mode only) |
| Ctrl+Shift+K | Show the systems tab, or go back to the tab shown before |
| Ctrl+Shift+O | Connect to a host: the host shown or focused in the Systems view, or one you pick by typing, or a new address |
| Ctrl+Shift+D | In the tab of a session that agents use (SSH, remote desktop, web page): take control, or give it back to the agents. In your own terminals the key goes to the program |
| Ctrl+Alt+End, Alt+Home, Alt+Page Up, Alt+Page Down | While you control a remote desktop: Ctrl+Alt+Del, the Start menu, switch programs |
| Ctrl+F6, Ctrl+Shift+F6 | Next or previous part of the window; first, a question that waits while you type |
| F6, Shift+F6 | The same, when the keyboard is not in a terminal |
| Ctrl+Shift+C, Ctrl+Shift+V | Copy and paste in a terminal |
| Ctrl+Shift+? | The list of shortcuts |
| Escape | Close the panel, view, menu or dialog that has the keyboard |

No key decides an approval from outside the panel: Approve has to be reached and pressed on purpose. A character that cannot be seen,
or that turns the direction of the text, stands as its code (U+202E) in a command and in every text of an agent, a host or a page beside a
decision, and in the audit.
</details>

## Architecture

- **The window** (`partnerit-app`, Tauri 2 with a Vue 3 interface) is the interface only. It runs no session, agent or
  service itself and reaches everything over a link to a core.
- **The core** (`partnerit-core`) is one Rust program per account, started on demand. It holds the terminals, the SSH,
  RDP, VNC and web sessions, the MCP server, the approval gate, the audit log, the leases, secret detection and the
  knowledge base.
- **The server** (`partnerit-server`, Nuxt 4 with PostgreSQL) is optional: sign-in (OAuth 2.0), users and roles, the
  intake of what the windows upload, and the manager's views.

The window links a core on the same computer over a private socket (a named pipe on Windows), and a core on another
computer over SSH, WSS or, for a Windows core, RDP. Credentials go only from the window to `ssh`, the RDP client or the
VNC client. When that client runs in a core on another computer, they travel only over the encrypted, authenticated
link between the window and the core, straight into the client, and are not stored there. They do not pass through
the agent or the model. What the guards do not protect against is under
[Protection limits](#protection-limits).

## Building and testing

**Window and core versions.** A window and a core link when their link protocols are compatible, whatever their
versions of PartnerIT, so a change to one program does not force an upgrade of the other. The protocol is one number,
`PROTOCOL` in `partnerit-app/crates/link/src/handshake.rs`, with `MIN_PROTOCOL`, the oldest one a build still speaks;
both ends send theirs in the handshake and a link opens when the older of the two current protocols is one both still
speak. A core lists the commands it serves in its welcome, and the window marks a feature that a slightly older core
lacks as needing a newer core instead of failing. **For contributors:** raise `PROTOCOL` only for an incompatible change
of the link (a message, field or rule of `crates/link/PROTOCOL.md` the other side would misread or refuse, or a command
whose arguments or answer change meaning), and raise `MIN_PROTOCOL` with it unless you keep the code for the old one. A
new command, a new optional field or a new event needs no change. Releases before v0.2.10 have no protocol number: a
v0.2.10 or newer window refuses such a core and says to update it, and such a core refuses every window but its own
version.

You need Linux with Rust, Node.js and Docker (or Podman), and the `webkit2gtk-4.1`, `gtk3` and `libsoup3` libraries.

```bash
cd partnerit-app
sidecars/fetch.sh                          # bd, downloaded and checked against sidecars/manifest.json
../scripts/run-limited.sh sidecars/build-core.sh   # the core; run it again after a change in partnerit-core/
(cd ui && npm install && npm run build)    # the page; the window embeds ui/dist
../scripts/run-limited.sh -m 6G cargo build -p partnerit-app --features custom-protocol
target/debug/partnerit-app
cargo test -p <crate>                      # the tests of what you changed
```

`scripts/run-limited.sh` caps a build's memory (4 GiB by default, `-m 6G` for the window) so a runaway process is
killed alone with exit code 137, and `--heavy` runs heavy builds one after another. `cargo run -p partnerit-app
--features dev-no-login` gives a development window in the standalone mode that keeps its files under the temporary
directory. A release build never contains the test driver or the test-only login bypass;
`partnerit-app/scripts/check-release-has-no-test-driver.sh` fails when they reach a default build.

<details>
<summary><b>The server, and trying the window with it on one workstation</b></summary>

```bash
cd partnerit-server
npm install
cp .env.example .env                  # development only
docker compose up -d db               # development PostgreSQL
npm run migrate                       # the server never migrates by itself
npm run create-admin                  # asks for e-mail and password, prints the TOTP key
npm run build && npm run typecheck && npm run check:i18n
npm run test:e2e                      # PostgreSQL container, production build, login, sync, manager API
```

`npm run preview:pages` serves the pages with made-up data on `127.0.0.1:38493` with a throwaway database in a container;
`npm run preview:pages -- code operatorA` prints the e-mail, the made-up password and the current code of a preview
account. Start the window built above, choose "Multi-user (server)" and the address `http://127.0.0.1:38493`.
</details>

<details>
<summary><b>End-to-end tests</b> (<code>partnerit-app/tests/e2e-*.sh</code>)</summary>

Each script starts what it needs (containers on `127.0.0.1` with visibly fake passwords, removed at the end) and
prints one `PASS:` or `FAIL:` line per assertion. `PARTNERIT_E2E_ONLY="<case>"` runs only the named cases;
`PARTNERIT_E2E_CLIS=` runs no case with a real agent. Cases with a real agent cost short model runs, need the CLIs
installed and logged in, and assert on PartnerIT's audit log, not on the agent's answer. Codex CLI, OpenCode and Pi
are not in the default list of CLIs (`claude copilot`); their cases run with, for example,
`PARTNERIT_E2E_CLIS="codex opencode pi" PARTNERIT_E2E_FRESH=1 bash partnerit-app/tests/e2e-agents.sh` (Codex with its
default model, OpenCode with a free model, Pi with `anthropic/claude-haiku-4-5`). `PARTNERIT_E2E_CLIS=grok` needs no
account and no installed CLI: Grok Build runs in a container without a network, with a stand-in model that plays the tool calls;
`PARTNERIT_E2E_CLIS=antigravity` does the same for Antigravity CLI (`agy` 1.6.4 in the image of `partnerit-app/tests/antigravity`, a fake key, eight cases:
`main`, `stopped`, `interactive`, `escape`, `prompt`, `foreign`, `noprompt` and `failclosed`). Copilot CLI runs on its default model;
`PARTNERIT_E2E_COPILOT_MODEL=<provider>/<model id>` runs its cases on another one, for example a BYOK model of your own.
In `e2e-agents.sh`, `PARTNERIT_E2E_ONLY` names cases as `<cli>-<case>` (`claude-main`, `codex-stopped`, `copilot-web`,
`opencode-isolation-guard`, ...), so one CLI case runs without the paid cases of the others, for example
`PARTNERIT_E2E_CLIS=opencode PARTNERIT_E2E_ONLY="opencode-main" bash partnerit-app/tests/e2e-agents.sh` (a free model).
The CLI must also be in `PARTNERIT_E2E_CLIS`; a name that matches no case there is reported as a failure.

| Script | What it covers |
|---|---|
| `e2e-window.sh`, `e2e-mode.sh` | the window's self-test, one process per case, and the restart after a change of the work mode; `PARTNERIT_E2E_NESTED=1` runs them on a private Xvnc display |
| `e2e-update.sh` | the window through an upgrade of its packages: a replaced core, the update by a command in a terminal, an upgrade from outside; the package manager is a stand-in |
| `e2e-agents.sh` | Claude Code and Copilot CLI (Codex CLI, OpenCode, Pi, Grok Build and Antigravity CLI when named in `PARTNERIT_E2E_CLIS`) through the headless test driver |
| `e2e-airgap.sh` | OpenCode, Copilot CLI and Codex CLI on a local stand-in model, started through PartnerIT in containers without a network and without any login |
| `e2e-ssh.sh`, `e2e-rdp.sh`, `e2e-vnc.sh`, `e2e-web.sh` | the session tools against sshd, xrdp, TigerVNC and test-page containers |
| `e2e-gate.sh` | hold, measured impact, Cancel, Approve, single use, time-out |
| `e2e-beads.sh`, `e2e-kb.sh`, `e2e-secrets.sh` | the `bd` tool, the knowledge tools, secret-leak control |
| `e2e-sync.sh`, `e2e-feed.sh`, `e2e-registry.sh` | synchronisation with a real server |
| `e2e-auth.sh` | login, renewal, revocation, single sign-on, HTTPS |
| `e2e-jumphost.sh` | a core on a systemd jumphost container: SSH and WSS links, pairing, X11, single sign-on, no window, the local-browser mode, one paid agent run |
| `e2e-core-install.sh` | installing the core into fresh Debian, Fedora and Arch containers, offline, per user, through a second login, through `su -` and through a jump host |
| `e2e-keystore.sh` | the refresh token in gnome-keyring in a private D-Bus session |
| `scripts/e2e-repos.sh`, `scripts/e2e-arch.sh` | the package repositories with real `dnf`, `apt` and `pacman` |
| `scripts/e2e-upgrade.sh` | an upgrade of `partnerit-core` typed in a terminal of the core it upgrades, with real `pacman`, `dnf` and `apt`, with and without systemd, and with `needrestart` on Debian: the transaction ends, then the cores restart |

The test of the Kubernetes collectors starts the control plane of k3s in a container (about 300 MiB, no published port):
`docker pull rancher/k3s:v1.37.3-k3s1`, then `cargo test -p partnerit-kb-tools --test k3s -- --ignored --nocapture`. It prints
SKIPPED without Docker or the image.

The test of the AWS collectors runs moto (an emulated AWS, 512 MiB, port on 127.0.0.1 only) and the AWS CLI in containers:
`docker pull motoserver/moto:5.2.7 amazon/aws-cli:2.44.1`, then `cargo test -p partnerit-kb-tools --test moto -- --ignored
--nocapture`. It checks with moto's own record of requests that only the five reads were made, and prints SKIPPED without
Docker, `curl` or the images.

Tests against a Windows machine are `cargo test … -- --ignored` cases that read `PARTNERIT_RDP_WIN_HOST` and related
variables; each describes itself in its header.

The window's interface has checks that need no window: in `partnerit-app/ui`, `npm run preview:ui` shows every view in
its states with fake data, and `npm run screenshots` renders them in light, dark, small, wide, large-text, Polish and
forced-colour variants and checks layout, contrast and the keyboard.
</details>

<details>
<summary><b>Releases</b> (maintainers)</summary>

`scripts/release.sh <version> --publish` first writes the version into the manifests (`scripts/versions.sh set`: the Cargo.toml
files, `tauri.conf.json`, the `package.json` files and the lock files, offline) when they hold another one, commits
`Release: <version>` and pushes `main`; it refuses manifests newer than the version. It then tags the commit (it must be on
`origin/main`, with a clean tree and a version greater than the last tag) and pushes the tag, which starts `.github/workflows/release.yml` once (the tag's annotation
says which systems and components to build); the script creates the GitHub release and waits for that run, which builds the
window and the core for Linux x86_64 and arm64, Windows and the Arch packages, pushes the server's image, signs the
`.rpm` and Arch packages with the project key, signs every checksum file (`SHA256SUMS-<system>.asc`, `scripts/sign-sums.sh`; without the key the script reports "checksum signature" as a known blocker), and adds the version to the APT, DNF and pacman repositories in the same
run. Before its first step the script checks that the window and the core contain no test functions, and stops when they do.

The jobs that build run the code of the dependencies, so they have a read-only token and never see the signing key; separate
jobs check the built files against the checksums of the build, sign them and upload them. The repositories take only genuine
files: `.rpm` and Arch packages with the project's signature, `.deb` files named in a signed checksum file (so a version from
v0.2.10 on), and an earlier index that the project signed. `scripts/repos.sh verify` and `scripts/arch.sh verify` make the
same checks by hand with the public key. Actions and the base images of the tool containers are named by commit and digest
(how to renew them: `.github/actions/build-system/action.yml`, `scripts/tool-image.sh`). `scripts/test-signing.sh`,
`scripts/test-checksums.sh` and `scripts/test-release.sh` test the refusals with a throwaway key.

Every binary carries the release version (`--version`; the window and the core of one release share the number,
but a link only needs compatible protocols, see "Window and core versions"). The notes of a release made by the script
name its link protocol (`Link protocol: <n> (oldest accepted: <m>)`); the window reads that line before it updates
itself, to list the linked cores that would stop linking.
`--dry-run` prints the plan; without `--publish` it is a development build. macOS is in the default list of the script and of a
tag pushed by hand, but is left out of releases (`--os linux,linux-arm64,windows`); its installers are not signed.
</details>

## Tips & Tricks

- Agent CLIs that ask for the kitty keyboard protocol (Claude Code does) get their default keys in the window's terminal:
  Shift+Enter for a new line, Ctrl+Enter, Escape and Ctrl or Alt combinations each arrive as their own key. Programs that do
  not ask, such as a shell, see the usual bytes. The window keeps its own shortcuts (Ctrl+Shift+T, N, W, O, C, V and the
  others listed under Shortcuts, Ctrl+PageUp, Ctrl+PageDown, Ctrl+F6); they never reach the program.
- An agent CLI installed with nvm or a per-user npm prefix is found only when your login profile (`~/.profile`,
  `~/.bash_profile`, `~/.zprofile`) puts it on `PATH`: the core reads `PATH` from a non-interactive login shell, so a
  line in `~/.bashrc` behind its interactive guard does not count. Override it with `path = "..."` in `core.toml`.
- `KUBECONFIG`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AZURE_CONFIG_DIR` and `CLOUDSDK_CONFIG` are read from the same
  login shell at the start of the core: set them in your login profile, not in `~/.bashrc`, and restart the core after a change.
  With `path` set in `core.toml` the shell is not run, so they are not read either. A core you start yourself with one of them
  in its own environment (a unit file's `Environment=`) keeps that value, and its log says when the login shell has another.
- On a Windows core, install an agent CLI with its official installer or with npm. PartnerIT reads npm's `.cmd`
  launcher (and Pi installer's `pi.cmd`) and starts the program behind it, never through `cmd.exe`, so it refuses a
  batch file of any other shape. Claude Code's installer puts `claude.exe` in `%USERPROFILE%\.local\bin`; add that
  folder to your user `PATH` as the installer says, or the core reports it as found outside the search path. The
  launch links your CLI files with junctions and hard links (no developer mode needed), so they must be on the same
  local drive as `%LOCALAPPDATA%`.
- A core with no window attached keeps its agents working but refuses what needs you (passwords, host keys, approvals)
  with `no_operator_window`. Reconnect, read the refused steps in the band over the workspace, and answer what they
  need. To stop everything, use "End all and stop…" in the "…" menu of the core's row in Settings → PartnerIT cores.
- Text that a program in a terminal copies itself (OSC 52: Claude Code, or tmux with `set-clipboard on`) reaches this computer's
  clipboard when you pressed a key or a mouse button in that terminal a few seconds before. A program can only write the
  clipboard this way, never read it.
- When you close an agent's tab while programs it started still run in a display session, the window asks whether to leave
  them running. Programs you leave are yours: the Sessions and agents panel shows them, and you can close them there.
- A display session on Linux changes its size with the window only when `xrandr` is installed on the core's computer; the packages recommend it
  (`xorg-xrandr` on Arch, `x11-xserver-utils` on Debian and Ubuntu, `xrandr` on Fedora).
- A link that fails over SSH says why. Test it from a shell: `ssh -T <destination> partnerit-core --version`.
- On a shared jumphost every operator has a core of their own: `partnerit-core config show` and
  `partnerit-core windows list` show that account's core only.
- When an agent says it cannot tell which host a session is (`host_ambiguous`, `host_not_identified`), tell it the
  host's name or short id from the Systems view.
- Do not open PartnerIT's Beads databases with a `bd` you installed yourself: the bundled `bd` 1.3.4 may have another
  database schema.
- When the picture of a desktop or a web page is missing or slow to appear after you open it or come back to its tab, the
  window has noted each opening of such a view and each return to its tab in `views.log` (on Linux
  `~/.local/share/pl.partnerit.app/logs/`, on Windows `%LOCALAPPDATA%\pl.partnerit.app\logs\`, on macOS
  `~/Library/Logs/pl.partnerit.app/`): the kind of session, where its core runs (`local`, or the transport to a core on
  another computer), how long the tab was hidden, the milliseconds until the first drawn update and until the whole
  picture, the bytes of that picture, the canvas's size, what was drawn and whether the canvas was of one colour. It
  holds no picture, no text of the session and nothing you typed; attach its last lines to a bug report.
- Force the interface language for one run: `LC_ALL=pl_PL.UTF-8 LANGUAGE= partnerit-app`. Text for agents, audit
  records and logs stays in English.

## Licence

PartnerIT is free software under the GNU Affero General Public License, version 3 (AGPL-3.0): see
[`LICENSE`](LICENSE). Third-party components (for example the bundled `bd`) keep their own licences.

A part of the secret detection uses the rule catalog of [Kingfisher](https://github.com/mongodb/kingfisher) (Apache-2.0,
MongoDB), with rules from [Betterleaks](https://github.com/betterleaks/betterleaks) (MIT, Zachary Rice) and from Veles in
[OSV-SCALIBR](https://github.com/google/osv-scalibr) (Apache-2.0, Google), converted to our own notation. Thank you to
their authors. The notices are in [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES), which is also in the packages, and next
to the rules in `partnerit-app/crates/secrets/vendor/kingfisher/`; `scripts/kingfisher-rules.sh` takes a newer release of
the catalog and prints what changes.

The JavaScript libraries built into the window's page (Vue, vue-i18n, xterm.js and the packages they need) and into the
client bundle of the server's pages are listed with their licence texts in [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES) (the
window) and `partnerit-server/THIRD_PARTY_NOTICES` (the server image). Both are written by
`node scripts/third-party-js.mjs write` from the lock files and the installed packages, never by hand, and list only the
packages that have code left in a build (`node scripts/third-party-js.mjs collect` builds both bundles and records which, in
`packaging/third-party-js/bundled.json`). `node scripts/third-party-js.mjs check` says when the notices are out of date (add
`--rebuild` to build the bundles again and compare). `scripts/release.sh` runs that check before it builds anything, and
looks inside every file it builds (`scripts/check-notices.sh`: the .deb, .rpm and Arch packages, the AppImage, the Windows
installer, the .dmg, the core archives and the server image): a release fails when one of them lacks the notices. The release workflow runs the same script on the files that it makes itself, the aarch64 Arch packages and the pushed server image, before they are tagged or uploaded. A package whose npm files carry no licence text (only SPDX metadata) gets its text from `packaging/third-party-js/licence-supplements/`, written for one exact version; another version is reported until its licence is read again.

The marks of the agent CLIs (`partnerit-app/ui/src/assets/cli-icons/`) are their owners' trademarks, used only to name
each CLI. Claude Code, Copilot and OpenCode come from
[Material Icon Theme](https://github.com/material-extensions/vscode-material-icon-theme) (MIT, © 2025 Material
Extensions), Codex's from [Lobe Icons](https://github.com/lobehub/lobe-icons) (MIT, © 2023 LobeHub; its title and style
are removed and a margin is added, the shape is unchanged), and Pi's from [pi.dev](https://pi.dev/logo-auto.svg). Grok Build and Antigravity CLI have a
neutral mark drawn for PartnerIT in place of their own. The
sources and the licence texts are in that folder (`NOTICE`, `LICENSE-…`); the licence texts are also in
[`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES).

The monospace font is [Cascadia Mono](https://github.com/microsoft/cascadia-code) (SIL Open Font License 1.1, © Microsoft
Corporation), unchanged, in `partnerit-app/ui/src/assets/fonts/` with its licence.
