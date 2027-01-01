# Privacy policy

**Applies to:** the PartnerIT desktop application, its core (`partnerit-core`) and the optional PartnerIT server, on every system and from every
download source (GitHub, winget, Chocolatey and the Linux packages).
**Effective from:** 2027-01-01. Earlier versions of this text are in its
[history](https://github.com/PartnerIT-pl/partnerit/commits/main/PRIVACY.md).

## In short

- **We receive nothing.** The PartnerIT project collects no personal data. There is no telemetry, no analytics, no crash reporting, no
  advertising, no PartnerIT cloud and no account with us.
- **PartnerIT does work with personal, account and device data, on your computer and for you.** It keeps the records described below in files
  of your own user account, and it sends data to the systems, services and AI provider that you choose.
- We do not sell or share data, because we have none.

## What PartnerIT stores, and where

The data stays on the computer where PartnerIT runs (or where you installed a core). It is used only to run the application's functions.

| Data | What it can contain | How long it stays |
|---|---|---|
| Settings and connections | host names, addresses, ports, account names, server address, last used folder, workspaces | until you change or delete them |
| Systems, knowledge base, issues | host names, addresses, fingerprints, facts read from your systems, your and the agents' notes, names of authors | until you delete them |
| Audit log | time, user identifier, computer name, operating system account, session, commands and tool calls of agents, and your decisions; recognised secrets are replaced by a marker | no time limit; PartnerIT does not delete records |
| Incidents (detected secrets) | where a secret was found and an excerpt without the secret | the newest 2000 |
| Diagnostic logs | times, error messages, host and account names, paths | `window.log`: 1 MiB and one older copy; the core's log: the current and the previous start |
| Keys and sign-in tokens | the private keys that identify your window and core, and, only when you use a PartnerIT server, its sign-in tokens | keys until you delete them; tokens until they expire or you sign out |

PartnerIT does not store the passwords and passphrases you type for remote systems. They are held in memory and passed to `ssh`, the RDP or VNC
client or the device. PartnerIT does not record sessions: terminal output and screenshots are not saved as recordings.

**Locations**

| | Linux | Windows |
|---|---|---|
| Window | `~/.config/pl.partnerit.app`, `~/.local/share/pl.partnerit.app` | `%APPDATA%\pl.partnerit.app`, `%LOCALAPPDATA%\pl.partnerit.app` |
| Core (audit log, systems, knowledge base, issues, incidents) | `~/.local/share/partnerit-core`, `~/.local/state/partnerit-core` | `%LOCALAPPDATA%\PartnerIT\core` |
| Keys and tokens | the folders above and the system's key store | the folders above and Windows Credential Manager |

The files are protected by the permissions of your user account. PartnerIT does not encrypt them; use disk encryption if the computer needs it.

## What PartnerIT sends, and to whom

PartnerIT sends data only to these recipients, and never to us:

- **The systems you work with.** Commands, keystrokes, files, screen and terminal data go to and from the hosts, devices, web panels, clusters and
  cloud accounts that you or your agent open, over SSH, RDP, VNC, HTTP(S), Telnet, a serial port, or your own `kubectl`, `aws`, `az` and
  `gcloud`. Telnet, and a web panel opened over plain HTTP, are not encrypted. When you first view how a registered host can be reached, PartnerIT
  checks its SSH, RDP and VNC ports without sending an account or a password. Long-running commands that an agent starts in the background
  leave their script and output in files on the remote system (`~/.ai-jobs`) until they are cleaned up.
- **The provider of your AI agent.** PartnerIT calls no AI service itself. It runs the agent program that you installed and chose (for example
  Claude Code, Copilot CLI or Codex CLI), which sends its conversation to its provider under your own account. That conversation includes what
  the agent reads through PartnerIT: command output, notes, issues, facts about your systems, and screenshots of remote desktops and web pages.
  Use an agent with a local model if nothing may leave your network.
- **Cores you installed on other computers.** They receive what is needed to work there, over SSH, TLS or RDP. The window can connect to them
  when it starts.
- **Your PartnerIT server**, only if you or your organisation runs one and you chose that work mode. See below.
- **GitHub**, when you press **Check for updates** or **What's new?**, start an update or let PartnerIT install a core. GitHub sees your IP address and
  a general program name; PartnerIT adds no identifier.
- **Microsoft**, when you sign in to a remote desktop with a Microsoft Entra account. You sign in on Microsoft's page; PartnerIT does not see the
  password and keeps the token only in memory.

Your package manager and the system's web component (Microsoft Edge WebView2 or WebKitGTK) are separate programs and may make their own connections. GitHub, Microsoft and the
AI providers handle data under their own privacy policies. Every connection is listed in
[Privacy and network](https://github.com/PartnerIT-pl/partnerit/wiki/Privacy-and-network).

### Secrets and personal data shown to the agent

PartnerIT replaces the passwords, keys and tokens that it recognises before the agent reads them. This lowers the risk but does not remove it:

- it recognises patterns, so it can miss a secret;
- it does not check the picture in a screenshot;
- it can only detect, not replace, secrets in some of the agents' own tools;
- it does not hide ordinary personal data, such as names and e-mail addresses in a log.

Do not let an agent read data that its provider may not receive. The details are in
[Protection limits](https://github.com/PartnerIT-pl/partnerit/wiki/Protection-limits).

## The optional PartnerIT server

You or your organisation installs and operates the server; we have no access to it. **The operator decides how its data is used and is responsible
for it**, so please send requests about it to the operator.

The server stores the accounts (name, e-mail address, protected password, two-factor data, roles), sign-in sessions (IP address and browser
identification), devices (name, computer name, operating system account) and what the team shares: audit records, incidents without the secret,
issues, the knowledge base, systems and workspaces. Shared records have no automatic time limit and stay after an account is deleted. The server
uses only cookies needed for signing in and for remembering the language, and sends no e-mail.

## Your choices

- **See the data:** it is in the application's views and in the folders above, mostly as readable text files.
- **Delete single items:** hosts, systems, workspaces and notes can be deleted in the application. Their earlier audit records remain.
- **Delete everything:** close PartnerIT, stop its core and delete the folders above, then remove the entries named `partnerit` and `partnerit-core`
  from the system's key store. **Uninstalling alone does not delete this data.** On Windows the uninstaller's option to delete application data removes
  only the window's folders, not the core's.
- **Limit what is sent:** choose the work mode **Standalone** to use no server, use an agent with a local model, and do not press the update buttons.
  PartnerIT works without an internet connection.
- **Withdraw access:** sign out of the PartnerIT server, or remove an agent's or provider's access in its own settings.

Because we hold no data about you, we cannot show, correct or delete any. Data you sent to your own systems, server operator or a provider is
handled by them.

## When you contact the project

Issues, discussions and pull requests on GitHub are public, and GitHub stores them. Leave out passwords, host names and personal data of others.

## Children

PartnerIT is a tool for IT professionals and is not directed at children.

## Changes and contact

We update this page when the application's handling of data changes; the date at the top and the history show when.

Questions: [open an issue](https://github.com/PartnerIT-pl/partnerit/issues). For something that should not be public, use the
[private report form](https://github.com/PartnerIT-pl/partnerit/security/advisories/new), which only the maintainers see.
