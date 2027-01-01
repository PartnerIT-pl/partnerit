<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/partnerit-lockup-dark.svg">
    <img alt="PartnerIT" src="branding/partnerit-lockup-light.svg" height="56">
  </picture>
</h1>

**Let AI agents work on your servers while you watch, type the passwords and approve the risky commands.**

PartnerIT is a desktop application for IT administrators and DevOps engineers. It runs the coding agent you already use
(Claude Code, GitHub Copilot CLI, Codex CLI, OpenCode, Pi, Grok Build or Antigravity CLI) and gives it guarded access to
your systems over SSH, RDP, VNC, web panels, device consoles (Telnet or a serial port), Kubernetes and the cloud.

[![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-blue)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/PartnerIT-pl/partnerit)](https://github.com/PartnerIT-pl/partnerit/releases/latest)
[![Platforms: Windows and Linux](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-blue)](#install)
[![Downloads](https://img.shields.io/github/downloads/PartnerIT-pl/partnerit/total?label=downloads)](https://github.com/PartnerIT-pl/partnerit/releases)
[![CodeQL](https://github.com/PartnerIT-pl/partnerit/actions/workflows/codeql.yml/badge.svg)](https://github.com/PartnerIT-pl/partnerit/actions/workflows/codeql.yml)
![Telemetry: none](https://img.shields.io/badge/telemetry-none-brightgreen)
![Status: pre-release](https://img.shields.io/badge/status-pre--release-orange)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-agent-approval-dark.png">
  <img alt="The window with a Claude Code tab and the Approvals panel: a held rm -rf of Claude Code on web-01.example.test, with the time left until it is refused, its measured impact, 1284 files to delete, and the buttons Refuse and Approve" src="branding/screenshot-agent-approval-light.png" width="720">
</picture>

**[▶ Watch the demo](https://youtu.be/fbE28KIEt5o)** (5 minutes): an agent works on a Linux server, a Windows desktop
and a Kubernetes cluster, in sessions you can see.

## What it does

You describe the job in your own words: "the shop is slow since this morning, find out why", "which port of the switch is the
printer on?", "is the backup service running on the Windows server?". The agent connects, looks around and does the work, in
sessions you can see.

It is the agent you already use. On its own it has a command line, and it knows about your systems only what you tell it or have
written down for it. PartnerIT gives it the connections an administrator uses every day, a memory of your environment, and someone to ask
before it breaks something: you.

| | The agent on its own | The agent in PartnerIT |
|---|---|---|
| **Where it can work** | what its command line reaches, usually SSH | Linux servers, Windows desktops, VNC screens, switches and boards on a console, web panels, clusters |
| **What it knows at the start** | what you tell it, or wrote into its instruction files | what you and other agents already found out about the system, and its open issues |
| **A destructive command** | runs, or asks you with the command's text alone | waits for you, where possible with what it would delete or change |
| **Passwords** | easily end up in the conversation | you type them in the window; the agent never sees them |
| **While it works** | you read its output | you watch the same terminal or desktop, and can take it over |
| **Afterwards** | a transcript | an audit log of its tool calls and your decisions; a record changed later shows |

### One agent, every kind of connection

You stop being the go-between: no more copying commands from a chat to a terminal and the output back, or describing to the
agent what a Windows window or a switch's console shows. It works there itself.

| Connection | For example |
|---|---|
| **SSH** | find out why a service does not start, run an update in the background, compare the configuration of two servers |
| **RDP** | check the event log or a service on Windows Server, with PowerShell and with the mouse and keyboard on the desktop, also with a Microsoft Entra account |
| **VNC** | work in a program that exists only on a graphical desktop |
| **Telnet and serial console** | read the configuration of a switch or a router over the network, or watch a board start over a cable plugged into the computer |
| **Web panels** | go through the administration page of a device or a service, also one behind an SSH, Kubernetes or cloud tunnel |
| **Kubernetes, AWS, Azure, Google Cloud** | find out what runs where, and for what Argo CD or Flux manages, which repository defines it |

You can open the same sessions yourself, without an agent. In the tab of a session an agent is using, press Ctrl+Shift+D to take
control, do your part, and give it back. Put two tabs side by side, or drag one into a window of its own.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-rdp-dark.png">
  <img alt="The window with the Windows desktop of an RDP session in a tab, which Claude Code controls, with the button Take control, and the panel Sessions and agents listing the sessions, each with its host, its account and who has control" src="branding/screenshot-rdp-light.png" width="720">
</picture>

### A shared knowledge base, so work is not done twice

What an agent learns does not disappear with the conversation. PartnerIT keeps a description of each system: its hosts, services,
versions, dependencies, ways in, notes and open issues, each fact with its source and date.

- **No repeated work.** The next agent reads what is known before it connects, whichever of the supported agents it is.
- **Consistent work.** All agents start from the same facts and from the reasons written down for earlier decisions, so they are
  less likely to solve the same problem in a second way or to add something you already have.
- **You stay in charge of it.** You see where each fact came from, correct the ways in and add notes of your own. A way in that an
  agent suggested waits for your confirmation before you connect through it. Secrets that PartnerIT recognises are refused.
- **For a team too.** With your own [PartnerIT server](https://github.com/PartnerIT-pl/partnerit/wiki/Server), what one person's
  agents learned is there for the others, and a manager sees the systems, the issues, the incidents and the audit.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-systems-dark.png">
  <img alt="The Systems view: the systems Billing, Platform and Shop with their hosts, clusters and cloud accounts; Shop is shown with its three hosts, each with Connect, its clusters and cloud accounts with their state, and its most urgent open issues" src="branding/screenshot-systems-light.png" width="720">
</picture>

### Risky commands wait for you

`rm -r`, `git reset --hard`, `kubectl delete`, `aws ec2 terminate-instances` or erasing a switch's configuration waits for your
answer. Where PartnerIT can measure the effect, you see it first, for example "Files to delete: 1284, about 312.0 MB". Approve lets
the command run once; without an answer it is refused after 10 minutes. While you work in another program, your operating system
tells you that a command waits.

[All features, and what works on which system](https://github.com/PartnerIT-pl/partnerit/wiki/Features)

## Your data stays with you

- **No telemetry.** PartnerIT collects nothing about you, your computer or your systems, and sends nothing home.
- **Nothing goes to us.** There is no PartnerIT cloud and no account to create. The application connects only to your own
  systems: the hosts, clusters and cloud accounts in it, and your own PartnerIT server if you run one. It goes
  to GitHub only when you press **Check for updates** or **What's new?**, start an update or let it install a core.
  Microsoft's sign-in page opens only when you choose a Microsoft Entra account for a remote desktop.
- **Works in an air-gapped network.** With an agent that uses a model on your own computer or network, nothing has to
  leave it. With a hosted model, the agent sends its conversation to the provider you chose, as it does without PartnerIT.
- **Passwords never reach the agent.** You type them in the window, and they go straight to `ssh`, the RDP or the VNC client, or the device.
  A Microsoft Entra password you type on Microsoft's own page.
  They are not stored. SSH keys work too: PartnerIT runs your system's `ssh`, which uses your keys, your `~/.ssh/config` and an
  `ssh-agent` running in your session. If a key has a passphrase, you type it in the window as well.
- **Secrets are hidden from the model.** Keys, tokens and passwords that PartnerIT recognises in the output of its sessions, and of
  the agent's own tools where the agent allows it, are replaced before the agent reads them. Each case is shown to you
  ([limits](https://github.com/PartnerIT-pl/partnerit/wiki/Protection-limits)).
- **Everything is open.** The whole source is here under the AGPL-3.0. Release files are signed, and the window checks the
  signature before it installs an update.

[Every connection PartnerIT can make, and how to run it without the internet](https://github.com/PartnerIT-pl/partnerit/wiki/Privacy-and-network) ·
[Privacy policy](PRIVACY.md) ·
[Security policy](SECURITY.md)

## Install

| System | Architectures | How |
|---|---|---|
| Fedora, RHEL, Rocky, Alma | x86_64, aarch64 | signed DNF repository |
| Debian, Ubuntu, Raspberry Pi OS | amd64, arm64 | signed APT repository |
| openSUSE Tumbleweed, Leap 16.1 | x86_64 | [openSUSE Build Service](https://github.com/PartnerIT-pl/partnerit/wiki/Installation#opensuse-zypper) |
| Arch Linux | x86_64, aarch64 | signed pacman repository |
| Other Linux | x86_64, aarch64 | AppImage from the [releases page](https://github.com/PartnerIT-pl/partnerit/releases/latest) |
| Windows | x86_64 | `PartnerIT_<x.y.z>_x64-setup.exe` from the [releases page](https://github.com/PartnerIT-pl/partnerit/releases/latest), or `choco install partnerit` ([Chocolatey](https://community.chocolatey.org/packages/partnerit)) |

Linux needs glibc 2.35 or newer (Ubuntu 22.04 and later). macOS releases are not planned: we have no Mac to
build and test them on.

<details>
<summary><b>Fedora, RHEL, Rocky, Alma</b></summary>

```bash
sudo dnf install https://partnerit-pl.github.io/partnerit/partnerit-release.rpm   # adds the signed repository
sudo dnf install partnerit
```

`dnf` asks you to confirm the project key: `BE95 BD2F E561 FCF3 B985  80D3 5E04 87A3 C99A 2DA3`.
</details>

<details>
<summary><b>Debian, Ubuntu, Raspberry Pi OS</b></summary>

```bash
curl -fsSLO https://partnerit-pl.github.io/partnerit/partnerit-release.deb
sudo apt install ./partnerit-release.deb    # adds the signed repository
sudo apt install partnerit
```
</details>

<details>
<summary><b>Arch Linux</b></summary>

```bash
curl -fsSL https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/packaging/partnerit.gpg.asc | sudo pacman-key --add -
sudo pacman-key --finger BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3   # compare the fingerprint
sudo pacman-key --lsign-key BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3
printf '\n[partnerit]\nSigLevel = Required\nServer = https://github.com/PartnerIT-pl/partnerit/releases/download/arch-$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu partnerit partnerit-core
```
</details>

**With an AI agent:** paste this into a coding agent on your computer. It shows you each command that needs
administrator's rights before it runs, and never needs your password.

> Install and configure PartnerIT on this computer. Follow the instructions in
> https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/AI_INSTALL.md

Then start PartnerIT from the application menu, choose **Standalone** (no server, no login) and press
Ctrl+Shift+N to start an agent. Ask it to look at one of your servers: a terminal opens and `ssh` logs in with your key, or the
window asks you for the password or the key's passphrase. A destructive command waits for your answer.

More: [installation and updates](https://github.com/PartnerIT-pl/partnerit/wiki/Installation),
[checking a download by hand](https://github.com/PartnerIT-pl/partnerit/wiki/Installation#checking-a-download-by-hand),
[a core on a jumphost](https://github.com/PartnerIT-pl/partnerit/wiki/Cores-on-other-computers),
[the team server](https://github.com/PartnerIT-pl/partnerit/wiki/Server).

## Protection limits

The guards protect against the mistakes of a cooperating agent, against a command typed into the wrong prompt and
against passwords passing through the model. **They are not a security boundary against a hostile agent**: the agent runs
under your account and has a shell of its own. The rules recognise a command by its text, so a script file or an alias can hide
one from them, and a secret inside a picture is not found. On a device's console only commands and menu entries known to be dangerous are held, and
their effect is not measured.

[All limits, for each agent and each kind of session](https://github.com/PartnerIT-pl/partnerit/wiki/Protection-limits)

## Status

PartnerIT is in pre-release (v0.3.6): details still change between versions. There has been no independent security audit; the
security audit named in the release notes is the project's own, done with AI agents.
Most of the code is written with Claude Code; the author, a system administrator, decides what is built and tests it.

## Documentation

The [Wiki](https://github.com/PartnerIT-pl/partnerit/wiki) describes every part:

- **Use it:** [agents](https://github.com/PartnerIT-pl/partnerit/wiki/Agents),
  [SSH and approvals](https://github.com/PartnerIT-pl/partnerit/wiki/SSH-sessions-and-approvals),
  [device consoles](https://github.com/PartnerIT-pl/partnerit/wiki/Device-consoles),
  [remote desktops and the browser](https://github.com/PartnerIT-pl/partnerit/wiki/Remote-desktops-and-browser),
  [clusters and clouds](https://github.com/PartnerIT-pl/partnerit/wiki/Clusters-and-clouds),
  [systems, knowledge base and issues](https://github.com/PartnerIT-pl/partnerit/wiki/Systems-knowledge-base-and-issues),
  [keyboard](https://github.com/PartnerIT-pl/partnerit/wiki/Window-and-keyboard),
  [tips](https://github.com/PartnerIT-pl/partnerit/wiki/Tips-and-tricks)
- **Trust it:** [privacy policy](PRIVACY.md), [privacy and network](https://github.com/PartnerIT-pl/partnerit/wiki/Privacy-and-network),
  [secrets](https://github.com/PartnerIT-pl/partnerit/wiki/Secrets), [audit](https://github.com/PartnerIT-pl/partnerit/wiki/Audit),
  [code signing policy](CODE_SIGNING.md), [reporting a vulnerability](SECURITY.md)
- **Build it:** [architecture](https://github.com/PartnerIT-pl/partnerit/wiki/Architecture),
  [building and testing](https://github.com/PartnerIT-pl/partnerit/wiki/Building-and-testing)

Found a bug or missing something? [Open an issue](https://github.com/PartnerIT-pl/partnerit/issues).

## Licence

[AGPL-3.0](LICENSE). Third-party components keep their own licences: [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES) and
[what they are used for](https://github.com/PartnerIT-pl/partnerit/wiki/Third-party-components). The names and marks of the agent CLIs belong
to their owners.
