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

## Why not just let the agent use SSH?

A coding agent can run `ssh` itself, and if you watch every command, that may be enough. PartnerIT is for the times when
you do not watch: destructive commands it recognises wait for your approval, secrets it recognises are hidden from the model, and the
agent's tool calls go into an audit log. It also gives the agent RDP and VNC desktops and web panels, which SSH alone does not.

## Your data stays with you

- **No telemetry.** PartnerIT collects nothing about you, your computer or your systems, and sends nothing home.
- **Nothing goes to us.** There is no PartnerIT cloud and no account to create. The application connects only to your own
  systems: the hosts, clusters and cloud accounts in it, and your own PartnerIT server if you run one. It asks
  GitHub about releases only when you press **Check for updates** or **What's new?**.
- **Works in an air-gapped network.** With an agent that uses a model on your own computer or network, nothing has to
  leave it. With a hosted model, the agent sends its conversation to the provider you chose, as it does without PartnerIT.
- **Passwords never reach the agent.** You type them in the window, and they go straight to `ssh`, the RDP or the VNC client, or the device.
  They are not stored. SSH keys work too: PartnerIT runs your system's `ssh`, which uses your keys, your `~/.ssh/config` and an
  `ssh-agent` running in your session. If a key has a passphrase, you type it in the window as well.
- **Secrets are hidden from the model.** Keys, tokens and passwords that PartnerIT recognises in the output of its sessions, and of
  the agent's own tools where the agent allows it, are replaced before the agent reads them. Each case is shown to you
  ([limits](https://github.com/PartnerIT-pl/partnerit/wiki/Protection-limits)).
- **Everything is open.** The whole source is here under the AGPL-3.0. Release files are signed, and the window checks the
  signature before it installs an update.

[Every connection PartnerIT can make, and how to run it without the internet](https://github.com/PartnerIT-pl/partnerit/wiki/Privacy-and-network) ·
[Security policy](SECURITY.md)

## Install

| System | Architectures | How |
|---|---|---|
| Fedora, RHEL, Rocky, Alma | x86_64, aarch64 | signed DNF repository |
| Debian, Ubuntu, Raspberry Pi OS | amd64, arm64 | signed APT repository |
| Arch Linux | x86_64, aarch64 | signed pacman repository |
| Other Linux | x86_64, aarch64 | AppImage from the [releases page](https://github.com/PartnerIT-pl/partnerit/releases/latest) |
| Windows | x86_64 | `PartnerIT_<x.y.z>_x64-setup.exe` from the [releases page](https://github.com/PartnerIT-pl/partnerit/releases/latest) |

Linux needs glibc 2.35 or newer (Ubuntu 22.04 and later). macOS is not published.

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

## What it does

**Holds the risky commands and measures them first.** `rm -r`, `git reset --hard`, a migration, `kubectl delete` or
`aws ec2 terminate-instances` waits for you, on a server and in the agent's own shell. Before you decide you see what it would
touch, for example "Files to delete: 1284, about 312.0 MB". Approve lets it run once; no answer within 10 minutes refuses it.

**Shows every session and lets you take over.** The agent works in terminals and desktops you can watch. Take control
with Ctrl+Shift+D, do your part, and give it back. The consoles of network devices and boards, over Telnet or a serial port of the
core's computer, work the same way.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-sessions-dark.png">
  <img alt="The window with a shell tab and the Sessions panel: Claude Code is in control of web-01.example.test, whose shell is busy, with a background job and its last command; you have control of db-01.example.test and the agents are paused, with the button Give back control" src="branding/screenshot-sessions-light.png" width="720">
</picture>

**Records what happened.** Tool calls, held commands and your decisions go into a local audit log whose records are linked by
hashes, so a changed record shows as a break.

**Remembers your systems.** Read-only collectors and the agents build a knowledge base of your hosts, clusters and cloud
accounts, with an issue tracker for each system, so the next conversation starts where the last one ended.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/screenshot-systems-dark.png">
  <img alt="The Systems view: the systems Billing, Platform and Shop with their hosts, clusters and cloud accounts; Shop is shown with its hosts, each with its address and Connect, its clusters and cloud accounts, and the first of its open issues" src="branding/screenshot-systems-light.png" width="720">
</picture>

**Works for one person or a team.** Standalone needs no server. With your own [PartnerIT server](https://github.com/PartnerIT-pl/partnerit/wiki/Server)
the team signs in with a password and a one-time code, and a manager reads the audit, the incidents, the issues and the
knowledge base.

The [feature list](https://github.com/PartnerIT-pl/partnerit/wiki/Features) says what works on which system.

## Protection limits

The guards protect against the mistakes of a cooperating agent, against a command typed into the wrong prompt and
against passwords passing through the model. **They are not a security boundary against a hostile agent**: the agent runs
under your account and has a shell of its own. The rules recognise a command by its text, so a script file or an alias can hide
one from them, and a secret inside a picture is not found. On a device's console only commands known to be dangerous are held, and
their effect is not measured.

[All limits, for each agent and each kind of session](https://github.com/PartnerIT-pl/partnerit/wiki/Protection-limits)

## Status

PartnerIT is in pre-release (v0.3.1): details still change between versions. There has been no independent security audit; the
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
- **Trust it:** [privacy and network](https://github.com/PartnerIT-pl/partnerit/wiki/Privacy-and-network),
  [secrets](https://github.com/PartnerIT-pl/partnerit/wiki/Secrets), [audit](https://github.com/PartnerIT-pl/partnerit/wiki/Audit),
  [reporting a vulnerability](SECURITY.md)
- **Build it:** [architecture](https://github.com/PartnerIT-pl/partnerit/wiki/Architecture),
  [building and testing](https://github.com/PartnerIT-pl/partnerit/wiki/Building-and-testing)

Found a bug or missing something? [Open an issue](https://github.com/PartnerIT-pl/partnerit/issues).

## Licence

[AGPL-3.0](LICENSE). Third-party components keep their own licences: [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES) and
[what they are used for](https://github.com/PartnerIT-pl/partnerit/wiki/Third-party-components). The names and marks of the agent CLIs belong
to their owners.
