# Installing PartnerIT with an AI agent

You can ask a coding agent that runs commands on your computer (Claude Code, Codex CLI, Copilot CLI, Grok Build, Antigravity CLI, OpenCode and
others) to install PartnerIT. Paste this into it:

> Install and configure PartnerIT on this computer. Follow the instructions in
> https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/AI_INSTALL.md

The agent shows you every command that needs administrator's rights before it runs, and never needs your password. If
you would rather do it yourself, the same steps are in [README.md](README.md#install).

The rest of this file is written for the agent.

---

## Rules for the agent

- **Ask before you change the system.** Show the person the exact commands of a step, say what they change, and wait for
  a yes. One yes covers the commands you showed, nothing more. Reading (versions, installed packages) needs no question.
- **Never handle a password.** Do not ask for one, do not accept one in the chat, and do not put one into a command. When
  `sudo` would ask, give the person the commands to run in their own terminal, and go on when they say it is done.
- **Do not weaken a check.** No `--nogpgcheck`, `--allow-unauthenticated`, `SigLevel = Never` or similar. When a signature,
  a fingerprint or a checksum does not match, stop, tell the person, and install nothing from that download.
- **Do only what is written here.** No firewall changes, no other repositories, no removal of packages, no upgrade of
  the whole system without the person's consent (Arch Linux needs one, see below).
- **One command at a time.** Run the next command only when the one before it worked. A later step relies on the key
  that an earlier one checked.
- **Do not guess.** If the system is not in the table or a command fails, report the exact output and stop.

The project's signing key has this fingerprint. Compare all 40 characters:

```
BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3
```

## 1. Look at the computer

Find out the system, its version, the processor architecture (`uname -m`) and whether PartnerIT is installed already
(`command -v partnerit-app partnerit-core`). If it is, say which version and ask whether to update it instead.
A running core ends its terminals and agents when it is updated.

| System | Architectures | Step |
|---|---|---|
| Debian, Ubuntu 22.04 or later, Raspberry Pi OS (64-bit) | x86_64, aarch64 | 3a |
| Fedora, RHEL, Rocky, Alma | x86_64, aarch64 | 3b |
| Arch Linux | x86_64, aarch64 | 3c |
| Other Linux with glibc 2.35 or newer (`ldd --version`) | x86_64, aarch64 | 3d |
| Windows | x86_64 | 3e |
| macOS | | not published and not planned; stop here and say so |

The steps need `curl` and `gpg` (package `gnupg`, on Fedora and its relatives `gnupg2`), and step 3b also `cpio`. If one is missing, ask
to install it from the system's own repositories. If you already run as root, leave out `sudo`; the rules above stay the same.

If you run in a container, over SSH or in WSL, say so and ask where PartnerIT should be installed: the window needs a
desktop.

## 2. Ask what to install

- **The window and the core** (the usual choice): PartnerIT works on this computer.
- **The core alone** (`partnerit-core`): a computer that windows on other computers link to.
- **The window alone** (`partnerit`): all its cores are on other computers.

The commands below install both. For the core alone name only `partnerit-core`. For the window alone name only
`partnerit` and add the option given in the step.

## 3. Install

In the steps with administrator's rights the package manager asks before it installs. Leave the answer to the person, or, when they have agreed and you
run the command yourself, use its option that answers yes (`-y`, `--noconfirm`), but only after the fingerprint check of the step has passed.

### 3a. Debian, Ubuntu, Raspberry Pi OS

Without administrator's rights, download the package that adds the repository and check the key inside it:

```bash
cd "$(mktemp -d)"
curl -fsSLO https://partnerit-pl.github.io/partnerit/partnerit-release.deb
dpkg-deb -x partnerit-release.deb unpacked
gpg --show-keys --with-colons unpacked/usr/share/keyrings/partnerit.gpg | grep '^fpr'
pwd     # the folder for the next step
```

The first `fpr` line must hold the fingerprint above. Then, in that folder, with administrator's rights:

```bash
sudo apt install ./partnerit-release.deb
sudo apt update
sudo apt install partnerit partnerit-core      # the window alone: apt install --no-install-recommends partnerit
```

### 3b. Fedora, RHEL, Rocky, Alma

Check the key first, without administrator's rights:

```bash
cd "$(mktemp -d)"
curl -fsSLO https://partnerit-pl.github.io/partnerit/partnerit-release.rpm
rpm2cpio partnerit-release.rpm | cpio -idm --quiet
gpg --show-keys --with-colons etc/pki/rpm-gpg/RPM-GPG-KEY-partnerit | grep '^fpr'
pwd
```

The first `fpr` line must hold the fingerprint above. Then, in that folder:

```bash
sudo dnf install ./partnerit-release.rpm
sudo dnf install partnerit partnerit-core      # the window alone: dnf install --setopt=install_weak_deps=False partnerit
```

`dnf` shows the key once more and asks whether to import it, and the person compares the fingerprint. With `-y` it does not ask, so
the check above is then the only one.

### 3c. Arch Linux

Pacman supports no partial upgrades, so the last command upgrades the whole system. Tell the person before they agree. Show
them `/etc/pacman.conf` first if it already has a `[partnerit]` section, and do not add a second one.

```bash
curl -fsSL https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/packaging/partnerit.gpg.asc -o partnerit.gpg.asc
gpg --show-keys --with-colons partnerit.gpg.asc | grep '^fpr'     # compare with the fingerprint above
sudo pacman-key --add partnerit.gpg.asc
sudo pacman-key --lsign-key BE95BD2FE561FCF3B98580D35E0487A3C99A2DA3
printf '\n[partnerit]\nSigLevel = Required\nServer = https://github.com/PartnerIT-pl/partnerit/releases/download/arch-$arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu partnerit partnerit-core      # the window alone: partnerit
```

If `pacman-key --lsign-key` says that there is no secret key to sign with, pacman's key ring was never set up (a new
installation or a container). Then ask to run `sudo pacman-key --init` and `sudo pacman-key --populate archlinux` (on Arch Linux ARM `archlinuxarm`) once,
and repeat the `--lsign-key` command. Go on to `/etc/pacman.conf` only after it worked: without the signature pacman refuses the
whole repository.

### 3d. Other Linux: the AppImage

The AppImage holds the window only. It needs no administrator's rights. Take the newest release's file for the
architecture from https://github.com/PartnerIT-pl/partnerit/releases/latest
(`partnerit_<version>_amd64.AppImage` or `partnerit_<version>_aarch64.AppImage`), with `SHA256SUMS-linux` and
`SHA256SUMS-linux.asc` (for aarch64 `SHA256SUMS-linux-arm64` and its `.asc`), into one folder. Check them there:

```bash
export GNUPGHOME="$(mktemp -d)"     # a key ring of its own; the person's stays as it is
curl -fsSL https://raw.githubusercontent.com/PartnerIT-pl/partnerit/main/packaging/partnerit.gpg.asc | gpg --import
gpg --status-fd 1 --verify SHA256SUMS-linux.asc SHA256SUMS-linux | grep VALIDSIG
sha256sum -c --ignore-missing SHA256SUMS-linux
```

The `VALIDSIG` line must hold the fingerprint above, and the AppImage must be reported as `OK`. Only then make it
executable (`chmod u+x`) and put it where the person wants it.

### 3e. Windows

In PowerShell, from https://github.com/PartnerIT-pl/partnerit/releases/latest download
`PartnerIT_<version>_x64-setup.exe`, `SHA256SUMS-windows` and `SHA256SUMS-windows.asc` into one folder. Compare the
installer's hash with its line in `SHA256SUMS-windows`:

```powershell
(Get-FileHash .\PartnerIT_<version>_x64-setup.exe -Algorithm SHA256).Hash.ToLower()
Select-String -Path .\SHA256SUMS-windows -Pattern 'x64-setup.exe'
```

If `gpg` is available (Git for Windows brings one), check the signature as in 3d with `SHA256SUMS-windows`. Without it, tell the
person that only the checksum was compared and the signature was not.

The installer is not signed with a Windows certificate, so Windows may warn about an unknown publisher. The person
decides about that warning; do not switch it off. Let them run the installer: it installs for their account, without administrator's
rights, and offers the core as an option that is ticked.

## 4. Check the result

```bash
partnerit-core --version
command -v partnerit-app
```

On Debian and Ubuntu also `dpkg -s partnerit partnerit-core`, on Fedora and its relatives `rpm -q partnerit partnerit-core`, on
Arch Linux `pacman -Q partnerit partnerit-core`. On Windows the programs are in `%LOCALAPPDATA%\Programs\PartnerIT`. The versions
should be those of the newest release, which this shows:

```bash
curl -fsSLI -o /dev/null -w '%{url_effective}\n' https://github.com/PartnerIT-pl/partnerit/releases/latest
```

## 5. First configuration

1. Ask the person to start PartnerIT from the application menu. Do not start it as root.
2. On the first screen, **Standalone** needs no server and no login and uploads nothing. If their team has a
   PartnerIT server, they sign in there themselves.
3. PartnerIT starts agents with the CLIs that are installed and logged in on the computer where the core runs. Say which
   of the supported ones you find (the list is in the README under
   [What it does](README.md#what-it-does)). Install another only when the person asks for it; they log in to it themselves.
4. A core on another computer is added in the window ("Add a core"), which can also install it there with the person watching.
   Do not log in to other computers for this.

## 6. Report

Tell the person, in a few lines:

- what was installed, in which version, and where from;
- which checks passed (the key's fingerprint, signatures, checksums) and which were not made;
- what you changed on the system: the repository, the key, the packages;
- how it is updated (the system's package manager, or the window's own offer in its status bar) and removed
  (`apt remove`, `dnf remove`, `pacman -Rs`, the Windows list of apps, or deleting the AppImage);
- anything that failed, with its exact message.
