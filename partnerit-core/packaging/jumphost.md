# Jumphost notes for administrators

This package installs the PartnerIT core on a machine that operators reach with the PartnerIT window. The package
enables and starts nothing: no service runs after the installation.

## What is installed

- `/usr/bin/partnerit-core`: the one program (the core, `stdio`, the front listener, `pair`, `config`). It also
  answers `ssh`'s questions in its own askpass mode and runs the agents' MCP and hook bridges as the subcommands
  `mcp-bridge` and `hook-bridge`: there are no helper programs beside it.
- `/usr/lib/partnerit-core/restart-cores`: run by the package on an upgrade (see "Upgrading" below).
- `/usr/lib/partnerit-core/sidecars/bin/<target>/bd`: the pinned `bd` of the knowledge base and the task lists.
- `/etc/partnerit-core/core.toml`: the system configuration. SSH links are on and WSS links are off.
- `/etc/needrestart/conf.d/partnerit-core.conf`: keeps `needrestart` (Debian, Ubuntu) from restarting the cores inside
  the package operation (see "Upgrading").
- `partnerit-core-front.service`, `partnerit-core@.service`, `partnerit-core-account@.service`, a polkit rule and a
  `sysusers.d` file for the front listener (see below). They are installed disabled.
- `/usr/lib/pam.d/partnerit-core`: the PAM service that decides whether an account may have a core started for it.

## Starting a core

No core runs until a link needs it. The window runs `ssh <account>@<jumphost> partnerit-core stdio`; `stdio` attaches
to the account's core or starts it detached. The account needs no service and no `sudo`.

## Upgrading

A core is one long-lived process, so an old core would keep running after the package is upgraded: windows would go on
using the old program, and a window would be refused with `version_mismatch` when the new release changed the link
protocol (a window links a core of another version as long as their protocols are compatible). The upgrade therefore
restarts the running cores itself, a few seconds after the package manager has ended: the front listener and every active
`partnerit-core@<account>.service` are restarted through systemd, and a core started outside systemd (by a window or by
`partnerit-core start`) is stopped like `partnerit-core stop` does. This ends the terminals and agents of those cores;
the next link starts the new version. A linked window is told that this is the upgrade's restart and links the core again
by itself; after `partnerit-core stop` or `systemctl stop` it does not. A first installation and a removal restart nothing, and a failed restart never
fails the upgrade.

The restart waits, so an upgrade may run in a terminal of the very core it upgrades. The package's script prints one
line that names the cores and returns; a transient systemd unit (`partnerit-core-restart-<number>.service`; without
systemd a detached process) waits until the package manager and what the same terminal job still runs have ended and no
other package manager works. After two hours it stops waiting: a core under which a package manager still works goes on
with the old program, and the others restart. What was done is in the journal:

    journalctl -u 'partnerit-core-restart-*'

`needrestart`, which restarts services from an apt hook on Ubuntu and on many Debian systems, leaves the cores and the
front listener to this restart. After an update of a library alone (OpenSSL, libc) it therefore only names them among the
services it did not restart: restart them yourself when it suits, as below.

A core that was left out runs the new version after `partnerit-core stop`, or after `systemctl restart` of its unit.

## A core that outlives the login

A core started over SSH survives the end of the SSH login when logind has `KillUserProcesses=no` (the default of most
distributions), or when lingering is on for the account. With `KillUserProcesses=yes` and no lingering, the core ends at
logout. Enable lingering for every operator account:

    loginctl enable-linger <account>

The core reads both settings and tells the window, which then shows that the core will not outlive the logout.

## The front listener (WSS)

WSS is off. To accept links from windows over WSS, the administrator does all three:

1. names the group of accounts the listener serves in `/etc/partnerit-core/core.toml` (`[front]`, `group = "<group>"`);
2. sets `wss = true` in the configuration of the cores that accept WSS links;
3. runs `systemctl enable --now partnerit-core-front.service`.

The listener is reachable before authentication: keep its port (`[::]:7443` by default) behind the VPN, or leave it
disabled and use SSH. It starts the units below through systemd, which polkit allows it: polkit has to be installed and
running.

### Which accounts get a core

The listener hands a connection only to an account of the group that may log in now. It asks before
every hand-over (an answer counts for ten seconds), also when the account's core already runs, by starting
`partnerit-core-account@<account>.service`, which runs PAM's account phase; `partnerit-core@<account>.service` runs the same phase before it starts a core. Refused are:

- an expired account (`usermod --expiredate`, `chage -E`);
- an account whose password is over its maximum age (`chage -M`) or must be changed (`chage -d 0`), also when the
  password is locked and the operator only ever links with a window key. The operator changes it with `passwd` in a login
  on the machine; for an account that uses no password, turn the ageing off with `chage -M -1 <account>` (after
  `chage -d 0`, also set the day of the last change: `chage -d <YYYY-MM-DD> <account>`);
- an account whose shell is `nologin` or `false`;
- every account while `/etc/nologin` or `/run/nologin` exists;
- an account that a rule of the PAM service refuses.

When the check cannot run, nobody is served. A refusal and a failed check are in the listener's journal
(`journalctl -u partnerit-core-front`); PAM's reason is in the journal of the account's check unit.

A locked password (`passwd -l`, `usermod -L`) does not refuse an account, as it does not refuse a login with an SSH key.
To take an operator's access away, let the account expire or remove it from the group, and end its core
(`systemctl stop partnerit-core@<account>.service`; for a core started outside systemd, `partnerit-core stop` as that
account): links that are open already go on until the core ends. To take away one window only, revoke its key
(`partnerit-core windows revoke <key>`): the core cuts that window's link within seconds.

The PAM service uses the system's own account stack (`common-account` on Debian and Ubuntu, `password-auth` on Fedora and
RHEL, `system-login` on Arch). Rules that only `sshd` has, such as `pam_access`, do not apply to it. To add one, copy the
file to `/etc/pam.d/partnerit-core`, which goes before the package's file, and edit the copy.

### Limits

A minute lets in 60 connections of one source address (an IPv6 source is its /64 network), 30 of one source to one
account and 600 to one account; 16 connections of a source and 1024 in all may be on their way to a core. So a source that uses up its
share leaves the account's owner, who comes from another address, a place. A core that does not take a connection within 3 seconds costs that connection
alone: the other accounts are served meanwhile, and the core gets its next one.

Everyone behind one address (a proxy, a NAT) has one share. A paired window (v0.3.2 or newer) does not depend on it: it proves its
key in the first bytes of its connection, and the listener keeps 30 connections a minute for each key the core accepts, so
strangers at the same address do not keep it out. The proof carries the time: let the clocks of the workstations and the
jumphost agree to within 10 minutes. A window that pairs, or an older one, still shares the address's places with
everybody there; keep strangers off the port with the VPN.

## Display sessions

Programs with a graphical interface run in a virtual display (TigerVNC's `Xvnc`). Without `Xvnc` they are refused with
the reason; install `tigervnc-standalone-server` (Debian, Ubuntu) or `tigervnc-server` (Fedora, RHEL) to allow them.
