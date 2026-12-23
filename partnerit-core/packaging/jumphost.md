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
- `partnerit-core-front.service`, `partnerit-core@.service`, a polkit rule and a `sysusers.d` file for the front
  listener (see below). They are installed disabled.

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
disabled and use SSH.

### Limits

A minute lets in 60 connections of one source address (an IPv6 source is its /64 network), 30 of one source to one
account and 600 to one account; 16 connections of a source and 1024 in all may be on their way to a core. So a source that uses up its
share leaves the account's owner a place. A core that does not take a connection within 3 seconds costs that connection
alone: the other accounts are served meanwhile, and the core gets its next one.

## Display sessions

Programs with a graphical interface run in a virtual display (TigerVNC's `Xvnc`). Without `Xvnc` they are refused with
the reason; install `tigervnc-standalone-server` (Debian, Ubuntu) or `tigervnc-server` (Fedora, RHEL) to allow them.
