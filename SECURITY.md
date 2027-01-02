# Security policy

## Reporting a vulnerability

Please report it privately: open the repository's **Security** tab and choose **Report a vulnerability**
([direct link](https://github.com/PartnerIT-pl/partnerit/security/advisories/new)). Only the maintainers see the report. Do not open a
public issue for it.

Useful in a report: the version (the window's status bar shows it), the system, what an attacker needs, the steps, and what happens. Leave out real
passwords, tokens, host names and customer data.

We confirm the report in the advisory, tell you there whether we can reproduce it, and publish the advisory together with the release that
fixes it. We name you in it if you wish.

## Supported versions

Fixes go into the newest release. Older versions get none, so please update before you report.

## What counts

- a password, token or key that reaches an agent, a log, the audit log, a file or the network in clear text;
- a way past the window-core link: pairing, window keys, the front listener, TLS;
- access to another user's data, or to an administrator's or manager's functions, on the server;
- code that runs because of what a managed host, a web page, a repository or the server sent;
- an update or an installation package that is accepted without a valid signature.

The guards on an agent's commands protect against the mistakes of a cooperating agent. They are not a boundary against a hostile agent that has
a shell under your account, so a new way to word a command that they do not recognise is an ordinary bug: a public issue is fine. The limits are in the
README under [Protection limits](README.md#protection-limits).

## How releases are protected

- The checksums of each release's files are signed with the project's OpenPGP key; its fingerprint is
  `BE95 BD2F E561 FCF3 B985  80D3 5E04 87A3 C99A 2DA3`. The packages in the apt, dnf and pacman repositories are signed with it as well.
- The window installs an update only after it has checked that signature with the key built into it.
- Release builds run on GitHub Actions from a public tag, with actions pinned to a commit.
- GitHub scans the code (CodeQL), the dependencies (Dependabot) and every push for secrets.
- The code that reads terminal output, commands, telnet and VNC data is fuzzed when it changes and every night
  ([`partnerit-app/fuzz`](partnerit-app/fuzz/README.md)). What the fuzzer finds goes to private alerts.
