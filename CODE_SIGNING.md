# Code signing policy

**State on 2027-01-01:** the Windows files of PartnerIT are not code-signed yet. We are applying to the SignPath Foundation, which signs
open-source projects free of charge. This page is the policy that applies once the project is accepted:

> Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

The publisher shown by Windows will then be "SignPath Foundation". Until then, and for every other system, check a download with the
[signed checksum files](https://github.com/PartnerIT-pl/partnerit/wiki/Installation#checking-a-download-by-hand) of the release.

## What is signed

- Only PartnerIT's own programs and installer, built from this repository by GitHub Actions
  ([`release.yml`](.github/workflows/release.yml)) from the version's tag. Nothing built on a private computer is signed.
- Programs of other open-source projects that come in the installer are not signed in PartnerIT's name.
- Every signing request is approved by hand, one release at a time.

## Roles

| Role | Who |
|---|---|
| Committers and reviewers | [@NowakMateusz](https://github.com/NowakMateusz) |
| Approvers | [@NowakMateusz](https://github.com/NowakMateusz) |

Changes proposed by anyone else are reviewed by a committer before they are merged.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing
or operating it. The [privacy policy](PRIVACY.md) lists what PartnerIT stores and every recipient you can choose, including the provider of
your AI agent.

## Removing PartnerIT

Windows: **Settings → Apps → Installed apps → PartnerIT → Uninstall**. Linux: with the package manager that installed it.

## Reporting a problem

Report a signed file that looks wrong through [SECURITY.md](SECURITY.md), or to SignPath at support@signpath.io.
