# Code signing policy

**State on 2027-01-02:** the Windows files of PartnerIT are not code-signed, so Windows can warn about an unknown publisher. Check a
download with the [signed checksum files](https://github.com/PartnerIT-pl/partnerit/wiki/Installation#checking-a-download-by-hand) of the
release. This page is the policy that applies once the project has a code signing certificate.

## What will be signed

- Only PartnerIT's own programs and installer, built from this repository by GitHub Actions
  ([`release.yml`](.github/workflows/release.yml)) from the version's tag. Nothing built on a private computer will be signed.
- Programs of other open-source projects that come in the installer will not be signed in PartnerIT's name.
- Every signing request will be approved by hand, one release at a time.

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

Report a file that looks wrong through [SECURITY.md](SECURITY.md).
