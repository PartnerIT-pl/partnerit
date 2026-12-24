# The tools that build the Arch Linux packages and the pacman repository (scripts/arch.sh runs inside this image, so a
# workstation and the GitHub Actions runner need nothing but Docker). Official archlinux image (x86_64 only: there is no
# arm64 build of it; the aarch64 packages are repackaged here too, see scripts/arch.sh).
# The base image is named by digest; how to renew it is in scripts/tool-image.sh. The keyring is upgraded first, because the
# one of an older base may not know the keys of today's packages; then everything else is.
FROM archlinux:base-20261220.0.641360@sha256:ff915a70e9b20e35d4bd0b596df4d5955ad252c3df03b9fcc8f71890ea5ae334
RUN pacman -Sy --noconfirm --needed archlinux-keyring \
 && pacman -Su --noconfirm --needed base-devel gnupg \
 && pacman -Scc --noconfirm \
 && rm -rf /var/cache/pacman/pkg/* /var/lib/pacman/sync/*
