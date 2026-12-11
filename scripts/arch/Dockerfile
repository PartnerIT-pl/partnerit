# The tools that build the Arch Linux packages and the pacman repository (scripts/arch.sh runs inside this image, so a
# workstation and the GitHub Actions runner need nothing but Docker). Official archlinux image (x86_64 only: there is no
# arm64 build of it; the aarch64 packages are repackaged here too, see scripts/arch.sh).
FROM archlinux:latest
RUN pacman -Syu --noconfirm --needed base-devel gnupg \
 && pacman -Scc --noconfirm \
 && rm -rf /var/cache/pacman/pkg/* /var/lib/pacman/sync/*
