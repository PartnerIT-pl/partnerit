# The tools that make the source package for Fedora COPR and the openSUSE Build Service (scripts/srpm.sh runs inside this
# image, so a workstation needs nothing but Docker): cargo and Go fetch the vendored sources, rpmbuild packs them.
# The base image is named by digest; how to renew it is in scripts/tool-image.sh.
FROM fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c
RUN dnf -y --setopt=install_weak_deps=False install rpm-build cargo golang python3 git-core curl zstd \
 && dnf clean all
