# The tools that sign the packages and build the DNF and APT repositories (scripts/repos.sh runs inside this image,
# so a workstation and the GitHub Actions runner need nothing but Docker). Debian carries all of them.
# The base image is named by digest; how to renew it is in scripts/tool-image.sh. The upgrade brings what the base has not yet.
FROM debian:trixie-20261218-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends createrepo-c rpm dpkg-dev apt-utils gnupg xz-utils gzip ca-certificates curl file \
 && rm -rf /var/lib/apt/lists/*
