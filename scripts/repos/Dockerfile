# The tools that sign the packages and build the DNF and APT repositories (scripts/repos.sh runs inside this image,
# so a workstation and the GitHub Actions runner need nothing but Docker). Debian carries all of them.
FROM debian:stable-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends createrepo-c rpm dpkg-dev apt-utils gnupg xz-utils gzip ca-certificates curl file \
 && rm -rf /var/lib/apt/lists/*
