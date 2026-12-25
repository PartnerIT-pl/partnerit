# Antigravity CLI (`agy`) for the antigravity cases of tests/e2e-agents.sh, so that nothing is installed on the computer that runs them. The version
# is fixed and its archive is checked against the checksum of the release of 2026-12-24; the tests run it without a network, with
# standin.py as its model. A new version is a new URL and checksum here, and a run of the `antigravity-failclosed` case before it enters
# `TESTED_VERSIONS` (crates/agents/src/antigravity.rs).
FROM debian:bookworm-slim
ARG AGY_URL=https://github.com/google-antigravity/antigravity-cli/releases/download/1.6.4/agy_cli_linux_x64.tar.gz
ARG AGY_SHA512=ec5844c3130cd78b9ccdb10ec9bf6f6ec960933b4cc3efe7c23c6a80b4635591d2a4b3cc9d8e25c5afe0b60adddca3452cbea67112bade42f09240ad5e1d3272
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates openssh-client python3 > /dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /opt/bin && curl -fsSL "$AGY_URL" -o /tmp/agy.tgz && echo "$AGY_SHA512  /tmp/agy.tgz" | sha512sum -c - \
 && tar -xzOf /tmp/agy.tgz antigravity > /opt/bin/agy && chmod 755 /opt/bin/agy && rm /tmp/agy.tgz
ENV AGY_CLI_DISABLE_AUTO_UPDATE=true
