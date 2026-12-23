# Antigravity CLI (`agy`) for the antigravity cases of tests/e2e-agents.sh, so that nothing is installed on the computer that runs them. The version
# is fixed and its archive is checked against the checksum that the release manifest of 2026-12-23 gave; the tests run it without a network, with
# standin.py as its model. A new version is a new URL and checksum here, and a run of the `antigravity-failclosed` case before it enters
# `TESTED_VERSIONS` (crates/agents/src/antigravity.rs).
FROM debian:bookworm-slim
ARG AGY_URL=https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.3-6436761342181376/linux-x64/cli_linux_x64.tar.gz
ARG AGY_SHA512=f54007ef7aaafea36535459780c4450f86bf37c402503a87d880363645400eab63fda19fcf2deb55e451bbf901968ece1590e648a91e43be3ac072314ce1104f
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates openssh-client python3 > /dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /opt/bin && curl -fsSL "$AGY_URL" -o /tmp/agy.tgz && echo "$AGY_SHA512  /tmp/agy.tgz" | sha512sum -c - \
 && tar -xzOf /tmp/agy.tgz antigravity > /opt/bin/agy && chmod 755 /opt/bin/agy && rm /tmp/agy.tgz
ENV AGY_CLI_DISABLE_AUTO_UPDATE=true
