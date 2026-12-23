# Grok Build (`grok`) for the grok cases of tests/e2e-agents.sh, so that nothing is installed on the computer that runs them. The version is
# fixed; the tests run it without a network, with standin.py as its model.
FROM debian:bookworm-slim
ARG GROK=2.0.25
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates zstd openssh-client python3 > /dev/null \
 && rm -rf /var/lib/apt/lists/*
ENV HOME=/opt/grok-home GROK_DISABLE_AUTOUPDATER=1
RUN mkdir -p "$HOME" && curl -fsSL https://x.ai/cli/unified/install.sh -o /tmp/install.sh && bash /tmp/install.sh "$GROK" \
 && rm /tmp/install.sh && chmod -R a+rX "$HOME" && mkdir -p /opt/bin && ln -s "$HOME/.local/bin/grok" /opt/bin/grok
