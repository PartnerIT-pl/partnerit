# Test target of the RDP client library (`crates/rdp/tests/xrdp.rs`): xrdp with a light X session (openbox, one
# xterm, an input logger). Run it only on 127.0.0.1, named `partnerit-...`, and remove it after the test. The password is a
# visibly fake test value. Based on the RDP spike's container (`docs/spikes/rdp.md`; the spike's files were removed after
# its findings were recorded).
FROM debian:stable-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        xrdp xorgxrdp openbox xterm x11-utils xinput xclip xdotool fuse3 openssl procps psmisc \
        dbus-x11 locales fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && sed -i 's/^# *\(en_US.UTF-8\)/\1/' /etc/locale.gen && locale-gen
# Visibly fake test account; the password exists only in this test image.
RUN useradd -m -s /bin/bash tester && echo 'tester:test-only-fake-password' | chpasswd
COPY startwm.sh /etc/xrdp/startwm.sh
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /etc/xrdp/startwm.sh /entrypoint.sh
EXPOSE 3389
ENTRYPOINT ["/entrypoint.sh"]
