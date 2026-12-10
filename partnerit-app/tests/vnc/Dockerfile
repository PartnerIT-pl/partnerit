# Test target of the VNC client library (`crates/vnc/tests/tigervnc.rs`): TigerVNC `Xtigervnc` with a light X session
# (openbox, one xterm, an input logger, clipboard synchronisation). Two servers run in the one container:
#   :1 on port 5901 with VNC authentication (the password of the test image) and the session described above;
#   :2 on port 5902 with `SecurityTypes None` and a bare screen.
# Run it only on 127.0.0.1, named `partnerit-vnc-...`, and remove it after the test.
FROM debian:stable-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tigervnc-standalone-server tigervnc-common tigervnc-tools openbox xterm x11-utils x11-xserver-utils xinput xclip xdotool \
        procps locales fonts-dejavu-core dbus-x11 \
    && rm -rf /var/lib/apt/lists/* \
    && sed -i 's/^# *\(en_US.UTF-8\)/\1/' /etc/locale.gen && locale-gen
# Visibly fake test account. The VNC password exists only in this test image: classic VNC authentication uses the
# first 8 characters of it; `tigervncpasswd` truncates silently. The password is longer than 8 characters on purpose,
# to exercise the library's truncation report.
RUN useradd -m -s /bin/bash tester && mkdir -p /home/tester/.vnc \
    && printf '%s\n' 'test-only-fake-vnc-pw' | tigervncpasswd -f > /home/tester/.vnc/passwd \
    && chmod 600 /home/tester/.vnc/passwd && chown -R tester:tester /home/tester/.vnc
COPY session.sh /session.sh
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /session.sh /entrypoint.sh
EXPOSE 5901 5902
ENTRYPOINT ["/entrypoint.sh"]
