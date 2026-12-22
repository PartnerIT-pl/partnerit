# Test target of the web sessions' SSH tunnel (`tmux_web_open`'s `via`, job-vygv; `crates/services/src/web_tunnel.rs`):
# an SSH server and a web panel that listens on the container's own loopback only, so it is reachable from outside only
# through an SSH forward; only port 22 is published. The panel answers with the `Host` header it got and the TLS server
# name (SNI) the client sent, so a test can tell that the browser kept the panel's real name.
# Run it only on 127.0.0.1, named `partnerit-...`, with `--add-host panel.internal.example.test:127.0.0.1`, and remove it
# after the test. The settings go to sshd_config.d, which sshd reads first (the first value of an option wins, and
# Alpine's own sshd_config says `AllowTcpForwarding no`). The password is visibly fake; the certificate is a self-signed test certificate made at build time.
FROM alpine:latest
RUN apk add --no-cache openssh-server python3 openssl \
    && ssh-keygen -A \
    && adduser -D -s /bin/sh tester \
    && echo 'tester:test-only-fake-ssh-pw' | chpasswd \
    && mkdir -p /etc/ssh/sshd_config.d \
    && printf '%s\n' 'PasswordAuthentication yes' 'KbdInteractiveAuthentication no' 'PermitRootLogin no' \
        'AllowTcpForwarding local' 'X11Forwarding no' 'AllowAgentForwarding no' > /etc/ssh/sshd_config.d/partnerit-test.conf \
    && mkdir -p /srv/cert \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=panel.internal.example.test" \
        -addext "subjectAltName=DNS:panel.internal.example.test" \
        -keyout /srv/cert/key.pem -out /srv/cert/cert.pem 2>/dev/null
COPY panel.py /srv/panel.py
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
