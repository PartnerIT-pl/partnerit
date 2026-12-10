# Test target of the SSH tunnel of the `tmux_vnc_*` tools (work package 3.2): the VNC test image (tests/vnc, built
# first as partnerit-vnc-tigervnc:test) plus an SSH server. The VNC server listens on the container's own loopback only, so
# it is reachable from outside only through an SSH forward; only port 22 is published.
# Run it only on 127.0.0.1, named `partnerit-...`, and remove it after the test.
FROM partnerit-vnc-tigervnc:test
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && ssh-keygen -A
# Visibly fake SSH password of the test account `tester` (the VNC password is the one of tests/vnc).
RUN echo 'tester:test-only-fake-ssh-pw' | chpasswd \
    && printf '%s\n' 'PasswordAuthentication yes' 'KbdInteractiveAuthentication no' 'PermitRootLogin no' \
        'AllowTcpForwarding local' 'X11Forwarding no' 'AllowAgentForwarding no' > /etc/ssh/sshd_config.d/partnerit-test.conf
COPY entrypoint.sh /entrypoint-ssh.sh
RUN chmod 755 /entrypoint-ssh.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint-ssh.sh"]
