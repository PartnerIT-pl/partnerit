#!/bin/sh
# Replaces the host keys and makes sshd (PID 1) load them for new connections: the same address is now "another
# machine" to the client, as after a reinstall or a man-in-the-middle.
set -eu
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
kill -HUP 1
