#!/bin/sh
# The panel on the loopback only (HTTPS 8443, HTTP 8080), then sshd in the foreground.
python3 -u /srv/panel.py &
exec /usr/sbin/sshd -D -e
