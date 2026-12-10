#!/bin/sh
# Starts sshd with host keys of this container only (so a second container, or partnerit-new-host-keys, is another machine to
# ssh) and the public key of the test's key pair for `keyuser`.
#   PARTNERIT_AUTHORIZED_KEY   one public key line for keyuser (public data; the private half stays in the test's temp dir)
set -eu
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
if [ -n "${PARTNERIT_AUTHORIZED_KEY:-}" ]; then
    install -d -o keyuser -g keyuser -m 0700 /home/keyuser/.ssh
    printf '%s\n' "$PARTNERIT_AUTHORIZED_KEY" > /home/keyuser/.ssh/authorized_keys
    chown keyuser:keyuser /home/keyuser/.ssh/authorized_keys
    chmod 0600 /home/keyuser/.ssh/authorized_keys
fi
exec /usr/sbin/sshd -D -e
