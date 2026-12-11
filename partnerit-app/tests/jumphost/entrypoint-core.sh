#!/bin/sh
# Installs the operator's public key (AUTHORIZED_KEY, a public key: not a secret) and runs sshd in the foreground.
if [ -n "${AUTHORIZED_KEY:-}" ]; then
  printf '%s\n' "$AUTHORIZED_KEY" >/home/operator/.ssh/authorized_keys
  chmod 600 /home/operator/.ssh/authorized_keys
  chown operator:users /home/operator/.ssh/authorized_keys
fi
exec /usr/sbin/sshd -D -e
