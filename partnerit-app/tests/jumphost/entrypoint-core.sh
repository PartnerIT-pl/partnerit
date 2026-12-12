#!/bin/sh
# Installs the operator's public key (AUTHORIZED_KEY, a public key: not a secret) and hands the container to systemd,
# which runs sshd and, once the script installs and enables it, the front listener.
if [ -n "${AUTHORIZED_KEY:-}" ]; then
  printf '%s\n' "$AUTHORIZED_KEY" >/home/operator/.ssh/authorized_keys
  chmod 600 /home/operator/.ssh/authorized_keys
  chown operator:users /home/operator/.ssh/authorized_keys
fi
# Docker mounts the container's own cgroup tree (its private cgroup namespace) read-only; systemd needs to write it. The
# container runs with CAP_SYS_ADMIN for this and for the sandboxing of the front's unit, never with --privileged.
mount -o remount,rw /sys/fs/cgroup 2>/dev/null || echo "the cgroup tree could not be made writable; systemd will not start" >&2
exec /sbin/init
