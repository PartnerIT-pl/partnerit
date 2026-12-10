#!/bin/sh
# Fresh self-signed certificate per container, so a "changed certificate" can be produced by regenerating it.
gen_cert() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=partnerit-rdp-xrdp" \
    -keyout /etc/xrdp/key.pem -out /etc/xrdp/cert.pem >/dev/null 2>&1
  chown root:xrdp /etc/xrdp/key.pem 2>/dev/null; chmod 640 /etc/xrdp/key.pem
}
[ -f /etc/xrdp/.test-cert ] || { gen_cert; touch /etc/xrdp/.test-cert; }
mkdir -p /var/run/xrdp
xrdp-sesman --nodaemon &
# xrdp in a loop: `pkill -x xrdp` restarts it (used after regenerating the certificate).
while :; do xrdp --nodaemon; sleep 0.5; done
