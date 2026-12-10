#!/bin/sh
# sshd, then display :1 of the VNC test image with VNC authentication, bound to 127.0.0.1 inside the container only.
mkdir -p /tmp/partnerit-vnc && chown tester:tester /tmp/partnerit-vnc
/usr/sbin/sshd -E /tmp/partnerit-vnc/sshd.log
exec su tester -c 'Xtigervnc :1 -geometry 1024x768 -depth 24 -rfbport 5901 -localhost -interface 127.0.0.1 -SecurityTypes VncAuth -rfbauth /home/tester/.vnc/passwd -AlwaysShared -desktop partnerit-vnc-ssh-test >/tmp/partnerit-vnc/xvnc1.log 2>&1 & sleep 1; DISPLAY=:1 /session.sh'
