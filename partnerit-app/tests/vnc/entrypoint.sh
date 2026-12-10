#!/bin/sh
# Starts the two Xvnc servers as the test user. The container stays up while the authenticated one runs.
mkdir -p /tmp/partnerit-vnc && chown tester:tester /tmp/partnerit-vnc
su tester -c 'Xtigervnc :2 -geometry 800x600 -depth 24 -rfbport 5902 -SecurityTypes None -AlwaysShared >/tmp/partnerit-vnc/xvnc2.log 2>&1' &
exec su tester -c 'Xtigervnc :1 -geometry 1024x768 -depth 24 -rfbport 5901 -SecurityTypes VncAuth -rfbauth /home/tester/.vnc/passwd -AlwaysShared -desktop partnerit-vnc-test >/tmp/partnerit-vnc/xvnc1.log 2>&1 & sleep 1; DISPLAY=:1 /session.sh'
