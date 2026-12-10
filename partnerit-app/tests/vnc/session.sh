#!/bin/sh
# The session of display :1: clipboard synchronisation, an input logger, a window manager, one terminal.
export LANG=en_US.UTF-8
log=/tmp/partnerit-vnc
until xdpyinfo >/dev/null 2>&1; do sleep 0.2; done
echo "$(date +%s.%N) session start DISPLAY=$DISPLAY" >> "$log/session.log"
# TigerVNC's Xtigervnc copies the X selections to and from the VNC clipboard only while tigervncconfig runs.
tigervncconfig -nowin &
# Every raw input event of every device, independent of focus (key codes, buttons, motion).
xinput test-xi2 --root > "$log/xi2.log" 2>&1 &
openbox &
exec xterm -T partnerit-vnc-term -geometry 100x30+0+0 -fa 'DejaVu Sans Mono' -fs 11 -e bash -l
