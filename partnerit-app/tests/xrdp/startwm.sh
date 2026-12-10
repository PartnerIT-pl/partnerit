#!/bin/sh
# Session started by xrdp-sesman for the test user: window manager, one terminal, an input logger.
export LANG=en_US.UTF-8
log=/tmp/partnerit-rdp
mkdir -p "$log"
echo "$(date +%s.%N) session start DISPLAY=$DISPLAY" >> "$log/session.log"
# Every raw input event of every device, independent of focus (key codes, buttons, motion).
xinput test-xi2 --root > "$log/xi2.log" 2>&1 &
openbox &
# The terminal the tests type into; the title is fixed so it can be found with xdotool from docker exec.
exec xterm -T partnerit-rdp-term -geometry 100x30+0+0 -fa 'DejaVu Sans Mono' -fs 11 -e bash -l
