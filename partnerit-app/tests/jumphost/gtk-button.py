#!/usr/bin/env python3
# A GTK program for the display case of tests/e2e-jumphost.sh: one window that is one big button. A click on it writes
# the file named by the first argument (the proof that a click through the display session reached the program), and
# the program prints one line for the terminal it runs in.
import sys

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

marker = sys.argv[1]


def clicked(_button):
    with open(marker, "w") as f:
        f.write("clicked\n")
    print("PARTNERIT-GTK: clicked", flush=True)


window = Gtk.Window(title="PartnerIT test button")
window.set_default_size(300, 200)
window.move(0, 0)
button = Gtk.Button(label="Press me")
button.connect("clicked", clicked)
window.add(button)
window.connect("destroy", Gtk.main_quit)
window.show_all()
print("PARTNERIT-GTK: shown", flush=True)
Gtk.main()
