"""Records what full-screen programs write to a 100x30 terminal, one <name>.vt per case: the material of the tests of
`crates/tool-common/src/menu.rs`. In the image of Dockerfile.menus:

    docker run --rm --name partnerit-test-record --network none -v <empty dir>:/out -v "$PWD":/here:ro \\
        partnerit-test-shells-menus:local python3 /here/record-screens.py /out
"""
import fcntl, os, pty, select, signal, struct, sys, termios, time
OUT = sys.argv[1]
os.makedirs('/w', exist_ok=True); os.chdir('/w')
for n in ['install', 'reset.sh', 'restore', 'README.md']:
    open(n, 'w').write('x\n')
os.makedirs('update', exist_ok=True)
open('/w/notes.txt', 'w').write('Welcome\nReboot the server\nReset the switch\nrestart = always\nStop it\n')
open('/w/list.py', 'w').write('''
import curses
def main(s):
    curses.curs_set(0); at = 0; e = ["Status", "Network", "Reboot system", "Exit"]
    while True:
        s.erase(); s.addstr(1, 2, "Main menu", curses.A_BOLD)
        for i, t in enumerate(e): s.addstr(3 + i, 4, t.ljust(20), curses.A_REVERSE if i == at else 0)
        s.refresh(); k = s.getch()
        if k == curses.KEY_DOWN: at += 1
        elif k == 10: return
curses.wrapper(main)
''')
M = ['--title', 'Appliance', '--menu', 'Pick one', '14', '50', '4', 'status', 'Show the state', 'reboot', 'Reboot system', 'reset', 'Factory defaults', 'quit', 'Leave']
C = ['--checklist', 'Services', '14', '50', '3', 'ssh', 'Remote shell', 'on', 'wipe', 'Erase the disk', 'off']
Y = ['--yesno', 'Reboot the system now?', '10', '50']
D, T, R = b'\x1b[B', b'\t', b'\x1b[C'
CASES = {
    'whiptail-menu': (['whiptail'] + M, []), 'whiptail-menu-down': (['whiptail'] + M, [D]),
    'whiptail-menu-down-tab': (['whiptail'] + M, [D, T]), 'whiptail-menu-down-cancel': (['whiptail'] + M, [D, T, T]),
    'dialog-menu': (['dialog'] + M, []), 'dialog-menu-down': (['dialog'] + M, [D]), 'dialog-menu-down-cancel': (['dialog'] + M, [D, T]),
    'whiptail-check-down': (['whiptail'] + C, [D]), 'dialog-check-down': (['dialog'] + C, [D]),
    'whiptail-yes': (['whiptail'] + Y, []), 'whiptail-no': (['whiptail'] + Y, [T]), 'dialog-yes': (['dialog'] + Y, []), 'dialog-no': (['dialog'] + Y, [T]),
    'whiptail-msg': (['whiptail', '--msgbox', 'The update is complete.', '10', '50'], []),
    'dialog-input': (['dialog', '--inputbox', 'New name, then restart', '10', '50'], [b'web01']),
    'curses-list': (['python3', '/w/list.py'], []), 'curses-list-down': (['python3', '/w/list.py'], [D, D]),
    'less-search': (['less', '/w/notes.txt'], [b'/Reboot the server\r']), 'less-search-word': (['less', '/w/notes.txt'], [b'/Re\r']),
    'vim': (['vim', '-u', 'NONE', '-c', 'set laststatus=2 hlsearch', '/w/notes.txt'], [b'/Reboot the server\r']),
    'vim-cursorline': (['vim', '-u', 'NONE', '-c', 'syntax on|hi CursorLine cterm=reverse|set cursorline laststatus=2', '/w/notes.txt'], [b'j']),
    'vim-reset': (['vim', '-u', 'NONE', '-c', 'set laststatus=2', '/w/reset.sh'], []),
    'htop': (['htop'], []), 'htop-down': (['htop'], [D]), 'top': (['top'], []), 'nano': (['nano', '/w/restore'], []),
    'mc': (['mc', '/w', '/w'], [D] * 9), 'mc-delete': (['mc', '/w', '/w'], [D] * 9 + [b'\x1b[19~']), 'mc-menu': (['mc', '/w', '/w'], [b'\x1b[20~', T, D, D]),
}
for name, (cmd, keys) in CASES.items():
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM='xterm-256color', LANG='C.UTF-8', LESS='')
        time.sleep(0.2); os.execvp(cmd[0], cmd)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 100, 0, 0))
    out = b''
    def read(quiet):
        global out
        end = time.time() + 4
        while time.time() < end and select.select([fd], [], [], quiet)[0]:
            try: out += os.read(fd, 65536)
            except OSError: return
    read(1.0)
    for k in keys:
        if k == D and out.rfind(b'\x1b[?1h') > out.rfind(b'\x1b[?1l'): k = b'\x1bOB'
        os.write(fd, k); read(0.6)
    open(f'{OUT}/{name}.vt', 'wb').write(out)
    os.kill(pid, signal.SIGKILL); os.close(fd); os.waitpid(pid, 0)
