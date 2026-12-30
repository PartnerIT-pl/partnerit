//! For the tests: a pseudo-terminal pair as a serial cable, and a device with a console at its far end.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The device's end of a cable, and the path of the port at the other end.
pub fn pair() -> (File, PathBuf) {
    // SAFETY: plain calls with valid arguments; the descriptor is owned by the `File` from here on.
    unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        assert!(fd >= 0, "no pseudo-terminal");
        let master = File::from_raw_fd(fd);
        assert_eq!(libc::grantpt(fd), 0);
        assert_eq!(libc::unlockpt(fd), 0);
        let mut name = [0 as libc::c_char; 128];
        assert_eq!(libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()), 0);
        // A cable has no terminal of its own: without this the pair would echo the device's words back to it until the port is
        // opened and set up.
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(fd, &mut t), 0);
        libc::cfmakeraw(&mut t);
        assert_eq!(libc::tcsetattr(fd, libc::TCSANOW, &t), 0);
        let path = std::ffi::CStr::from_ptr(name.as_ptr()).to_str().unwrap().to_string();
        (master, PathBuf::from(path))
    }
}

/// What the scripted device got, for the tests' assertions.
#[derive(Clone, Default)]
pub struct Seen(Arc<Mutex<Vec<String>>>);

impl Seen {
    pub fn push(&self, s: impl Into<String>) {
        self.0.lock().unwrap().push(s.into());
    }
    pub fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
    pub fn has(&self, s: &str) -> bool {
        self.all().iter().any(|x| x == s)
    }
}

/// The password of the scripted device: visibly fake.
pub const FAKE_PASSWORD: &str = "fake-console-password";

/// A switch that echoes, pages, asks for a password and for confirmations. Runs until its line is closed.
pub struct Switch<R: Read, W: Write> {
    pub from: R,
    pub to: W,
    pub seen: Seen,
    /// Whether it asks for the password (wrongly) with its echo on.
    pub echoes_password: bool,
    /// Whether it asks for a user name and a password before the first prompt.
    pub login: bool,
}

impl<R: Read, W: Write> Switch<R, W> {
    fn say(&mut self, s: &str) -> Option<()> {
        self.to.write_all(s.replace('\n', "\r\n").as_bytes()).ok()?;
        self.to.flush().ok()
    }
    fn key(&mut self) -> Option<u8> {
        let mut b = [0u8];
        match self.from.read(&mut b) {
            Ok(1) => Some(b[0]),
            _ => None,
        }
    }
    fn line(&mut self, echo: bool) -> Option<String> {
        let mut l = String::new();
        loop {
            match self.key()? {
                // The byte after CR of a Telnet line end.
                0 | b'\n' => {}
                b'\r' => {
                    self.say("\n")?;
                    return Some(l);
                }
                3 => {
                    self.say("^C\n")?;
                    return Some(String::new());
                }
                8 | 0x7f => {
                    if l.pop().is_some() && echo {
                        self.say("\u{8} \u{8}")?;
                    }
                }
                b'?' if echo => {
                    self.seen.push(format!("{l}?"));
                    self.say(&format!("?\n  reload  Halt and perform a cold restart\n  show    Show running system information\nsw-fake#{l}"))?;
                }
                b => {
                    l.push(b as char);
                    if echo {
                        self.say(&(b as char).to_string())?;
                    }
                }
            }
        }
    }

    /// The switch's menu: the arrows move, Enter takes the entry, `q` leaves. It draws on the main screen, as switches do, or on
    /// the alternate one. `numbers`: the entries have numbers, and a digit takes one at once.
    fn menu(&mut self, alternate: bool, numbers: bool) -> Option<()> {
        // Visibly fake, built from parts so that the source holds no secret-shaped literal.
        let key = format!("{} the key {}_{}", if numbers { "Delete" } else { "Show" }, "ghp", "Fake".repeat(9));
        let entries = ["Status and Counters", key.as_str(), "Reboot Switch", "Logout"];
        self.say(if alternate { "\x1b[?1049h\x1b[?25l" } else { "\x1b[?25l" })?;
        let (mut at, mut last) = (0, String::new());
        loop {
            let mut page = String::from("\x1b[2J\x1b[2;10HFake Switch Menu");
            for (i, e) in entries.iter().enumerate() {
                let number = if numbers { format!("{}. ", i + 1) } else { String::new() };
                page += &format!("\x1b[{};6H{}{number}{e}\x1b[0m", 4 + i, if i == at { "\x1b[7m" } else { "" });
            }
            self.say(&format!("{page}\x1b[20;3H{last}"))?;
            match self.key()? {
                b'\x1b' => {
                    // `ESC [ A` or `ESC [ B`.
                    self.key()?;
                    at = if self.key()? == b'B' { (at + 1).min(entries.len() - 1) } else { at.saturating_sub(1) };
                }
                b'\r' => {
                    last = format!("chosen: {}", entries[at]);
                    self.seen.push(last.clone());
                }
                k @ b'1'..=b'4' if numbers => {
                    last = format!("chosen: {}", entries[usize::from(k - b'1')]);
                    self.seen.push(last.clone());
                }
                b'q' => return self.say(if alternate { "\x1b[?25h\x1b[?1049l" } else { "\x1b[?25h\x1b[24;1H\n" }),
                _ => {}
            }
        }
    }

    pub fn run(mut self) -> Option<()> {
        if self.login {
            self.say("\nUser Access Verification\n\nUsername: ")?;
            let l = self.line(true)?;
            self.seen.push(format!("user {l}"));
            loop {
                self.say("Password: ")?;
                let echo = self.echoes_password;
                if self.line(echo)? == FAKE_PASSWORD {
                    self.seen.push("password ok");
                    break;
                }
                self.seen.push("password wrong");
                self.say("% Login invalid\n\n")?;
            }
        }
        let mut prompt = "sw-fake#";
        loop {
            self.say(prompt)?;
            let l = self.line(true)?;
            if !l.is_empty() {
                self.seen.push(l.clone());
            }
            match l.as_str() {
                "show version" => self.say("Fake IOS, Version 1.0\nuptime is 5 weeks\n")?,
                "show run" => {
                    for page in 0..3 {
                        for i in 0..5 {
                            self.say(&format!("line {} of the configuration\n", page * 5 + i))?;
                        }
                        if page < 2 {
                            self.say(" --More-- ")?;
                            match self.key()? {
                                b' ' => self.say("\r          \r")?,
                                _ => {
                                    self.say("\r          \r")?;
                                    break;
                                }
                            }
                        }
                    }
                }
                "show slow" => {
                    self.say("Sending 5 probes:\n!!!")?;
                    std::thread::sleep(std::time::Duration::from_millis(3000));
                    self.say("!!\ndone\n")?;
                }
                "reload" => {
                    self.say("Proceed with reload? [confirm]")?;
                    let k = self.key()?;
                    self.seen.push(if k == b'\r' || k == b'y' { "reloading" } else { "reload refused" });
                    self.say("\n")?;
                }
                "copy run start" => {
                    self.say("Destination filename [startup-config]? ")?;
                    let l = self.line(true)?;
                    self.seen.push(format!("filename '{l}'"));
                    self.say("Building configuration...\n[OK]\n")?;
                }
                "enable" => {
                    self.say("Password: ")?;
                    let ok = self.line(false)? == FAKE_PASSWORD;
                    self.seen.push(if ok { "enable ok" } else { "enable wrong" });
                }
                "old prompt" => {
                    self.say("The system will now erase flash:. Continue? [confirm]")?;
                    let k = self.key()?;
                    self.seen.push(if k == b'\r' || k == b'y' { "erased" } else { "erase refused" });
                    self.say("\n")?;
                }
                "junos reboot" => {
                    self.say("Reboot the system ? [yes,no] (no) ")?;
                    let l = self.line(true)?;
                    self.seen.push(format!("junos '{l}'"));
                }
                "wipe" => {
                    self.say("All data will be erased.\nPress any key to continue")?;
                    let k = self.key()?;
                    self.seen.push(if k == 3 { "wipe left" } else { "wiped" });
                    self.say("\n")?;
                }
                "rm -rf /srv/fake" => {
                    for (question, yes) in [("Erase all files below /srv/fake? [y/n] ", "first yes"), ("The image is on it. Erase it too? [confirm]", "second yes")] {
                        self.say(question)?;
                        let k = self.key()?;
                        self.seen.push(if k == b'y' { yes } else { "removal refused" });
                        self.say("\n")?;
                    }
                }
                "strange shell" => prompt = "root@board ~ # ",
                "configure terminal" => prompt = "sw-fake(config)#",
                "end" => prompt = "sw-fake#",
                "linux" => prompt = "root@board:~# ",
                "menu" | "menu alt" | "menu numbers" => self.menu(l == "menu alt", l == "menu numbers")?,
                // The alternate screen as the last program left it, until a key.
                "menu back" => {
                    self.say("\x1b[?47h")?;
                    self.key()?;
                    self.say("\x1b[?47l")?;
                }
                // The login of a switch whose console is a menu: a page of its own, and the menu in its place.
                "menu login" | "menu alt login" => {
                    self.say("\x1b[?25l\x1b[2J\x1b[2;10HFake Switch Login\x1b[12;3HPassword: ")?;
                    let echo = self.echoes_password;
                    let ok = self.line(echo)? == FAKE_PASSWORD;
                    self.seen.push(if ok { "menu login ok" } else { "menu login wrong" });
                    self.menu(l == "menu alt login", false)?;
                }
                "exit" => return self.say("Bye\n"),
                _ => {}
            }
        }
    }
}

/// Takes the client's Telnet commands out of what the switch reads.
pub struct FromClient(pub std::net::TcpStream, pub Seen);

impl Read for FromClient {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut one = || -> std::io::Result<u8> {
            let mut b = [0u8];
            self.0.read_exact(&mut b)?;
            Ok(b[0])
        };
        loop {
            let b = one()?;
            // The second byte of a line end (CR NUL).
            if b == 0 {
                continue;
            }
            if b != 255 {
                buf[0] = b;
                return Ok(1);
            }
            match one()? {
                255 => {
                    buf[0] = 255;
                    return Ok(1);
                }
                250 => {
                    let mut sub = vec![];
                    while !sub.ends_with(&[255, 240]) {
                        sub.push(one()?);
                    }
                    self.1.push(format!("sub {:?}", &sub[..sub.len() - 2]));
                }
                243 => self.1.push("BRK"),
                c @ 251..=254 => {
                    let o = one()?;
                    self.1.push(format!("option {c} {o}"));
                }
                c => self.1.push(format!("command {c}")),
            }
        }
    }
}

/// A Telnet server on 127.0.0.1 with the switch behind it; takes connections until the test ends.
pub fn telnet_switch(login: bool, echoes_password: bool) -> (u16, Seen) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Seen::default();
    let s = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let seen = s.clone();
            std::thread::spawn(move || {
                let mut to = c.try_clone().unwrap();
                // WILL ECHO, WILL SGA, DO TTYPE, DO NAWS, and options nobody here speaks.
                to.write_all(&[255, 251, 1, 255, 251, 3, 255, 253, 24, 255, 253, 31, 255, 253, 39, 255, 251, 86]).unwrap();
                let close = c.try_clone().unwrap();
                Switch { from: FromClient(c, seen.clone()), to, seen, echoes_password, login }.run();
                let _ = close.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    (port, seen)
}

/// The switch at the far end of a serial cable; the path of the port.
pub fn serial_switch() -> (PathBuf, Seen, std::thread::JoinHandle<()>) {
    let (master, path) = pair();
    let seen = Seen::default();
    let s = seen.clone();
    let h = std::thread::spawn(move || {
        // A pseudo-terminal without anybody at the port reads as an error: the switch waits for the cable.
        while !line_open(&master) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let to = master.try_clone().unwrap();
        Switch { from: master, to, seen: s, echoes_password: false, login: false }.run();
    });
    (path, seen, h)
}

fn line_open(master: &File) -> bool {
    let mut p = libc::pollfd { fd: master.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid entry.
    unsafe { libc::poll(&mut p, 1, 0) };
    p.revents & libc::POLLHUP == 0
}
