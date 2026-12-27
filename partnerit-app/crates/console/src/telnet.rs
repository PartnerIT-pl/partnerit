//! The client's half of the Telnet protocol (RFC 854, RFC 855): takes the server's bytes apart into terminal output and
//! option negotiation, and makes the bytes for what is typed.
//!
//! What is agreed: the server may ECHO (RFC 857), SUPPRESS-GO-AHEAD (RFC 858) and send BINARY (RFC 856); this side offers,
//! when asked, SUPPRESS-GO-AHEAD, BINARY, TERMINAL-TYPE (RFC 1091) and the window size (NAWS, RFC 1073). Everything else is
//! refused. Nothing is asked for: a TCP port that is no Telnet server (a raw console port of a terminal server) sees no
//! option bytes at all.
//!
//! The server is not trusted:
//! - an answer is sent only for a change of state (RFC 854's rule against loops), and an option is refused at most
//!   [`REFUSALS`] times;
//! - a subnegotiation keeps at most [`SUBNEGOTIATION`] bytes, what is longer is read past;
//! - the caller bounds the answers that wait to be sent ([`crate::transport`]).

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const BRK: u8 = 243;
const SE: u8 = 240;

const BINARY: u8 = 0;
const ECHO: u8 = 1;
const SGA: u8 = 3;
const TTYPE: u8 = 24;
const NAWS: u8 = 31;

/// The name this side gives for its terminal. The emulator understands more, but few devices know a longer name.
const TERMINAL: &[u8] = b"XTERM";

/// How often one option is refused; a server that asks again gets no more answers about it.
const REFUSALS: u8 = 8;
/// Longest subnegotiation that is kept.
const SUBNEGOTIATION: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    Data,
    /// After a carriage return: a NUL that follows it is not part of the text.
    Return,
    Command,
    Option(u8),
    Sub,
    SubCommand,
}

/// The state of one connection.
#[derive(Debug)]
pub struct Telnet {
    at: At,
    sub: Vec<u8>,
    /// Options the server has on, and options this side has on.
    theirs: [bool; 256],
    ours: [bool; 256],
    refused: [u8; 256],
    size: (u16, u16),
    /// Whether the server has sent any Telnet command: it speaks the protocol.
    pub negotiated: bool,
}

/// What came out of one read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Received {
    /// For the terminal.
    pub output: Vec<u8>,
    /// For the server.
    pub reply: Vec<u8>,
}

fn accepted_from_them(option: u8) -> bool {
    matches!(option, ECHO | SGA | BINARY)
}

fn accepted_from_us(option: u8) -> bool {
    matches!(option, SGA | BINARY | TTYPE | NAWS)
}

/// `bytes` with every 255 doubled, as data and in a subnegotiation.
fn escape(bytes: &[u8], out: &mut Vec<u8>) {
    for b in bytes {
        out.push(*b);
        if *b == IAC {
            out.push(IAC);
        }
    }
}

impl Telnet {
    pub fn new(size: (u16, u16)) -> Telnet {
        Telnet { at: At::Data, sub: Vec::new(), theirs: [false; 256], ours: [false; 256], refused: [0; 256], size, negotiated: false }
    }

    /// Whether the server shows what is typed (it announced ECHO).
    pub fn server_echoes(&self) -> bool {
        self.theirs[ECHO as usize]
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Received {
        let mut r = Received::default();
        for &b in bytes {
            self.at = match self.at {
                At::Data | At::Return if b == IAC => At::Command,
                At::Return if b == 0 && !self.theirs[BINARY as usize] => At::Data,
                At::Data | At::Return => {
                    r.output.push(b);
                    if b == b'\r' { At::Return } else { At::Data }
                }
                At::Command => {
                    self.negotiated |= b != IAC;
                    match b {
                        IAC => {
                            r.output.push(IAC);
                            At::Data
                        }
                        DO | DONT | WILL | WONT => At::Option(b),
                        SB => {
                            self.sub.clear();
                            At::Sub
                        }
                        // Go-ahead, data mark, are-you-there and the others mean nothing for a terminal.
                        _ => At::Data,
                    }
                }
                At::Option(command) => {
                    self.option(command, b, &mut r.reply);
                    At::Data
                }
                At::Sub if b == IAC => At::SubCommand,
                At::Sub => {
                    self.keep(b);
                    At::Sub
                }
                At::SubCommand => match b {
                    SE => {
                        self.subnegotiation(&mut r.reply);
                        At::Data
                    }
                    IAC => {
                        self.keep(IAC);
                        At::Sub
                    }
                    // A command inside a subnegotiation: the server left its end out.
                    DO | DONT | WILL | WONT => At::Option(b),
                    _ => At::Data,
                },
            };
        }
        r
    }

    fn keep(&mut self, b: u8) {
        // One byte past the limit is kept as the mark that the rest is missing.
        if self.sub.len() <= SUBNEGOTIATION {
            self.sub.push(b);
        }
    }

    fn option(&mut self, command: u8, option: u8, reply: &mut Vec<u8>) {
        let o = option as usize;
        match command {
            WILL if accepted_from_them(option) => {
                if !std::mem::replace(&mut self.theirs[o], true) {
                    reply.extend([IAC, DO, option]);
                }
            }
            WILL => self.refuse(DONT, option, reply),
            WONT => {
                if std::mem::replace(&mut self.theirs[o], false) {
                    reply.extend([IAC, DONT, option]);
                }
            }
            DO if accepted_from_us(option) => {
                if !std::mem::replace(&mut self.ours[o], true) {
                    reply.extend([IAC, WILL, option]);
                    if option == NAWS {
                        self.window(reply);
                    }
                }
            }
            DO => self.refuse(WONT, option, reply),
            DONT => {
                if std::mem::replace(&mut self.ours[o], false) {
                    reply.extend([IAC, WONT, option]);
                }
            }
            _ => {}
        }
    }

    fn refuse(&mut self, with: u8, option: u8, reply: &mut Vec<u8>) {
        let n = &mut self.refused[option as usize];
        if *n < REFUSALS {
            *n += 1;
            reply.extend([IAC, with, option]);
        }
    }

    fn subnegotiation(&mut self, reply: &mut Vec<u8>) {
        // `TERMINAL-TYPE SEND`, the only one a client has an answer for.
        if self.sub == [TTYPE, 1] && self.ours[TTYPE as usize] {
            reply.extend([IAC, SB, TTYPE, 0]);
            reply.extend(TERMINAL);
            reply.extend([IAC, SE]);
        }
        self.sub.clear();
    }

    fn window(&self, out: &mut Vec<u8>) {
        out.extend([IAC, SB, NAWS]);
        escape(&[self.size.0.to_be_bytes(), self.size.1.to_be_bytes()].concat(), out);
        out.extend([IAC, SE]);
    }

    /// The terminal's new size: what to send, nothing when the server did not ask for sizes.
    pub fn resize(&mut self, size: (u16, u16)) -> Vec<u8> {
        let mut out = Vec::new();
        if std::mem::replace(&mut self.size, size) != size && self.ours[NAWS as usize] {
            self.window(&mut out);
        }
        out
    }

    /// What is typed, as the server gets it: 255 doubled, and Enter as the carriage return with a NUL that RFC 854 asks
    /// for outside the binary mode. A server that never sent a Telnet command gets the bytes as they are: it is a raw
    /// port, where the NUL would reach the device.
    pub fn typed(&self, bytes: &[u8]) -> Vec<u8> {
        if !self.negotiated {
            return bytes.to_vec();
        }
        let mut out = Vec::with_capacity(bytes.len() + 2);
        for b in bytes {
            escape(&[*b], &mut out);
            if *b == b'\r' && !self.ours[BINARY as usize] {
                out.push(0);
            }
        }
        out
    }

    /// The BREAK of a serial line.
    pub fn brk() -> [u8; 2] {
        [IAC, BRK]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Telnet {
        Telnet::new((80, 24))
    }

    #[test]
    fn text_passes_and_the_protocol_s_bytes_do_not() {
        let mut c = t();
        let r = c.receive(b"Router>\r\nx\r\0y\xff\xffz\xff\xf9!");
        assert_eq!((r.output.as_slice(), r.reply.as_slice()), (b"Router>\r\nx\ry\xffz!".as_slice(), b"".as_slice()));
    }

    #[test]
    fn the_usual_start_of_a_switch_is_answered() {
        let mut c = t();
        let r = c.receive(&[IAC, WILL, ECHO, IAC, WILL, SGA, IAC, DO, TTYPE, IAC, DO, NAWS]);
        assert_eq!(r.reply, [&[IAC, DO, ECHO, IAC, DO, SGA, IAC, WILL, TTYPE, IAC, WILL, NAWS, IAC, SB, NAWS][..], &[0, 80, 0, 24, IAC, SE]].concat());
        assert!(c.server_echoes() && r.output.is_empty());
        assert_eq!(c.receive(&[IAC, SB, TTYPE, 1, IAC, SE]).reply, [&[IAC, SB, TTYPE, 0][..], b"XTERM", &[IAC, SE]].concat());
        assert_eq!(c.resize((80, 24)), b"", "the same size is not sent again");
        assert_eq!(c.resize((255, 50)), [IAC, SB, NAWS, 0, 255, 255, 0, 50, IAC, SE], "a 255 in a size is doubled");
    }

    #[test]
    fn a_command_may_be_split_over_reads() {
        let whole = [b'a', IAC, WILL, ECHO, b'b', IAC, SB, TTYPE, 1, IAC, SE, b'c', IAC, IAC];
        let mut one = t();
        let all = one.receive(&whole);
        let mut c = t();
        let mut r = Received::default();
        for b in whole {
            let x = c.receive(&[b]);
            r.output.extend(x.output);
            r.reply.extend(x.reply);
        }
        assert_eq!((r.output.as_slice(), &r.reply), (b"abc\xff".as_slice(), &all.reply));
        assert_eq!(all.output, r.output);
    }

    #[test]
    fn a_repeated_request_gets_one_answer_and_an_unknown_option_a_few() {
        let mut c = t();
        let echo: Vec<u8> = [IAC, WILL, ECHO].repeat(1000);
        assert_eq!(c.receive(&echo).reply, [IAC, DO, ECHO]);
        // LINEMODE, ENCRYPT, AUTHENTICATION, NEW-ENVIRON (which would tell the account's variables).
        for option in [34, 38, 37, 39] {
            let r = c.receive(&[IAC, DO, option].repeat(1000));
            assert_eq!(r.reply, [IAC, WONT, option].repeat(REFUSALS as usize));
        }
        assert_eq!(c.receive(&[IAC, WILL, 38]).reply, b"", "the count is one for both directions");
        // On and off without end: each change is answered with three bytes for three.
        let flips = [IAC, WONT, ECHO, IAC, WILL, ECHO].repeat(500);
        assert_eq!(c.receive(&flips).reply.len(), flips.len());
    }

    #[test]
    fn a_subnegotiation_without_end_keeps_little() {
        let mut c = t();
        c.receive(&[IAC, DO, TTYPE, IAC, SB, TTYPE, 1]);
        for _ in 0..100 {
            assert_eq!(c.receive(&[7u8; 4096]), Received::default());
        }
        assert!(c.sub.len() <= SUBNEGOTIATION + 1);
        // Too long: not the request it began as, and the text goes on after it.
        let r = c.receive(&[IAC, SE, b'o', b'k']);
        assert_eq!((r.reply.as_slice(), r.output.as_slice()), (b"".as_slice(), b"ok".as_slice()));
    }

    #[test]
    fn arbitrary_bytes_never_panic_and_never_grow() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut c = t();
        for _ in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            // Mostly protocol bytes.
            let b: Vec<u8> = seed.to_le_bytes().iter().map(|b| if b % 3 == 0 { 240 + b % 16 } else { b % 40 }).collect();
            let r = c.receive(&b);
            assert!(r.output.len() <= b.len() && r.reply.len() <= 16 * b.len());
        }
    }

    #[test]
    fn what_is_typed() {
        let mut c = t();
        assert_eq!(c.typed(b"show\r\xff"), b"show\r\xff", "a raw port gets the bytes as they are");
        c.receive(&[IAC, WILL, SGA]);
        assert_eq!(c.typed(b"show\r\xff"), b"show\r\0\xff\xff");
        c.receive(&[IAC, DO, BINARY]);
        assert_eq!(c.typed(b"a\r"), b"a\r");
    }
}
