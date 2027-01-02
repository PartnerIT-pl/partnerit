//! Telnet negotiation with a server that is not trusted (a network device, or whatever listens there).
//!
//! - However the server's bytes arrive, the terminal and the server get the same.
//! - The answers are whole Telnet commands, and their length is bounded by what the server sent.
//! - What is typed reaches the server as it was typed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use partnerit_console::telnet::Telnet;
use partnerit_fuzz::{chunks, Input};

const IAC: u8 = 255;
const SB: u8 = 250;
const SE: u8 = 240;

/// Reads `bytes` as a server does: the text, and whether every command in it is whole.
fn as_server(bytes: &[u8]) -> Option<Vec<u8>> {
    let (mut text, mut i) = (Vec::new(), 0);
    while i < bytes.len() {
        if bytes[i] != IAC {
            text.push(bytes[i]);
            i += 1;
            continue;
        }
        match *bytes.get(i + 1)? {
            IAC => {
                text.push(IAC);
                i += 2;
            }
            SB => {
                i += 2;
                while (*bytes.get(i)?, *bytes.get(i + 1)?) != (IAC, SE) {
                    i += if bytes[i] == IAC { 2 } else { 1 };
                }
                i += 2;
            }
            251..=254 => {
                bytes.get(i + 2)?;
                i += 3;
            }
            _ => return None,
        }
    }
    Some(text)
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let (seed, size, other) = (input.u16(), (input.u16(), input.u16()), (input.u16(), input.u16()));
    let typed = input.byte() as usize;
    let (typed, sent) = input.0.split_at(typed.min(input.0.len()));

    let mut whole = Telnet::new(size);
    let all = whole.receive(sent);
    let mut cut = Telnet::new(size);
    let (mut output, mut reply) = (Vec::new(), Vec::new());
    for chunk in chunks(sent, seed, 16) {
        let r = cut.receive(chunk);
        output.extend(r.output);
        reply.extend(r.reply);
    }
    assert_eq!((&output, &reply), (&all.output, &all.reply));
    assert_eq!((cut.negotiated, cut.server_echoes()), (whole.negotiated, whole.server_echoes()));

    assert!(output.len() <= sent.len() && reply.len() <= 6 * sent.len());
    assert_eq!(as_server(&reply), Some(Vec::new()), "an answer that is no whole command: {reply:?}");
    assert_eq!(as_server(&whole.resize(other)), Some(Vec::new()));

    let wire = whole.typed(typed);
    if whole.negotiated {
        let text = as_server(&wire).expect("a command in what was typed");
        // Enter is a carriage return with a NUL, unless this side sends BINARY.
        let plain = typed.iter().flat_map(|b| if *b == b'\r' { vec![b'\r', 0] } else { vec![*b] }).collect::<Vec<_>>();
        assert!(text == typed || text == plain);
    } else {
        assert_eq!(wire, typed);
    }
});
