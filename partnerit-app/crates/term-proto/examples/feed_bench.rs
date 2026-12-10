//! Throughput of feeding terminal output into the screen model.
//!
//! `cargo run --release -p partnerit-term-proto --example feed_bench` feeds about 20 MB of mixed output (plain lines,
//! coloured `ls`-like lines, Unicode, lines longer than the terminal, and about one line in ten with tabs: TSV
//! fields and Makefile recipes) in 4 KiB chunks, as the attach stream delivers it, and then 20 MB of TSV only (the
//! worst case for tab handling). It prints MB/s, the best of three runs.

use partnerit_term_proto::{ScreenModel, ScreenOptions};
use std::time::Instant;

const TARGET: usize = 20 * 1024 * 1024;

fn mixed() -> Vec<u8> {
    let mut out = Vec::with_capacity(TARGET + 4096);
    let mut i: u64 = 0;
    while out.len() < TARGET {
        let line = match i % 10 {
            0 => format!("{i}\tfield-{}\t{}\r\n", i * 7, i % 1000),
            1 => format!("\x1b[01;34mdirectory-{i}\x1b[0m  \x1b[01;32mscript-{i}.sh\x1b[0m  plain-file-{i}.txt\r\n"),
            2 => format!("zażółć gęślą jaźń 漢字 line {i} ąęłńóśźż\r\n"),
            3 => format!("{}\r\n", "long-line-".repeat(30)),
            4 => format!("\tcc -O2 -o build/obj-{i}.o src/file-{i}.c\r\n"),
            _ => format!("Lorem ipsum dolor sit amet, consectetur adipiscing elit, line number {i}\r\n"),
        };
        out.extend_from_slice(line.as_bytes());
        i += 1;
    }
    out
}

fn tsv() -> Vec<u8> {
    let mut out = Vec::with_capacity(TARGET + 4096);
    let mut i: u64 = 0;
    while out.len() < TARGET {
        out.extend_from_slice(format!("{i}\tname-{i}\t{}\t{}\tend\r\n", i * 3, i % 97).as_bytes());
        i += 1;
    }
    out
}

fn measure(name: &str, data: &[u8]) {
    let mut best = f64::MAX;
    let mut lines = 0;
    for _ in 0..3 {
        let mut m = ScreenModel::new(120, 40, ScreenOptions::default());
        m.repaint(b"");
        let t = Instant::now();
        for chunk in data.chunks(4096) {
            m.feed(chunk);
        }
        let secs = t.elapsed().as_secs_f64();
        lines = m.log_total();
        best = best.min(secs);
    }
    let mb = data.len() as f64 / (1024.0 * 1024.0);
    println!("{name}: {mb:.1} MB, {lines} lines, best {best:.3} s, {:.1} MB/s", mb / best);
}

fn main() {
    measure("mixed", &mixed());
    measure("tsv", &tsv());
}
