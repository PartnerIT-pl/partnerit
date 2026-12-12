//! The sizes of a recorded desktop scene through the view's encoder, as a trace of the link's measuring rig (the
//! format of spike 9.0c/9.10b: one message per update carrying its bytes at each level). Frames come on stdin as raw
//! RGBA, for example from `ffmpeg -i scene.mkv -f rawvideo -pix_fmt rgba -`:
//!
//! ```text
//! cargo run --release -p partnerit-picture --example trace -- <width> <height> <ms per frame> <source name> > trace.json
//! ```
//!
//! Each frame is painted whole (the encoder finds what changed); one encoder per level (JPEG quality 85, 75, 65, 55,
//! 45) keeps its own previous picture and cache. A frame that changed nothing is no update. The sizes are written
//! without one 16-byte header per update, which the rig adds back. Timing per level goes to stderr.

use partnerit_picture::Encoder;
use std::io::Read;
use std::time::{Duration, Instant};

const QUALITIES: [u8; 5] = [85, 75, 65, 55, 45];

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (w, h, step): (u16, u16, u64) = (a[0].parse().unwrap(), a[1].parse().unwrap(), a[2].parse().unwrap());
    let source = a.get(3).cloned().unwrap_or_else(|| "product".into());
    let mut encoders: Vec<Encoder> = QUALITIES.iter().map(|_| Encoder::new(w, h)).collect();
    let mut frame = vec![0u8; usize::from(w) * usize::from(h) * 4];
    let mut stdin = std::io::stdin().lock();
    let (mut initial, mut updates) = (None::<Vec<usize>>, Vec::<(u64, Vec<usize>)>::new());
    let mut spent = vec![Duration::ZERO; QUALITIES.len()];
    let (mut frames, mut slowest) = (0u64, Duration::ZERO);
    while stdin.read_exact(&mut frame).is_ok() {
        let mut sizes = Vec::with_capacity(QUALITIES.len());
        for (i, enc) in encoders.iter_mut().enumerate() {
            let t = Instant::now();
            enc.paint_frame(&frame);
            let e = enc.encode(QUALITIES[i]);
            let took = t.elapsed();
            spent[i] += took;
            if i == 2 {
                slowest = slowest.max(took);
            }
            sizes.push(e.bytes);
        }
        if initial.is_none() {
            initial = Some(sizes);
        } else if sizes.iter().any(|s| *s > 0) {
            updates.push((frames * step, sizes));
        }
        frames += 1;
    }
    let lv = |s: &[usize]| {
        let mut m: Vec<String> = QUALITIES.iter().zip(s).map(|(q, b)| format!("\"{q}\": {}", b.saturating_sub(16).max(1))).collect();
        m.push(format!("\"40\": {}", s[4].saturating_sub(16).max(1)));
        format!("{{{}}}", m.join(", "))
    };
    let rect = |s: &[usize]| format!("{{\"x\": 0, \"y\": 0, \"w\": {w}, \"h\": {h}, \"raw\": null, \"jpeg\": {}}}", lv(s));
    let init = initial.expect("no frames on stdin");
    let full: Vec<String> = QUALITIES.iter().zip(&init).map(|(q, b)| format!("\"{q}\": {b}")).chain([format!("\"40\": {}", init[4])]).collect();
    let ups: Vec<String> = updates.iter().map(|(t, s)| format!("{{\"t_ms\": {t}, \"rects\": [{}]}}", rect(s))).collect();
    println!(
        "{{\"source\": \"{source}\", \"desktop\": [{w}, {h}], \"initial\": {{\"t_ms\": 0, \"rects\": [{}]}}, \"full\": {{{}}}, \"updates\": [{}]}}",
        rect(&init),
        full.join(", "),
        ups.join(", ")
    );
    let total: Vec<usize> = (0..QUALITIES.len()).map(|i| updates.iter().map(|u| u.1[i]).sum()).collect();
    eprintln!(
        "{frames} frames, {} updates; bytes of the updates at 85..45: {total:?}; key {:?}; encode per frame at 65: mean {:?}, slowest {slowest:?}",
        updates.len(),
        init,
        spent[2] / frames.max(1) as u32
    );
}
