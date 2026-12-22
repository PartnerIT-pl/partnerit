//! Helpers of the integration tests. All identifiers and names are fake.
#![allow(dead_code)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use partnerit_kb::{collectors, Catalog, CollectorRun, HostInfo, Kb, Platform, SystemInfo};
use time::OffsetDateTime;

pub const HOST_A: &str = "11111111-1111-4111-8111-111111111111";
pub const HOST_B: &str = "22222222-2222-4222-8222-222222222222";
pub const SYSTEM: &str = "33333333-3333-4333-8333-333333333333";
pub const SYSTEM_2: &str = "44444444-4444-4444-8444-444444444444";

/// A clock the test moves.
#[derive(Clone)]
pub struct TestClock(pub Arc<Mutex<OffsetDateTime>>);

impl TestClock {
    pub fn at(rfc3339: &str) -> TestClock {
        TestClock(Arc::new(Mutex::new(t(rfc3339))))
    }

    pub fn set(&self, rfc3339: &str) {
        *self.0.lock().unwrap() = t(rfc3339);
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` (the crate's `time` has no parsing feature, and tests do not add one).
pub fn t(rfc3339: &str) -> OffsetDateTime {
    let n = |r: std::ops::Range<usize>| rfc3339[r].parse::<u32>().unwrap();
    let date = time::Date::from_calendar_date(n(0..4) as i32, time::Month::try_from(n(5..7) as u8).unwrap(), n(8..10) as u8).unwrap();
    date.with_hms(n(11..13) as u8, n(14..16) as u8, n(17..19) as u8).unwrap().assume_utc()
}

pub fn open(dir: &Path, clock: &TestClock) -> Kb {
    let c = clock.0.clone();
    Kb::open_with_clock(dir, Arc::new(move || *c.lock().unwrap())).unwrap()
}

pub fn fixture(dir: &str, collector: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(dir).join(format!("{collector}.out"))).unwrap()
}

pub fn run(collector: &str, output: &str) -> CollectorRun {
    CollectorRun { collector: collector.to_string(), output: output.to_string(), exit_code: Some(0) }
}

/// Records every fixture of `dir` for `host`.
pub fn record_dir(kb: &Kb, host: &str, dir: &str, platform: Platform, at: &str) {
    for c in collectors().iter().filter(|c| c.platform == platform) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(dir).join(format!("{}.out", c.id));
        if let Ok(out) = std::fs::read_to_string(path) {
            kb.record_run(host, &run(c.id, &out), Some(t(at))).unwrap();
        }
    }
}

pub fn catalog() -> Catalog {
    Catalog {
        systems: vec![SystemInfo { id: SYSTEM.into(), name: "Example shop".into(), role: Some("Web shop of the example company".into()), areas: vec!["web".into()] }],
        hosts: vec![
            HostInfo { id: HOST_A.into(), name: Some("web-example-1".into()), systems: vec![SYSTEM.into()], ..Default::default() },
            HostInfo { id: HOST_B.into(), name: Some("db-example-1".into()), systems: vec![SYSTEM.into()], ..Default::default() },
        ],
    }
}

/// A token-shaped value that the secret detector reports, assembled at run time so the repository holds no
/// secret-shaped literal.
pub fn fake_token() -> String {
    let mut s = String::from("gh");
    s.push_str("p_");
    for i in 0..36u8 {
        s.push(char::from(if i % 3 == 0 { b'A' + i % 26 } else if i % 3 == 1 { b'a' + (i * 7) % 26 } else { b'0' + i % 10 }));
    }
    s
}
