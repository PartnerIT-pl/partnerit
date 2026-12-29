//! Inputs built to make a careless matcher slow: long runs of one character, deep quotes, a megabyte of base64,
//! and every rule trigger repeated many times. The time must stay linear: each input is timed at N and 2N bytes, and
//! 2N may take at most about 2.5 times what N takes, for the whole-text scan and for the stream redactor.

#[path = "common/sample.rs"]
mod sample;

use std::time::Duration;

use partnerit_secrets::{scan_bytes, RedactionContext, StreamRedactor};

fn repeat_to(unit: &str, n: usize) -> Vec<u8> {
    unit.as_bytes().iter().copied().cycle().take(n).collect()
}

fn inputs(n: usize) -> Vec<(&'static str, Vec<u8>)> {
    let b64: Vec<u8> = (0..n).map(|i| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(i * 7 + i / 3) % 64]).collect();
    let mut b64_lines = b64.clone();
    for i in (64..n).step_by(65) {
        b64_lines[i] = b'\n';
    }
    vec![
        ("one character", vec![b'a'; n]),
        ("spaces", vec![b' '; n]),
        ("newlines", vec![b'\n'; n]),
        ("double quotes", vec![b'"'; n]),
        ("nested quotes", repeat_to("\"'", n)),
        ("base64 one line", b64),
        ("base64 lines", b64_lines),
        ("pem begin", repeat_to("-----BEGIN ", n)),
        ("pem header", repeat_to("-----BEGIN RSA PRIVATE KEY-----\n", n)),
        ("pem without end", [b"-----BEGIN PRIVATE KEY-----\n".to_vec(), repeat_to("QUJD\n", n)].concat()),
        ("pem headers in headers", repeat_to("X: -----BEGIN PRIVATE KEY-----\n", n)),
        ("netrc entries as logins", [b"default".to_vec(), repeat_to(" login default", n)].concat()),
        ("quotes and line ends behind backslashes", repeat_to("\\\"\\\n", n)),
        ("markers in one value", [b"?password=a".to_vec(), repeat_to("[REDACTED:a:1]", n), b"b".to_vec()].concat()),
        ("markers of passwords", repeat_to("[REDACTED:password:1],", n)),
        ("names of names", repeat_to("name:", n)),
        ("names in tags", repeat_to("name=\"password\">", n)),
        ("pem header with dashes", [b"-----BEGIN PRIVATE KEY-----\nX: ".to_vec(), repeat_to("----a", n)].concat()),
        ("names and values", repeat_to("name=password value=", n)),
        ("open secret objects", repeat_to("{\"kind\": \"Secret\",\n", n)),
        ("dashes", vec![b'-'; n]),
        ("password assignments one line", repeat_to("password=", n)),
        ("password assignments lines", repeat_to("password=x9Q7\n", n)),
        ("typed assignments", repeat_to("password: &str = \"x9Q7\" ", n)),
        ("typed assignment open", [b"password: a = \"".to_vec(), repeat_to("password='x9Q7' ", n)].concat()),
        ("type names", [b"password: ".to_vec(), repeat_to("a::", n)].concat()),
        ("type alternatives", [b"password: a".to_vec(), repeat_to("|a", n)].concat()),
        ("type references", [b"password: ".to_vec(), repeat_to("& ", n)].concat()),
        ("type brackets", repeat_to("password: a<", n)),
        ("type slices", [b"password: ".to_vec(), repeat_to("[a]", n)].concat()),
        ("array brackets", repeat_to("password[a", n)),
        ("raw strings", repeat_to("password=r#\"x9Q7\"# ", n)),
        ("raw string starts", repeat_to("password=r#\"", n)),
        ("raw string hashes", [b"password=r".to_vec(), vec![b'#'; n]].concat()),
        ("raw string open", repeat_to("password=r#\"a password='x9Q7' ", n)),
        ("backtick strings", repeat_to("password=`", n)),
        ("backtick commands", repeat_to("password=`a b", n)),
        ("backtick command open", [b"password=`".to_vec(), repeat_to("a password=b ", n)].concat()),
        ("declared names", repeat_to("let a: ", n)),
        ("declared type paths", [b"let a: ".to_vec(), repeat_to("a::", n)].concat()),
        ("interpolations", [b"password=`".to_vec(), repeat_to("${", n), b"`".to_vec()].concat()),
        ("byte conversions", repeat_to("password=[]byte(", n)),
        ("keyword then spaces", [b"token".to_vec(), vec![b' '; n]].concat()),
        ("brackets behind equals signs", [b"password=".to_vec(), repeat_to("(=", n)].concat()),
        ("closing brackets behind equals signs", [b"password=".to_vec(), repeat_to(")=", n)].concat()),
        ("placeholders behind each other", [b"password=".to_vec(), repeat_to("<a>/", n)].concat()),
        ("tags around masks", [b"password=".to_vec(), repeat_to("<a>***", n)].concat()),
        ("character classes open", [b"password=[^".to_vec(), repeat_to("[:", n)].concat()),
        ("sums", [b"token=a.a".to_vec(), repeat_to("+a", n)].concat()),
        ("calls in calls", [b"token=a".to_vec(), repeat_to("(a", n)].concat()),
        ("doubled quotes", repeat_to("password='x9''", n)),
        ("doubled quotes open", [b"password='".to_vec(), repeat_to("''", n)].concat()),
        ("substitutions", repeat_to("s/password=.*/password=x9Q7/ ", n)),
        ("substitution starts", repeat_to("password= s/", n)),
        ("substitution starts, other delimiters", repeat_to("password= s/ s| s# s, s@ ", n)),
        ("substitution without an end", [b"s/(password=).*/\\1".to_vec(), repeat_to("a ", n)].concat()),
        ("substitution of many groups", [b"s/(password=).*/\\1".to_vec(), repeat_to("(password=)\\1 s|", n)].concat()),
        ("patterns behind patterns", [b"password=".to_vec(), repeat_to(".*/password=", n)].concat()),
        ("patterns and references", [b"password=".to_vec(), repeat_to(".*/\\1", n)].concat()),
        ("expressions", [b"password=".to_vec(), repeat_to("${a}/", n)].concat()),
        ("expressions open", [b"password=".to_vec(), repeat_to("${a", n)].concat()),
        ("expressions in expressions", [b"password=".to_vec(), repeat_to("$(", n)].concat()),
        ("expressions cut at a space", repeat_to("password={{ ", n)),
        ("expressions and names", [b"password=${a}".to_vec(), repeat_to("-a$b", n)].concat()),
        ("words of context", repeat_to("a-", n)),
        ("directories in front", [repeat_to("a/", n), b"password=x9Q7".to_vec()].concat()),
        ("kubernetes nested quotes", [b"{\"kind\":\"Secret\",\"data\":{\"a\":{".to_vec(), repeat_to("'", n)].concat()),
        ("machine", repeat_to("machine ", n)),
        ("netrc chain", [b"machine h".to_vec(), repeat_to(" login u", n)].concat()),
        ("unattend", repeat_to("<Password>", n)),
        ("unattend open", [b"<Password> <Value>".to_vec(), vec![b'x'; n]].concat()),
        ("jwt start", repeat_to("eyJ", n)),
        ("jwt dots", repeat_to("eyJhbGciOi.", n)),
        ("url", repeat_to("https://", n)),
        ("url user", repeat_to("a://b:", n)),
        ("shadow", repeat_to("root:$6$", n)),
        ("pgpass", repeat_to("h:1:d:u:", n)),
        ("aws", repeat_to("AKIAAAAAAAAAAAAAAAAA ", n)),
        ("bearer", repeat_to("Bearer ", n)),
        ("sk dashes", repeat_to("sk-", n)),
        ("ppk", repeat_to("Private-Lines: 1\n", n)),
        ("kubernetes keys", repeat_to("apiVersion: v1\ndata:\n  k: v\nkind: Secret\n", n)),
        ("kubernetes nested", repeat_to("  - data:\n", n)),
        ("kubernetes two levels", repeat_to("kind: Secret\na:\n  kind: Secret\n", n)),
        ("kubernetes objects in objects on one line", [b"{\"kind\":\"Secret\",".to_vec(), repeat_to("\"data\":{\"a\":", n)].concat()),
        ("kubernetes keys on one line", [b"{\"kind\":\"Secret\",".to_vec(), repeat_to("\"data\":{\"a\"", n)].concat()),
        ("connection string", repeat_to(";pwd=", n)),
        ("net use", repeat_to("net use /user:", n)),
        ("mysql", repeat_to("mysql -p", n)),
        ("curl", repeat_to("curl -u a:", n)),
        ("cisco typed", repeat_to("password 7 ", n)),
        ("cisco typed hex", [b"password 7 ".to_vec(), vec![b'0'; n]].concat()),
        ("cisco typed crypt", repeat_to("secret 5 $1$", n)),
        ("cisco type 6", [b"password 6 ".to_vec(), vec![b'a'; n]].concat()),
        ("cisco enable", repeat_to("#enable secret x ", n)),
        ("cisco username", [b"username a".to_vec(), repeat_to(" role b", n)].concat()),
        ("cisco username repeated", repeat_to("#username a password ", n)),
        // These two end in a match that spans the whole line at every size. Cut at an arbitrary byte, only some sizes
        // would match, and the one-time step to the slower engine that finds the groups would look like growth.
        ("cisco server key", [b"tacacs-server ".to_vec(), repeat_to("key - ", n), b" key x9Q7".to_vec()].concat()),
        ("cisco server host", [b"radius-server ".to_vec(), repeat_to("key x ", n)].concat()),
        ("snmp community", repeat_to("snmp-server community ", n)),
        ("snmp host", repeat_to("snmp-server host a version 2c ", n)),
        ("snmp host open", [b"snmp-server host ".to_vec(), repeat_to("version ", n)].concat()),
        ("juniper", repeat_to("$9$abcdefgh", n)),
        ("juniper hash", repeat_to("encrypted-password \"", n)),
        ("sql create user", repeat_to("create user ", n)),
        ("sql identified", [b"grant ".to_vec(), repeat_to("to a identified by - ", n), b" to a identified by x9Q7;".to_vec()].concat()),
        ("sql identified quotes", repeat_to("grant identified by '", n)),
        ("sql identified matches", repeat_to("alter user a identified by 'x9Q7' ", n)),
        ("sql string open", [b"create user a identified by '".to_vec(), repeat_to("''", n)].concat()),
        ("sql comma", repeat_to(", a identified by ", n)),
        ("sql role", repeat_to("alter role password ", n)),
        ("sql role matches", repeat_to("alter role a password 'x9Q7' ", n)),
        ("sql set password", repeat_to("set password for ", n)),
        ("sql set password open", [b"set password for ".to_vec(), repeat_to("a ", n)].concat()),
        ("redis", repeat_to("requirepass ", n)),
        ("redis quotes", repeat_to("\"requirepass x", n)),
        ("redis config set", repeat_to("config set requirepass \"", n)),
        ("secure string", repeat_to("convertto-securestring '", n)),
        ("secure string piped", [vec![b'\''; n], b" | convertto-securestring".to_vec()].concat()),
        ("secure string flags", repeat_to("convertto-securestring -force -asplaintext ", n)),
        ("piped passwords", repeat_to("echo x9Q7 | sudo -S id; ", n)),
        ("echoes", repeat_to("echo ", n)),
        ("echoes in quotes", repeat_to("echo \"", n)),
        ("echoes before a pipe", [repeat_to("echo a ", n), b"| sudo -S id".to_vec()].concat()),
        ("printf conversions", [b"printf '".to_vec(), repeat_to("%s", n), b"' x9Q7 | sudo -S id".to_vec()].concat()),
        ("pipes and quotes", repeat_to("|\"'\"", n)),
        ("substitutions", repeat_to("echo $(", n)),
        ("here-strings", repeat_to("sudo -S id <<< x9Q7 ", n)),
        ("assignments before here-strings", repeat_to(&format!("{}<<<x9Q7 ", "a= ".repeat(600)), n)),
        ("sudo before here-strings", repeat_to(&format!("{}<<<x9Q7 ", "sudo ".repeat(400)), n)),
        ("options before a long word", [repeat_to("redis-cli -a ", 2048), vec![b'a'; n]].concat()),
        ("here-documents", repeat_to("chpasswd <<E\na:x9Q7\nE\n", n)),
        ("here-documents open", repeat_to("chpasswd <<E\n", n)),
        ("here-documents on one line", repeat_to("chpasswd <<E ", n)),
        ("continued lines", repeat_to("echo x9Q7 | \\\n", n)),
        ("continued commands", repeat_to("echo x9Q7 | \\\nsudo -S id\n", n)),
        ("program names", repeat_to("redis-cli ", n)),
        ("program names in quotes", repeat_to("redis-cli \"", n)),
        ("program options", repeat_to("redis-cli -a x9Q7 ", n)),
        ("net use shares", repeat_to("net use \\\\s\\a ", n)),
        ("expect", repeat_to("assword send \"", n)),
        ("cmdkey", repeat_to("cmdkey /pass:", n)),
        ("cmdkey open", [b"cmdkey ".to_vec(), repeat_to("/p", n)].concat()),
        ("escape starts", repeat_to("\\u", n)),
        ("escapes", repeat_to("\\u0026", n)),
        ("escaped surrogates", repeat_to("\\ud83d", n)),
        ("escaped backslashes", [b"\"".to_vec(), vec![b'\\'; n]].concat()),
        ("escaped quotes", [b"\"".to_vec(), repeat_to("\\\"", n)].concat()),
        ("escaped hits", repeat_to("\"password: x9Q7\\n\" ", n)),
        ("ampersands", [b"&lt;".to_vec(), vec![b'&'; n]].concat()),
        ("entity starts", [b"&lt;".to_vec(), repeat_to("&#x", n)].concat()),
        ("entities", repeat_to("&amp;", n)),
        ("base64 pipes", repeat_to("UFdEPXg5UTc= | base64 -d ", n)),
        ("base64 options", [b"base64 -d".to_vec(), repeat_to(" -w 0", n)].concat()),
        ("base64 commands", repeat_to("base64 -", n)),
        ("base64 here-strings", repeat_to("base64 -d <<<", n)),
        ("base64 argument open", [b"-enc ".to_vec(), vec![b'A'; n]].concat()),
        ("base64 options in base64", repeat_to("-ec=", n)),
        ("base64 encoded commands", repeat_to("pwsh -e UABXAEQAPQB4ADkAUQA3AA== ", n)),
        ("base64 calls", repeat_to("FromBase64String('UFdEPXg5UTc=')", n)),
        ("base64 calls in one string", [b"FromBase64String('".to_vec(), repeat_to("FromBase64String", n)].concat()),
        ("base64 fields", repeat_to("tls.key:UFdEPXg5UTc=,", n)),
        ("zeros", vec![0; n]),
        ("utf-16", repeat_to("a\x00", n)),
        ("utf-16 starts", repeat_to("a\x00b\x00c\x00x", n)),
        ("utf-16 stretches", repeat_to("a\x00b\x00c\x00d\x00\r\n", n)),
        ("utf-16 foreign", repeat_to(&format!("a\x00b\x00c\x00d\x00{}", "\u{5}\u{1}".repeat(40)), n)),
        ("utf-16 hits", repeat_to("p\x00w\x00d\x00=\x00x\x009\x00Q\x007\x00;\x00", n)),
        ("utf-16 escapes", repeat_to("\\\x00u\x000\x000\x002\x006\x00", n)),
    ]
}

// How the time is measured (job-5d5.6). The first version compared the best of three wall-clock runs of N and of 2N
// bytes, with 5 ms of absolute slack. Under machine load (parallel builds, the three tests of this file on parallel
// threads) a preempted run made 2N look slow, and the slack hid every input that takes under about 3 ms. Now:
// - the time is the CPU time of the measuring thread, so time spent preempted does not count;
// - each measurement repeats the work until it takes at least `FLOOR`, so the timer's resolution and the fixed costs
//   do not decide the ratio, and no absolute slack is needed;
// - N and 2N are measured in alternation, `ROUNDS` times, and the minimum of each is kept, so a slow phase of the
//   machine (cache contention, frequency) hits both sizes alike;
// - a failed comparison is measured again, at most `ATTEMPTS` times in all. Noise does not repeat, a quadratic cost
//   does: twice the input takes four times as long on every attempt, which no retry brings under `RATIO`
//   (`a_quadratic_routine_fails_the_check` shows it).

/// Twice the input may take at most this many times as long.
const RATIO: f64 = 2.5;
/// The least CPU time of one measurement of the smaller input.
const FLOOR: Duration = Duration::from_millis(5);
/// The most repetitions of the work in one measurement.
const MAX_REPS: u32 = 1000;
const ROUNDS: usize = 3;
const ATTEMPTS: usize = 3;

/// The CPU time this thread has used.
#[cfg(unix)]
fn cpu_now() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec; the call only writes to it.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_THREAD_CPUTIME_ID)");
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// Without a thread CPU clock: wall-clock time (the alternation, the floor and the retries still apply).
#[cfg(not(unix))]
fn cpu_now() -> Duration {
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed()
}

fn cpu_time(reps: u32, f: &mut dyn FnMut()) -> Duration {
    let t = cpu_now();
    for _ in 0..reps {
        f();
    }
    cpu_now() - t
}

/// Whether `large` (twice the input of `small`) stays within [`RATIO`] times the CPU time of `small`; on success the
/// two times, else the last measurement.
fn linear(small: &mut dyn FnMut(), large: &mut dyn FnMut()) -> Result<(Duration, Duration), String> {
    let probe = cpu_time(1, small);
    let reps = if probe >= FLOOR { 1 } else { (FLOOR.as_nanos() / probe.as_nanos().max(1)).min(u128::from(MAX_REPS)) as u32 + 1 };
    let mut last = String::new();
    for attempt in 1..=ATTEMPTS {
        let (mut t1, mut t2) = (Duration::MAX, Duration::MAX);
        for _ in 0..ROUNDS {
            t1 = t1.min(cpu_time(reps, small));
            t2 = t2.min(cpu_time(reps, large));
        }
        if t2.as_secs_f64() <= t1.as_secs_f64() * RATIO {
            return Ok((t1, t2));
        }
        last = format!("attempt {attempt}: {t1:?} and {t2:?} for {reps} repetitions ({:.2} times)", t2.as_secs_f64() / t1.as_secs_f64());
    }
    Err(last)
}

fn scan(text: &[u8]) -> impl FnMut() + '_ {
    move || {
        std::hint::black_box(scan_bytes(text));
    }
}

/// Redacts `text` as a stream in chunks of 4 KiB; `held` keeps the most the redactor held.
fn stream<'a>(text: &'a [u8], held: &'a mut usize) -> impl FnMut() + 'a {
    move || {
        let mut s = StreamRedactor::new(RedactionContext::new());
        let mut out = 0usize;
        for chunk in text.chunks(4096) {
            out += s.push(chunk).bytes.len();
            *held = (*held).max(s.held());
        }
        out += s.finish().bytes.len();
        assert_eq!(out > 0, !text.is_empty());
    }
}

/// Input size for the scaling check. Small enough for a debug build; the check is the ratio between N and 2N, not
/// an absolute bound, so it catches a quadratic rule or stream path in any build.
const N: usize = 64 * 1024;

/// Input size for the stream's scaling check. Above [`partnerit_secrets::MAX_HOLD`], so that both sizes run in the same
/// regime: below it a line without `\n` is held whole and redacted once by `finish`, above it the forced cuts start,
/// which is a one-time step in cost rather than growth (measured: 64, 128, 256, 512 KiB of `eyJ` took 11, 33, 67,
/// 146 ms in a debug build).
const N_STREAM: usize = 2 * partnerit_secrets::MAX_HOLD;

/// No text makes the scan go deeper into the stack with its length: every input on the stack of a worker thread of the core
/// (a stack that overflows ends the process, and this test run with it).
#[test]
fn no_input_overflows_the_stack() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| inputs(1 << 18).iter().for_each(|(_, text)| scan(text)()))
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn pathological_inputs_stay_linear() {
    let small = inputs(N);
    let large = inputs(2 * N);
    for ((name, s), (_, l)) in small.iter().zip(large.iter()) {
        match linear(&mut scan(s), &mut scan(l)) {
            Ok((t1, t2)) => eprintln!("scan   {name:32} {N:>7} B {t1:>10.2?}  {:>7} B {t2:>10.2?}", 2 * N),
            Err(e) => panic!("scan {name}: {N} and {} bytes, more than {RATIO} times: {e}", 2 * N),
        }
    }
}

/// The words in front of a here-string are read once each, however many assignments or wrappers they are. The window that is read
/// is bounded, so the growth with the text above does not show it: compared with plain words of the same length.
#[test]
fn assignments_cost_what_words_cost() {
    let line = |word: &str| repeat_to(&format!("{}<<<x9Q7 ", word.repeat(2000 / word.len())), N);
    let words = line("bash ");
    for word in ["a= ", "sudo ", "docker "] {
        let text = line(word);
        let mut last = String::new();
        // Measured in turn and more than once, as in `linear`: a computer that gets busy between two measurements slows one of them.
        let passes = (0..ATTEMPTS).any(|_| {
            let (mut plain, mut took) = (Duration::MAX, Duration::MAX);
            for _ in 0..ROUNDS {
                plain = plain.min(cpu_time(1, &mut scan(&words)));
                took = took.min(cpu_time(1, &mut scan(&text)));
            }
            last = format!("{took:?}, plain words {plain:?} ({:.2} times)", took.as_secs_f64() / plain.as_secs_f64());
            eprintln!("{word:?}: {last}");
            took <= plain * 5
        });
        assert!(passes, "{word:?}: {last}");
    }
}

/// Every rule of the Kingfisher catalog against itself: its sample over and over, the first half of it (the start of a
/// match that never ends) and its keyword, each on one line and at two sizes. One measurement is enough to pass. A rule that
/// looks slow is measured as above, with larger inputs: between 16 and 32 KiB the groups of a match that spans the whole
/// text are no longer found by the backtracking engine but by a slower one, a step of about six times that happens once
/// (measured in a release build: 0.5, 3.2, 6.0, 12, 24, 48 ms for 16 to 512 KiB of an unfinished Facebook token).
#[test]
fn catalog_rules_stay_linear() {
    const N: usize = 16 * 1024;
    let running: std::collections::HashSet<&str> = partnerit_secrets::Rule::catalog().map(|r| r.id()).collect();
    let definitions: Vec<_> =
        sample::definitions().into_iter().filter(|d| running.contains(format!("text.secret.catalog.{}", d.id.replace('/', ".")).as_str())).collect();
    assert!(definitions.len() > 400);
    std::thread::scope(|s| {
        for part in definitions.chunks(definitions.len().div_ceil(4)) {
            s.spawn(move || {
                for d in part {
                    let Some(text) = sample::text(d).map(|t| t.replace('\n', " ")) else { continue };
                    let half = text.char_indices().nth(text.chars().count() / 2).map_or("", |(i, _)| &text[..i]);
                    let opened = format!("{} ", d.keyword);
                    for (name, unit) in [("sample", text.as_str()), ("half", half), ("keyword", opened.as_str())] {
                        let (small, large) = (repeat_to(unit, N), repeat_to(unit, 2 * N));
                        scan(&small)();
                        let (t1, t2) = (cpu_time(1, &mut scan(&small)), cpu_time(1, &mut scan(&large)));
                        if t2.as_secs_f64() > t1.as_secs_f64() * RATIO {
                            let (small, large) = (repeat_to(unit, 4 * N), repeat_to(unit, 8 * N));
                            linear(&mut scan(&small), &mut scan(&large)).unwrap_or_else(|e| panic!("{} {name}: {e}", d.id));
                        }
                    }
                }
            });
        }
    });
}

#[test]
fn pathological_inputs_stream_linear_in_bounded_memory() {
    let small = inputs(N_STREAM);
    let large = inputs(2 * N_STREAM);
    for ((name, s), (_, l)) in small.iter().zip(large.iter()) {
        let (mut h1, mut h2) = (0, 0);
        let r = linear(&mut stream(s, &mut h1), &mut stream(l, &mut h2));
        assert!(h1.max(h2) <= partnerit_secrets::MAX_HOLD + 4096, "{name}: held {}", h1.max(h2));
        match r {
            Ok((t1, t2)) => eprintln!("stream {name:32} {N_STREAM:>7} B {t1:>10.2?}  {:>7} B {t2:>10.2?}  held {}", 2 * N_STREAM, h1.max(h2)),
            Err(e) => panic!("stream {name}: {N_STREAM} and {} bytes, more than {RATIO} times: {e}", 2 * N_STREAM),
        }
    }
}

/// The size bound of the stream holds on inputs larger than [`partnerit_secrets::MAX_HOLD`] several times over.
#[test]
fn pathological_inputs_stream_hold_stays_bounded_on_large_inputs() {
    for (name, text) in inputs(512 * 1024) {
        let mut held = 0;
        stream(&text, &mut held)();
        assert!(held <= partnerit_secrets::MAX_HOLD + 4096, "{name}: held {held}");
    }
}

/// The check still bites: a routine with a quadratic cost (the scan repeated over every prefix in steps of 2 KiB, so
/// twice the input is twice the scans of twice the length) fails it on every attempt.
#[test]
fn a_quadratic_routine_fails_the_check() {
    let quadratic = |text: &[u8]| {
        let text = text.to_vec();
        move || {
            for end in (2048..=text.len()).step_by(2048) {
                std::hint::black_box(scan_bytes(&text[..end]));
            }
        }
    };
    let (s, l) = (vec![b'a'; N], vec![b'a'; 2 * N]);
    let r = linear(&mut quadratic(&s), &mut quadratic(&l));
    assert!(r.is_err(), "a quadratic routine passed the check: {r:?}");
    eprintln!("quadratic: {}", r.unwrap_err());
    // And the same scan once per input passes it.
    linear(&mut scan(&s), &mut scan(&l)).expect("one scan is linear");
}
