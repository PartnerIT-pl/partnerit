//! The fake programs of the tests can be run the moment they are written, however many other threads start programs
//! (job-3frg, job-sji6). `tests/common/executable.rs` says why a plainly written script could not (ETXTBSY).
#![cfg(unix)]

#[path = "common/executable.rs"]
mod executable;

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[test]
fn a_script_written_while_other_threads_start_programs_runs_every_time() {
    let stop = Arc::new(AtomicBool::new(false));
    // The other tests of a crate: threads that fork at any moment.
    let forkers: Vec<_> = (0..3)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = Command::new("/bin/true").stdout(Stdio::null()).status();
                }
            })
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    for i in 0..300 {
        let path = dir.path().join(format!("script-{i}"));
        executable::write_executable(&path, "#!/bin/sh\nexit 0\n");
        match Command::new(&path).status() {
            Ok(status) if status.success() => {}
            Ok(status) => failures.push(format!("{i}: {status}")),
            Err(e) => failures.push(format!("{i}: {e}")),
        }
    }
    stop.store(true, Ordering::Relaxed);
    for f in forkers {
        f.join().unwrap();
    }
    assert!(failures.is_empty(), "{} of 300 scripts could not be run: {failures:?}", failures.len());
}

#[test]
fn a_script_that_is_written_again_replaces_the_old_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program");
    executable::write_executable(&path, "#!/bin/sh\necho one\n");
    assert_eq!(String::from_utf8(Command::new(&path).output().unwrap().stdout).unwrap(), "one\n");
    executable::write_executable(&path, "#!/bin/sh\necho two\n");
    assert_eq!(String::from_utf8(Command::new(&path).output().unwrap().stdout).unwrap(), "two\n");
}
