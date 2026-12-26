//! A listener whose process has ended, on Windows (job-ivvi): the socket lives on in a program that inherited it, and the
//! system's table still names the ended process. Measured on win11 (2026-12-27): Windows keeps that process known for as long
//! as its socket lives, although no program has a handle to it. So its number is not given to another process, its account can
//! still be read, and the listener counts as that account's.
#![cfg(windows)]

use std::os::windows::io::AsRawSocket;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Set for the process that listens and ends.
const LISTENER: &str = "PARTNERIT_TEST_ENDED_LISTENER";

extern "system" {
    fn SetHandleInformation(handle: usize, mask: u32, flags: u32) -> i32;
}

/// The process of the test below: listens, starts a program that inherits the socket, says both numbers and ends.
#[test]
fn listens_and_leaves_the_socket_to_a_child() {
    if std::env::var_os(LISTENER).is_none() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    const HANDLE_FLAG_INHERIT: u32 = 1;
    // SAFETY: a socket this process owns.
    assert_ne!(unsafe { SetHandleInformation(l.as_raw_socket() as usize, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }, 0);
    let heir = Command::new("ping").args(["-n", "60", "127.0.0.1"]).env_remove(LISTENER).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    println!("\nlistens {} {} {}", l.local_addr().unwrap().port(), heir.id(), std::process::id());
    use std::io::Write;
    std::io::stdout().flush().unwrap();
    std::process::exit(0);
}

#[test]
fn a_listener_whose_process_has_ended_is_still_its_account_s() {
    let out = std::env::temp_dir().join(format!("partnerit-ended-{}.txt", std::process::id()));
    // Into a file: the heir would keep a pipe open.
    let mut child = Command::new(std::env::current_exe().unwrap()).args(["--exact", "listens_and_leaves_the_socket_to_a_child", "--nocapture"]).env(LISTENER, "1").stdout(std::fs::File::create(&out).unwrap()).stderr(Stdio::null()).spawn().unwrap();
    child.wait().unwrap();
    drop(child); // its last handle
    let said = std::fs::read_to_string(&out).unwrap();
    let numbers: Vec<u32> = said.lines().find_map(|l| l.split_once("listens ")).unwrap_or_else(|| panic!("{said}")).1.split(' ').map(|n| n.trim().parse().unwrap()).collect();
    let (port, heir) = (numbers[0] as u16, numbers[1]);
    std::thread::sleep(Duration::from_secs(1));
    let known = partnerit_pipe::process_is_this_user(numbers[2]);
    let free = std::net::TcpListener::bind(("127.0.0.1", port)).is_ok();
    let (listens, taken) = (partnerit_local_owner::listens(port), partnerit_local_owner::taken(port));
    let connected = partnerit_local_owner::connect_blocking(port, Duration::from_secs(5)).map(drop);
    let _ = Command::new("taskkill").args(["/f", "/pid", &heir.to_string()]).output();
    let _ = std::fs::remove_file(&out);
    println!("port {port}: known={known:?} listens={listens} taken={taken:?} connected={connected:?}");
    assert!(!free, "the heir keeps the port");
    assert!(known.is_ok_and(|ours| ours), "the ended process is known while its socket lives");
    assert!(listens && taken.is_none(), "the listener is this account's");
    connected.unwrap();
}
