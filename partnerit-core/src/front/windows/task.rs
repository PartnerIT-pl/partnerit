//! The account's task that starts its core (spike 9.0g): the account registers it with its own rights, the front runs
//! it.
//!
//! The front runs as an unprivileged virtual account: it cannot take the token of the account's session or log the
//! account on. The account therefore registers an on-demand task of its own whose descriptor lets the front run it
//! ([`rules::register_task_script`]); the task runs only while the account is logged on, so its core starts in the
//! account's interactive session. While the account is signed out, running the task reports success and starts
//! nothing; the front then refuses the connection after [`rules::CORE_START_LIMIT`].

use crate::front::rules;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A program of `System32`, by its full path rather than the `PATH`.
fn system32(program: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(program)
}

/// Windows PowerShell 5.1, which every Windows has.
fn powershell() -> PathBuf {
    system32(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Runs a PowerShell script given on its standard input (no quoting of the script on a command line) and returns its
/// output, or its error output when it fails.
fn run_script(script: &str) -> io::Result<String> {
    use std::os::windows::process::CommandExt;
    // CREATE_NO_WINDOW: the core runs without a console window; the script must not open one.
    let mut child = Command::new(powershell())
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"])
        .creation_flags(0x0800_0000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(script.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() && !stdout.is_empty() {
        Ok(stdout)
    } else {
        Err(io::Error::other(format!("PowerShell: {} {}", stdout, String::from_utf8_lossy(&out.stderr).trim()).trim().to_string()))
    }
}

/// The account's task name: from the account's own name (`USERNAME`), as the front takes it from the server name.
pub fn own_task() -> io::Result<String> {
    let name = std::env::var("USERNAME").map_err(|_| io::Error::other("USERNAME is not set"))?;
    Ok(rules::task_name(&name))
}

/// Registers (again) the account's task that starts `exe` (`<exe> start`), letting only the front run it.
pub fn register(exe: &Path) -> io::Result<()> {
    let task = own_task()?;
    let out = run_script(&rules::register_task_script(&task, &exe.to_string_lossy(), &rules::front_sid()))?;
    if out.lines().last() == Some("registered") {
        Ok(())
    } else {
        Err(io::Error::other(out))
    }
}

/// Deletes the account's task; `Ok(true)` when there was one.
pub fn delete() -> io::Result<bool> {
    Ok(run_script(&rules::delete_task_script(&own_task()?))?.lines().last() == Some("deleted"))
}

/// The front's side: runs the task of `account` (`schtasks /run`, the call spike 9.0g measured). An error means the
/// account has no such task, or the front may not run it: the account's core is not set up for WSS.
pub fn run(account: &str) -> io::Result<()> {
    let out = Command::new(system32("schtasks.exe")).args(["/run", "/tn"]).arg(rules::task_name(account)).stdin(Stdio::null()).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("schtasks: {}", String::from_utf8_lossy(&out.stderr).trim())))
    }
}
