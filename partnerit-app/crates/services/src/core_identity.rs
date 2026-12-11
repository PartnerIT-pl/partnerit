//! Who a core is: its instance id, the computer it runs on and the account it runs under. The same three values name
//! the core in the link's welcome and in `data.context.core` of every audit record it writes.

pub use partnerit_audit::CoreContext;
use std::io;
use std::path::Path;

/// The file in the data directory that keeps the instance id.
const INSTANCE_FILE: &str = "instance";

/// The core's instance id, made once per data directory (`core-` and 32 hex digits from the system's random source)
/// and kept in `<data directory>/instance`, so the core keeps its name across restarts.
pub fn instance_id(data_dir: &Path) -> io::Result<String> {
    let path = data_dir.join(INSTANCE_FILE);
    match std::fs::read_to_string(&path) {
        Ok(s) if valid(s.trim()) => return Ok(s.trim().to_string()),
        Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} does not hold an instance id", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    let id = format!("core-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    crate::services::create_private_dir(data_dir)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    match opts.open(&path) {
        Ok(mut f) => {
            std::io::Write::write_all(&mut f, format!("{id}\n").as_bytes())?;
            Ok(id)
        }
        // Another start made it first: its id is the one.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => instance_id(data_dir),
        Err(e) => Err(e),
    }
}

fn valid(id: &str) -> bool {
    id.len() == 37 && id.starts_with("core-") && id[5..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// The name of this computer.
pub fn host_name() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is valid for its length; gethostname writes at most that many bytes.
        if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            let name = String::from_utf8_lossy(&buf[..end]).into_owned();
            if !name.is_empty() {
                return name;
            }
        }
        "localhost".into()
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMPUTERNAME").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "localhost".into())
    }
}

/// The name of the account this process runs under: from the system's account database on Unix (a variable can be set
/// to anything), `USERNAME` on Windows.
pub fn account_name() -> String {
    #[cfg(unix)]
    {
        // SAFETY: getpwuid_r writes into the buffers given; the result points into `buf`, read before it is dropped.
        unsafe {
            let mut pw: libc::passwd = std::mem::zeroed();
            let mut out: *mut libc::passwd = std::ptr::null_mut();
            let mut buf = vec![0 as libc::c_char; 4096];
            if libc::getpwuid_r(libc::geteuid(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) == 0 && !out.is_null() && !pw.pw_name.is_null() {
                let name = std::ffi::CStr::from_ptr(pw.pw_name).to_string_lossy().into_owned();
                if !name.is_empty() {
                    return name;
                }
            }
        }
        std::env::var("USER").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| format!("uid-{}", unsafe { libc::geteuid() }))
    }
    #[cfg(not(unix))]
    {
        std::env::var("USERNAME").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "user".into())
    }
}

/// The core of `data_dir` as the audit records name it.
pub fn core_context(data_dir: &Path) -> io::Result<CoreContext> {
    Ok(CoreContext { instance: instance_id(data_dir)?, host: host_name(), account: account_name() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_instance_id_is_made_once_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let first = instance_id(&data).unwrap();
        assert!(valid(&first), "{first}");
        assert_eq!(instance_id(&data).unwrap(), first);
        std::fs::write(data.join(INSTANCE_FILE), "not an id\n").unwrap();
        assert!(instance_id(&data).is_err(), "a damaged file is an error, not a new name");
        let c = core_context(&tempfile::tempdir().unwrap().path().join("d")).unwrap();
        assert!(!c.host.is_empty() && !c.account.is_empty());
    }
}
