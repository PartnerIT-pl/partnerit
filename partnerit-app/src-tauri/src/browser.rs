//! Opens the authorization URL in the user's system browser. The URL goes to the program as one argument, never
//! through a shell, so a character in it cannot start another command.

use partnerit_auth::BrowserOpener;
use std::process::{Command, Stdio};

pub struct SystemBrowser;

/// The program and arguments that open `url` on a platform; `os` is a value of `std::env::consts::OS`.
pub fn open_command(os: &str, url: &str) -> (&'static str, Vec<String>) {
    match os {
        "windows" => ("rundll32", vec!["url.dll,FileProtocolHandler".to_string(), url.to_string()]),
        "macos" => ("open", vec![url.to_string()]),
        _ => ("xdg-open", vec![url.to_string()]),
    }
}

impl BrowserOpener for SystemBrowser {
    fn open(&self, url: &str) -> Result<(), String> {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err("only http and https addresses are opened".to_string());
        }
        let (program, args) = open_command(std::env::consts::OS, url);
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("{program}: {e}"))?;
        // The opener returns quickly; reap it so that it does not stay a zombie.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_url_is_a_single_argument_on_every_platform() {
        let url = "http://127.0.0.1:1/a?b=1&c=2";
        assert_eq!(open_command("linux", url), ("xdg-open", vec![url.to_string()]));
        assert_eq!(open_command("macos", url), ("open", vec![url.to_string()]));
        assert_eq!(open_command("windows", url), ("rundll32", vec!["url.dll,FileProtocolHandler".to_string(), url.to_string()]));
    }

    #[test]
    fn only_web_addresses_are_opened() {
        assert!(SystemBrowser.open("file:///etc/passwd").is_err());
        assert!(SystemBrowser.open("javascript:alert(1)").is_err());
    }
}
