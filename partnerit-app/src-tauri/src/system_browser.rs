//! Opening a URL in the operating system's default browser (job-w646.13).
//!
//! The page calls the core's `web_open_external` first (the core refuses a non-local core and audits the opening), then
//! this command with the URL it returned. The window checks the URL again: only `http` and `https`, with a host and
//! without userinfo (`user:pass@`), so a page bug or a hostile URL cannot start another program or leak a credential
//! into the browser's history.

use crate::error::ApiError;
use url::Url;

/// The URL to open, or the error code: `invalid_url` (not a URL), `url_scheme_not_allowed` (not `http`/`https`),
/// `url_has_userinfo`, `url_no_host`.
fn checked(raw: &str) -> Result<Url, &'static str> {
    let url = Url::parse(raw.trim()).map_err(|_| "invalid_url")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("url_scheme_not_allowed");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url_has_userinfo");
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("url_no_host");
    }
    Ok(url)
}

/// Opens `url` in the default browser of this computer (the `open` crate: `xdg-open` on Linux, `ShellExecute` on
/// Windows, `open` on macOS). Errors: `invalid_url`, `url_scheme_not_allowed`, `url_has_userinfo`, `url_no_host`,
/// `open_failed` (no browser could be started).
#[tauri::command]
pub fn open_in_system_browser(url: String) -> Result<(), ApiError> {
    launch(&url)
}

/// The same for an address of the window's own (`entra_view.rs`).
pub fn launch(url: &str) -> Result<(), ApiError> {
    let url = checked(url).map_err(ApiError::new)?;
    open::that_detached(url.as_str()).map_err(|_| ApiError::new("open_failed"))
}

#[cfg(test)]
mod tests {
    use super::checked;

    #[test]
    fn http_and_https_urls_pass() {
        assert!(checked("http://192.168.1.10:8080/").is_ok());
        assert!(checked(" https://host.example/path?q=1#f ").is_ok());
    }

    #[test]
    fn other_schemes_are_refused() {
        for raw in ["file:///etc/passwd", "javascript:alert(1)", "ftp://host/", "mailto:a@b.example", "data:text/html,x"] {
            assert_eq!(checked(raw).unwrap_err(), "url_scheme_not_allowed", "{raw}");
        }
    }

    #[test]
    fn userinfo_is_refused() {
        assert_eq!(checked("https://user:fake@host.example/").unwrap_err(), "url_has_userinfo");
        assert_eq!(checked("http://user@host.example/").unwrap_err(), "url_has_userinfo");
    }

    #[test]
    fn garbage_is_refused() {
        assert_eq!(checked("not a url").unwrap_err(), "invalid_url");
        assert_eq!(checked("").unwrap_err(), "invalid_url");
        assert!(checked("http://").is_err());
    }
}
