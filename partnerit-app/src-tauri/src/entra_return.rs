//! The way back of a Microsoft sign-in from the person's own browser (job-i8ep): the browser ends at an address of the scheme
//! `ms-appx-web`, the desktop starts the program registered for that scheme with it, and that start hands the address to the
//! running window. Linux only; elsewhere the person copies the address (`entra_view.rs`).
//!
//! # The start with the address
//!
//! The Linux packages install a hidden desktop entry ([`DESKTOP_ENTRY`], `packaging/desktop/`), which runs
//! `partnerit-app --entra-redirect <address>`. [`run_if_selected`] is that start: it is called before anything of the window,
//! hands the address over and exits. It opens no window, starts no core and says nothing, also when no window runs or the
//! address is wrong: any web page can cause such a start. The registration is the packages' work alone. PartnerIT never
//! changes the person's default programs, so it never takes the scheme from another program either.
//!
//! The address goes to the interface of the single-instance plugin (`main.rs`) on the D-Bus session bus, as the plugin itself
//! would send it. The plugin cannot be left to do it: without a running window it would open one.
//!
//! # What is trusted
//!
//! Nothing. Any web page, and any program of the person, can send an address; the window uses one only for a waiting sign-in
//! with the same `state` (`EntraViews::returned`). The address holds the one-time code, and other users of the computer can
//! read it from the command line of the start for as long as that runs. The code gives nothing without the PKCE verifier,
//! which never leaves the window. The address is in no log, error or event of ours.

use partnerit_rdp::entra::authority::{APP_SCHEME, MAX_ADDRESS};
use partnerit_rdp::Secret;

/// The option of the desktop entry's `Exec`. The address follows, and nothing else.
pub const OPTION: &str = "--entra-redirect";
/// The desktop entry of the packages for the scheme.
#[cfg(target_os = "linux")]
const DESKTOP_ENTRY: &str = "partnerit-entra.desktop";
/// The most bytes of an activation token. Compositors give a few dozen.
const MAX_TOKEN: usize = 1024;

/// A start with an address.
#[derive(Debug)]
pub struct Returned {
    pub address: Secret,
    /// What lets a Wayland window take the focus after the click in the browser. Only from the running window's plugin.
    pub token: Option<String>,
}

/// Reads the arguments after the program's name: `None` for an ordinary start, `Some(None)` for one with the option and
/// without one address of the scheme. With `handed_over` the token may follow the address ([`deliver`]).
fn read(args: &[String], handed_over: bool) -> Option<Option<Returned>> {
    if !args.iter().any(|a| a == OPTION) {
        return None;
    }
    let (address, token) = match args {
        [option, address] if option == OPTION => (address, None),
        [option, address, token] if option == OPTION && handed_over => (address, Some(token)),
        _ => return Some(None),
    };
    // The scheme is all that is checked here; the waiting sign-in checks the rest.
    let ours = address.len() <= MAX_ADDRESS && url::Url::parse(address).is_ok_and(|u| u.scheme() == APP_SCHEME);
    Some(ours.then(|| Returned { address: Secret::new(address.clone()), token: token.filter(|t| !t.is_empty() && t.len() <= MAX_TOKEN).cloned() }))
}

/// The arguments of a second start, as the single-instance plugin hands them over (the program's name first): see [`read`].
pub fn handed_over(argv: &[String]) -> Option<Option<Returned>> {
    read(argv.get(1..).unwrap_or_default(), true)
}

/// With the option among the arguments: hands the address to the running window, if there is one, and exits. Always 0: the
/// desktop would show an error to somebody who only opened a web page.
pub fn run_if_selected() {
    // An argument that is no text is no address: it stays wrong when it is made one.
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let Some(returned) = read(&args, false) else { return };
    #[cfg(target_os = "linux")]
    if let Some(returned) = returned {
        let token = ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"].iter().find_map(|v| std::env::var(v).ok());
        // On a thread of its own, so a bus that does not answer cannot keep this process.
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = deliver(&crate::instance_id(), &returned.address, token);
            let _ = done.send(());
        });
        let _ = wait.recv_timeout(std::time::Duration::from_secs(10));
    }
    #[cfg(not(target_os = "linux"))]
    drop(returned);
    std::process::exit(0);
}

/// The name on the session bus that the single-instance plugin (pinned, 2.5.5) takes for `instance`.
#[cfg(target_os = "linux")]
fn bus_name(instance: &str) -> String {
    format!("{instance}.SingleInstance")
}

/// Calls the running window's plugin as a second start would; an error when no window runs.
#[cfg(target_os = "linux")]
fn deliver(instance: &str, address: &Secret, token: Option<String>) -> zbus::Result<()> {
    let name = bus_name(instance);
    let path = format!("/{}", name.replace('.', "/").replace('-', "_"));
    let mut argv = vec![env!("CARGO_PKG_NAME"), OPTION, address.expose()];
    argv.extend(token.as_deref());
    zbus::blocking::Connection::session()?.call_method(Some(name.as_str()), path.as_str(), Some("org.SingleInstance.DBus"), "ExecuteCallback", &(argv, ""))?;
    Ok(())
}

/// Whether an address of the scheme comes back to this window by itself. Read only, at each sign-in: the person may install
/// the package or choose another program while the window runs. When it cannot be found out in time, it does not.
#[cfg(target_os = "linux")]
pub async fn comes_back() -> bool {
    // The entry starts the installed window, which hands over to the installed window: a development build is never told.
    if crate::mode::current_isolation() != crate::mode::Isolation::User {
        return false;
    }
    let found = tauri::async_runtime::spawn_blocking(|| is_the_default() && is_reachable(&crate::instance_id()));
    matches!(tokio::time::timeout(std::time::Duration::from_secs(3), found).await, Ok(Ok(true)))
}

#[cfg(not(target_os = "linux"))]
pub async fn comes_back() -> bool {
    false
}

/// The packages' entry is the default of the scheme. GIO reads the same files as `xdg-open` (`mimeapps.list` of the person and
/// the system, `mimeinfo.cache`), and passes over an entry whose program is not there. A desktop that decides otherwise shows
/// another program or none: then the person goes on by copying (`rdp_entra_browser` with `paste`).
#[cfg(target_os = "linux")]
fn is_the_default() -> bool {
    use gtk::gio::prelude::AppInfoExt as _;
    gtk::gio::AppInfo::default_for_uri_scheme(APP_SCHEME).and_then(|app| app.id()).is_some_and(|id| id == DESKTOP_ENTRY)
}

/// The window has its name on the session bus; without a bus the window starts all the same (`single_instance`).
#[cfg(target_os = "linux")]
fn is_reachable(instance: &str) -> bool {
    let owned = || -> zbus::Result<bool> {
        let bus = zbus::blocking::Connection::session()?;
        Ok(zbus::blocking::fdo::DBusProxy::new(&bus)?.name_has_owner(bus_name(instance).as_str().try_into()?)?)
    };
    owned().unwrap_or(false)
}

#[cfg(test)]
mod tests;
