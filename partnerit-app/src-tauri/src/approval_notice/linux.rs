//! The notification on Linux: the desktop's service `org.freedesktop.Notifications` on the D-Bus session bus, called
//! through `zbus`, which the window has already (the single-instance plugin, the key store). Not `notify-rust`: its handle is used
//! up by waiting for a click, so the same notification could not be withdrawn meanwhile, and it brings a second `zbus`.

use super::{decide::Note, Desktop, Report, Signal};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zbus::blocking::{connection, Connection, Proxy};
use zbus::zvariant::Value;

const SERVICE: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
/// The name of the installed desktop entry (`<product name>.desktop`) and the icon it names.
const DESKTOP_ENTRY: &str = "partnerit";
const ICON: &str = "partnerit-app";
/// The action of a click on the notification itself, by the specification.
const DEFAULT_ACTION: &str = "default";
/// How long the service may take: the bus may have to start it first.
const CALL_LIMIT: Duration = Duration::from_secs(10);

pub struct Linux {
    report: Report,
    /// The bus of a test; `None`: the session bus.
    address: Option<String>,
    proxy: Option<Proxy<'static>>,
    /// The id of the shown notification; 0 when none is.
    current: Arc<AtomicU32>,
}

impl Linux {
    pub fn new(report: Report) -> Linux {
        Linux { report, address: None, proxy: None, current: Arc::default() }
    }

    #[cfg(test)]
    pub fn at(report: Report, address: &str) -> Linux {
        Linux { address: Some(address.into()), ..Linux::new(report) }
    }

    /// The service, with its signals listened to; connected at the first notification.
    fn service(&mut self) -> zbus::Result<Proxy<'static>> {
        if let Some(p) = &self.proxy {
            return Ok(p.clone());
        }
        let builder = match &self.address {
            Some(a) => connection::Builder::address(a.as_str())?,
            None => connection::Builder::session()?,
        };
        let bus: Connection = builder.method_timeout(CALL_LIMIT).build()?;
        let proxy = Proxy::new(&bus, SERVICE, PATH, SERVICE)?;
        // Only signals of the service's owner arrive here. Before the first notification, so no click is missed.
        let signals = proxy.receive_all_signals()?;
        let (report, current) = (self.report.clone(), self.current.clone());
        std::thread::Builder::new().name("notification-signals".into()).spawn(move || {
            // The token that lets the window take the focus on Wayland; it comes just before its click.
            let mut token: Option<(u32, String)> = None;
            for message in signals {
                let header = message.header();
                let Some(member) = header.member().map(|m| m.as_str().to_string()) else { continue };
                let body = message.body();
                // The service tells every program about every notification: only ours counts.
                let ours = |id: u32| id != 0 && id == current.load(Ordering::SeqCst);
                match member.as_str() {
                    "ActivationToken" => token = body.deserialize::<(u32, String)>().ok().filter(|(id, _)| ours(*id)),
                    "ActionInvoked" => {
                        if let Ok((id, _)) = body.deserialize::<(u32, String)>() {
                            if ours(id) {
                                report(Signal::Clicked { token: token.take().filter(|(of, _)| *of == id).map(|(_, t)| t) });
                            }
                        }
                    }
                    "NotificationClosed" => {
                        if let Ok((id, _)) = body.deserialize::<(u32, u32)>() {
                            if ours(id) {
                                report(Signal::Closed);
                            }
                        }
                    }
                    _ => {}
                }
            }
        })?;
        self.proxy = Some(proxy.clone());
        Ok(proxy)
    }

    fn notify(&mut self, note: &Note) -> zbus::Result<()> {
        let service = self.service()?;
        let hints: HashMap<&str, Value<'_>> = HashMap::from([("urgency", Value::U8(1)), ("desktop-entry", Value::from(DESKTOP_ENTRY))]);
        let actions = [DEFAULT_ACTION, note.open.as_str()];
        // Replaces the notification before it; -1: the desktop decides how long it is on the screen.
        let id: u32 = service.call("Notify", &("PartnerIT", self.current.load(Ordering::SeqCst), ICON, note.title.as_str(), note.body.as_str(), &actions[..], hints, -1i32))?;
        self.current.store(id, Ordering::SeqCst);
        Ok(())
    }
}

impl Desktop for Linux {
    fn show(&mut self, note: &Note) -> Result<(), String> {
        self.notify(note).map_err(|e| {
            // The bus may have gone: the next notification connects anew.
            self.proxy = None;
            self.current.store(0, Ordering::SeqCst);
            e.to_string()
        })
    }

    fn withdraw(&mut self) {
        let id = self.current.swap(0, Ordering::SeqCst);
        if let (Some(p), true) = (&self.proxy, id != 0) {
            // One the person closed meanwhile is answered with an error, which says nothing new.
            let _ = p.call::<_, _, ()>("CloseNotification", &(id,));
        }
    }
}

/// Hands the desktop's activation token to GTK, whose next focus request carries it. Without one a Wayland compositor
/// leaves the window where it is. On the main thread.
pub fn use_activation_token(token: &str) {
    use gtk::glib::prelude::{ObjectExt as _, ObjectType as _};
    let Some(display) = gtk::gdk::Display::default() else { return };
    let Ok(token) = std::ffi::CString::new(token) else { return };
    if display.type_().name() != "GdkWaylandDisplay" {
        return;
    }
    // SAFETY: the display is a GdkWaylandDisplay (checked by its type) and is alive; GTK copies the text.
    unsafe {
        gdk_wayland_sys::gdk_wayland_display_set_startup_notification_id(display.as_ptr().cast(), token.as_ptr());
    }
}
