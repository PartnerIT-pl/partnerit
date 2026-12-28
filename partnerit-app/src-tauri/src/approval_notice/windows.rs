//! The notification on Windows: a toast through the WinRT API of the `windows` crate, which the window has already. Not
//! `tauri-winrt-notification` or `notify-rust`: they report a click, but cannot take a toast back.
//!
//! Windows shows a toast only of an application it knows by its AppUserModelID. The installer writes the bundle
//! identifier as that id into the Start menu shortcut, but the shortcut can be left out (`/NS`) or deleted. So the id is
//! registered for the account as well (`HKCU\Software\Classes\AppUserModelId\<id>`, the place Windows gives to programs
//! without a package), with the name and the icon a toast shows.

use super::{decide::Note, Desktop, Report, Signal};
use std::path::{Path, PathBuf};
use windows::core::{h, HSTRING, PCWSTR};
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, IsIconic};
use windows::UI::Notifications::{NotificationSetting, ToastDismissalReason, ToastNotification, ToastNotificationManager};

/// The toast of the held commands: a new one with the same tag and group takes the place of the one before.
const TAG: &str = "approvals";
const GROUP: &str = "partnerit";
/// The texts are put in as text nodes, never as a part of this document.
const TEMPLATE: &str = r#"<toast launch="approvals"><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>"#;
const ICON: &[u8] = include_bytes!("../../icons/128x128.png");

pub struct Windows {
    report: Report,
    id: HSTRING,
    icon: PathBuf,
    registered: bool,
    /// The shown toast, kept: its events come only while it lives.
    toast: Option<ToastNotification>,
}

impl Windows {
    /// `id`: the application's id; `dir`: where the icon's file may be written.
    pub fn new(report: Report, id: &str, dir: &Path) -> Windows {
        let id = HSTRING::from(id);
        // One that a window left which ended without [`super::Notifier::ended`]: its commands are gone.
        clear(&id);
        Windows { report, id, icon: dir.join("notification-icon.png"), registered: false, toast: None }
    }

    fn register(&mut self) -> Result<(), String> {
        if self.registered {
            return Ok(());
        }
        let key = format!("Software\\Classes\\AppUserModelId\\{}", self.id);
        set_value(&key, "DisplayName", "PartnerIT")?;
        // Without the icon the toast is shown with a plain one.
        if std::fs::read(&self.icon).is_ok_and(|now| now == ICON) || std::fs::write(&self.icon, ICON).is_ok() {
            set_value(&key, "IconUri", &self.icon.to_string_lossy())?;
        }
        self.registered = true;
        Ok(())
    }

    fn toast(&mut self, note: &Note) -> windows::core::Result<()> {
        let notifier = ToastNotificationManager::CreateToastNotifierWithId(&self.id)?;
        // Turned off for this application, the account or by a policy: showing would be silent.
        if let Ok(setting) = notifier.Setting() {
            if setting != NotificationSetting::Enabled {
                return Err(windows::core::Error::new(windows::Win32::Foundation::E_ACCESSDENIED, format!("notifications are turned off (setting {})", setting.0)));
            }
        }
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(TEMPLATE))?;
        let texts = xml.GetElementsByTagName(h!("text"))?;
        for (n, text) in [&note.title, &note.body].into_iter().enumerate() {
            texts.Item(n as u32)?.AppendChild(&xml.CreateTextNode(&HSTRING::from(text.as_str()))?)?;
        }
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        toast.SetTag(&HSTRING::from(TAG))?;
        toast.SetGroup(&HSTRING::from(GROUP))?;
        let report = self.report.clone();
        toast.Activated(&TypedEventHandler::new(move |_, _| {
            report(Signal::Clicked { token: None });
            Ok(())
        }))?;
        let report = self.report.clone();
        toast.Dismissed(&TypedEventHandler::new(move |_, args: windows::core::Ref<'_, windows::UI::Notifications::ToastDismissedEventArgs>| {
            // One whose time is over stays in the notification centre and is still to be withdrawn.
            if args.as_ref().and_then(|a| a.Reason().ok()) == Some(ToastDismissalReason::UserCanceled) {
                report(Signal::Closed);
            }
            Ok(())
        }))?;
        notifier.Show(&toast)?;
        self.toast = Some(toast);
        Ok(())
    }
}

impl Desktop for Windows {
    fn show(&mut self, note: &Note) -> Result<(), String> {
        self.register()?;
        self.toast(note).map_err(|e| e.to_string())
    }

    fn withdraw(&mut self) {
        if self.toast.take().is_some() {
            clear(&self.id);
        }
    }
}

/// Takes the toast from the screen and from the notification centre.
pub fn clear(id: &HSTRING) {
    let _ = ToastNotificationManager::History().and_then(|h| h.RemoveGroupedTagWithId(&HSTRING::from(TAG), &HSTRING::from(GROUP), id));
}

fn set_value(key: &str, name: &str, value: &str) -> Result<(), String> {
    let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
    let (key, name) = (HSTRING::from(key), HSTRING::from(name));
    // SAFETY: the pointers are to live, zero-terminated texts, and the length is the value's in bytes.
    let done = unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, PCWSTR(key.as_ptr()), PCWSTR(name.as_ptr()), REG_SZ.0, Some(wide.as_ptr().cast()), (wide.len() * 2) as u32) };
    done.ok().map_err(|e| format!("the application could not be registered for notifications: {e}"))
}

/// Whether `window` is the one the person works in. Tauri's `is_focused` says no while the keyboard is in the page:
/// the page is a window of its own inside this one (WebView2), and Windows takes the focus from the outer window then.
pub fn in_front(window: *mut std::ffi::c_void) -> bool {
    let window = HWND(window);
    // SAFETY: both functions only read, and take any handle.
    unsafe { GetForegroundWindow() == window && !IsIconic(window).as_bool() }
}
