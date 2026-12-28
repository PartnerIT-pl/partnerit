//! The clipboard of this computer: writing it for the terminals' OSC 52 copies, and reading it for "Paste" in a terminal's menu.
//!
//! A program in a terminal (Claude Code, tmux, vim, ...) copies text with `ESC ] 52 ; c ; <base64> BEL`. The page decodes
//! it and decides whether to accept it (`ui/src/terminal-clipboard.ts`), then calls this command. The page's own
//! `navigator.clipboard.writeText` is not used for this: a browser engine writes only inside a user gesture, and the text
//! arrives after a round trip to the core, often on another computer.
//!
//! Reading ([`clipboard_read_text`]) is for one entry of one menu, "Paste" in a terminal (`ui/src/components/ContentMenu.vue`),
//! after the person clicked it: the WebViews keep a page from reading the clipboard, and their own menu, which could, also
//! holds Back and Reload. A program's OSC 52 query of the clipboard stays unanswered, and no agent can call either command.
//! The text is not logged.

use crate::error::ApiError;

/// The most text one write takes, in bytes of UTF-8 (the page's limit is the same number, `MAX_TEXT_BYTES`).
const MAX_BYTES: usize = 1024 * 1024;

/// Kept while the window runs: on Linux the program that copied serves the text to the one that pastes.
static CLIPBOARD: std::sync::Mutex<Option<arboard::Clipboard>> = std::sync::Mutex::new(None);

#[cfg(feature = "ui-selftest")]
static SELFTEST_LAST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// The last text written while the self-test runs (see [`clipboard_write_text`]).
#[cfg(feature = "ui-selftest")]
pub fn last_selftest_write() -> Option<String> {
    SELFTEST_LAST.lock().ok().and_then(|g| g.clone())
}

/// Puts `text` on the clipboard. While the self-test runs it is kept in memory instead, so the check neither changes the
/// person's clipboard nor reads it. Errors: `clipboard_too_large`, `clipboard_unavailable` (no clipboard could be opened,
/// for example a session without a display server).
#[tauri::command]
pub fn clipboard_write_text(text: String) -> Result<(), ApiError> {
    if text.len() > MAX_BYTES {
        return Err(ApiError::new("clipboard_too_large"));
    }
    #[cfg(feature = "ui-selftest")]
    if crate::selftest::enabled() {
        if let Ok(mut last) = SELFTEST_LAST.lock() {
            *last = Some(text);
        }
        return Ok(());
    }
    write(text).map_err(|_| ApiError::new("clipboard_unavailable"))
}

fn write(text: String) -> Result<(), arboard::Error> {
    let mut held = CLIPBOARD.lock().unwrap_or_else(|p| p.into_inner());
    let mut clipboard = match held.take() {
        Some(c) => c,
        None => arboard::Clipboard::new()?,
    };
    // After a failure nothing is kept, so the next copy opens the clipboard anew.
    clipboard.set_text(text)?;
    *held = Some(clipboard);
    Ok(())
}

/// The clipboard's text, empty when it holds none. While the self-test runs it is the last text written in it, never the
/// person's. Errors: `clipboard_too_large`, `clipboard_unavailable`.
#[tauri::command]
pub async fn clipboard_read_text() -> Result<String, ApiError> {
    #[cfg(feature = "ui-selftest")]
    if crate::selftest::enabled() {
        return Ok(last_selftest_write().unwrap_or_default());
    }
    // The program that copied hands the text over, so a slow one is waited for away from the window's own thread.
    let text = tauri::async_runtime::spawn_blocking(read).await.ok().and_then(Result::ok).ok_or_else(|| ApiError::new("clipboard_unavailable"))?;
    within_limit(text)
}

fn within_limit(text: String) -> Result<String, ApiError> {
    if text.len() > MAX_BYTES {
        return Err(ApiError::new("clipboard_too_large"));
    }
    Ok(text)
}

fn read() -> Result<String, arboard::Error> {
    // A clipboard of its own: the kept one stays free for a copy while a slow program is waited for.
    match arboard::Clipboard::new()?.get_text() {
        Err(arboard::Error::ContentNotAvailable) => Ok(String::new()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_over_the_limit_is_not_handed_to_the_page() {
        assert!(within_limit("x".repeat(MAX_BYTES)).is_ok());
        assert_eq!(within_limit("x".repeat(MAX_BYTES + 1)).unwrap_err().code, "clipboard_too_large");
    }
}
