//! Files between this computer and a core (work package 9.11, logic; the dialogs are 9.11b): the commands the page
//! calls to send a file the person chose to a web session of a core (the file chooser of its page) and to save a web
//! download the core holds. Both travel over the link (`files.put`, `files.get`, `partnerit_link::files`), chunked with
//! the link's CREDIT, so a slow link slows the transfer and no file is held in memory.
//!
//! - `files_put({transfer, session, path, coreId?})` sends the file at `path` (the person chose it in the page's open
//!   dialog) to the web session `session`: `{id, name, size}`, `id` being the upload that answers the page's
//!   question (`web_files_answer({id: <question>, uploads: [id]})`, a command of the core).
//! - `files_get({transfer, session, id, dest, overwrite?, coreId?})` fetches the kept download `id` of the web session
//!   (`web_downloads`, the event `web-download`) into the file `dest` (the person chose it in the page's save dialog):
//!   `{name, size}`. An existing `dest` is refused (`destination_exists`) unless `overwrite`.
//! - `files_cancel({transfer, coreId?})` ends a transfer that runs; it answers `cancelled`.
//!
//! `transfer` is a name the page gives the transfer (unique on the page); the event `file-transfer` (`{core, payload:
//! {transfer, direction, name, size, sent, state, code?}}`, `direction` `put` or `get`, `state` `running`, `done`,
//! `failed` or `cancelled`) follows it, at most ten times a second while it runs. A failed transfer carries its `code`
//! (the refusal texts of 9.11b translate them): `file_too_large` (with `limit`), `file_name_invalid`, `not_a_file`,
//! `destination_exists`, `too_many_uploads`, `file_not_found`, `session_failed` (kind `no_session`),
//! `transfer_interrupted`, `transfer_size_mismatch`, `transfer_local_error`, `core_not_linked`.
//!
//! A web session whose browser runs on this computer (the opt-in local-browser mode, `partnerit_web::local`) keeps its
//! files here: `files_put` copies the file into the browser's staging directory and gives its staged name as `id`
//! (the answer `web_files_answer` takes it), and `files_get` copies the kept download from the browser's download
//! directory. Nothing goes over the link; the core refuses both for such a session (`web_files_local`).
//!
//! An interrupted transfer leaves no partial file on either end. The window never sends the content of a file to
//! the page, to a log or to an event: only names, sizes and counts.

use crate::core_link::{CoreLink, PageError};
use crate::links::Links;
use partnerit_link::files::{get_file, put_file, FileError};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::State;
use tokio::sync::oneshot;

/// The event of a transfer's progress and end.
pub const EVENT: &str = "file-transfer";

/// The least time between two progress events of one transfer.
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

/// The transfers that run, by core and name, each with the way to cancel it.
#[derive(Default)]
pub struct Transfers {
    running: Mutex<BTreeMap<(String, String), oneshot::Sender<()>>>,
}

impl Transfers {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), oneshot::Sender<()>>> {
        self.running.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Registers a transfer; a name that runs already is refused.
    fn begin(&self, core: &str, transfer: &str) -> Result<oneshot::Receiver<()>, PageError> {
        let mut running = self.lock();
        let key = (core.to_string(), transfer.to_string());
        if running.contains_key(&key) {
            return Err(PageError::new("transfer_exists"));
        }
        let (tx, rx) = oneshot::channel();
        running.insert(key, tx);
        Ok(rx)
    }

    fn end(&self, core: &str, transfer: &str) {
        self.lock().remove(&(core.to_string(), transfer.to_string()));
    }

    /// Cancels a transfer; whether one ran under that name.
    fn cancel(&self, core: &str, transfer: &str) -> bool {
        match self.lock().remove(&(core.to_string(), transfer.to_string())) {
            Some(tx) => tx.send(()).is_ok(),
            None => false,
        }
    }
}

/// What the event `file-transfer` carries.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Progress {
    pub transfer: String,
    pub direction: &'static str,
    pub name: String,
    pub size: u64,
    pub sent: u64,
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Put {
    pub id: String,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Got {
    pub name: String,
    pub size: u64,
}

fn page_error(e: FileError) -> PageError {
    PageError { code: e.code, data: e.data }
}

/// Runs `work` (a transfer's future) until it ends or the page cancels it, announcing its progress and its end.
async fn follow<T>(
    link: &Arc<CoreLink>,
    transfers: &Transfers,
    transfer: &str,
    direction: &'static str,
    name: String,
    size: u64,
    work: impl FnOnce(Box<dyn FnMut(u64) + Send>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, FileError>> + Send>>,
) -> Result<T, PageError> {
    let mut cancelled = transfers.begin(link.core_id(), transfer)?;
    let say = {
        let link = link.clone();
        let (transfer, name) = (transfer.to_string(), name.clone());
        move |sent: u64, state: &'static str, code: Option<String>| link.emit(EVENT, json!(Progress { transfer: transfer.clone(), direction, name: name.clone(), size, sent, state, code }))
    };
    say(0, "running", None);
    let progress = {
        let say = say.clone();
        let mut last = Instant::now().checked_sub(PROGRESS_EVERY).unwrap_or_else(Instant::now);
        Box::new(move |sent: u64| {
            if last.elapsed() >= PROGRESS_EVERY {
                last = Instant::now();
                say(sent, "running", None);
            }
        })
    };
    let outcome = tokio::select! {
        r = work(progress) => Some(r),
        _ = &mut cancelled => None,
    };
    transfers.end(link.core_id(), transfer);
    match outcome {
        Some(Ok(done)) => {
            say(size, "done", None);
            Ok(done)
        }
        Some(Err(e)) => {
            say(0, "failed", Some(e.code.clone()));
            Err(page_error(e))
        }
        None => {
            say(0, "cancelled", None);
            Err(PageError::new("cancelled"))
        }
    }
}

#[tauri::command]
pub async fn files_put(
    links: State<'_, Arc<Links>>,
    transfers: State<'_, Arc<Transfers>>,
    transfer: String,
    session: String,
    path: String,
    core_id: Option<String>,
) -> Result<Put, PageError> {
    let link = links.route(core_id.as_deref())?;
    let path = PathBuf::from(path);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let size = tokio::fs::metadata(&path).await.map(|m| m.len()).unwrap_or(0);
    if let Some(b) = link.web_host().browser(&session) {
        return follow(&link, &transfers, &transfer, "put", name.clone(), size, move |_| {
            Box::pin(async move {
                let id = tokio::task::spawn_blocking(move || b.stage(&path)).await.map_err(|_| local_error())?.map_err(|_| local_error())?;
                Ok(Put { id, name, size })
            })
        })
        .await;
    }
    let end = link.link_end()?;
    follow(&link, &transfers, &transfer, "put", name, size, move |mut progress| {
        Box::pin(async move { put_file(&end, &session, &path, &mut progress).await.map(|p| Put { id: p.id, name: p.name, size: p.size }) })
    })
    .await
}

#[tauri::command]
pub async fn files_get(
    links: State<'_, Arc<Links>>,
    transfers: State<'_, Arc<Transfers>>,
    transfer: String,
    session: String,
    id: String,
    dest: String,
    overwrite: Option<bool>,
    core_id: Option<String>,
) -> Result<Got, PageError> {
    let link = links.route(core_id.as_deref())?;
    let dest = PathBuf::from(dest);
    let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if let Some(b) = link.web_host().browser(&session) {
        return follow(&link, &transfers, &transfer, "get", name.clone(), 0, move |_| {
            Box::pin(async move {
                let src = b.download(&id).ok_or_else(|| FileError { code: "file_not_found".into(), data: json!({ "id": id }) })?;
                if !overwrite.unwrap_or(false) && dest.exists() {
                    return Err(FileError { code: "destination_exists".into(), data: Value::Null });
                }
                let size = tokio::fs::copy(&src, &dest).await.map_err(|_| local_error())?;
                partnerit_link::files::mark_downloaded(&dest);
                Ok(Got { name, size })
            })
        })
        .await;
    }
    let end = link.link_end()?;
    follow(&link, &transfers, &transfer, "get", name, 0, move |mut progress| {
        Box::pin(async move { get_file(&end, &session, &id, &dest, overwrite.unwrap_or(false), &mut progress).await.map(|g| Got { name: g.name, size: g.size }) })
    })
    .await
}

fn local_error() -> FileError {
    FileError { code: "transfer_local_error".into(), data: Value::Null }
}

#[tauri::command]
pub fn files_cancel(links: State<'_, Arc<Links>>, transfers: State<'_, Arc<Transfers>>, transfer: String, core_id: Option<String>) -> Result<Value, PageError> {
    let core = links.core_or_active(core_id.as_deref()).ok_or_else(|| PageError::new("core_not_linked"))?;
    Ok(json!({ "cancelled": transfers.cancel(&core, &transfer) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transfer_name_runs_once_and_cancelling_reaches_it() {
        let t = Transfers::default();
        let mut cancelled = t.begin("core-a", "t1").unwrap();
        assert_eq!(t.begin("core-a", "t1").err().map(|e| e.code), Some("transfer_exists".to_string()));
        assert!(t.begin("core-b", "t1").is_ok(), "another core's transfer of the same name");
        assert!(cancelled.try_recv().is_err(), "not cancelled yet");
        assert!(t.cancel("core-a", "t1"));
        assert!(cancelled.try_recv().is_ok());
        assert!(!t.cancel("core-a", "t1"), "nothing runs under that name any more");
        t.end("core-b", "t1");
        assert!(t.begin("core-b", "t1").is_ok());
    }

    #[test]
    fn the_event_carries_names_and_counts_only() {
        let p = Progress { transfer: "t1".into(), direction: "put", name: "a.txt".into(), size: 10, sent: 4, state: "running", code: None };
        assert_eq!(serde_json::to_value(&p).unwrap(), json!({"transfer": "t1", "direction": "put", "name": "a.txt", "size": 10, "sent": 4, "state": "running"}));
        let failed = Progress { code: Some("file_too_large".into()), state: "failed", ..p };
        assert_eq!(serde_json::to_value(&failed).unwrap()["code"], "file_too_large");
    }
}
