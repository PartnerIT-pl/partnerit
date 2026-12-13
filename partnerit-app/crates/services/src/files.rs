//! Files between the window's computer and a web session of the core (work package 9.11): the logic behind `files.put`
//! and `files.get` of the link (`partnerit-link`, `PROTOCOL.md` 5.8; the core's handlers are `partnerit-core`'s
//! `requests.rs`) and the commands of the page.
//!
//! - **The file chooser.** A page of a web session opens a file chooser: the question `web_file_chooser` (`{id,
//!   session, origin, multiple}`). The window sends each file the person chose with `files.put {session, name,
//!   size}`; the core receives it into the store ([`FileStore`]) and the stream's end gives the upload's id. The window
//!   then answers with `web_files_answer({id, uploads})` (the question's id and the upload ids); an empty list, or
//!   `web_prompt_answer` with `refuse` or `cancel`, refuses the chooser. Each upload is used once and only for the
//!   session it was sent for.
//! - **Downloads.** A download starts: the question `web_download` (`{id, session, origin, url, suggested_name}`),
//!   answered with `web_download_answer({id, keep})`. A kept download is listed by `web_downloads({session})` (`[{id,
//!   name, size}]`) once it has finished, and announced by the event `web-download` (`{session, id, name, size}`);
//!   the window fetches it with `files.get {session, id}`. A download the person refused is removed.
//! - **Limits and refusals.** A file above [`partnerit_link::files::MAX_FILE_BYTES`] is refused (`file_too_large`), a
//!   name that is not a plain file name is refused (`file_name_invalid`), a session that does not exist is refused
//!   (`session_failed` with kind `no_session`), a download that is not listed is refused (`file_not_found`), and a
//!   session holds at most [`MAX_UPLOADS`] uploads (`too_many_uploads`).
//! - **Audit.** Every file that is sent or fetched, and every refusal, is one record `file_transfer` with `direction`
//!   (`to_core`, `from_core`), `name`, `size`, the session and the `outcome` (`completed`, `interrupted`, `refused`,
//!   with the `code` of a refusal or a failure). Never the file's content.
//!
//! - **A local-browser session** (its browser on the window's computer, `partnerit-web-tools`' `local.rs`). The files
//!   stay on the window's computer: the window copies a chosen file into the browser's staging directory and answers
//!   `web_files_answer` with the staged names it got (`<n>/<name>`, which the window's DevTools gate resolves inside
//!   that directory and nowhere else), and saves a kept download from its own download directory. `files.put` and
//!   `files.get` refuse such a session (`web_files_local`): no file of it passes through the core.
//!
//! Uploaded files sit in a private directory of the login (`<runtime directory>/web/uploads/<id>/<name>`) until their
//! session ends or the login does; downloads sit in the session's download directory (`partnerit-web-tools`).

use crate::error::ApiError;
use crate::services::{create_private_dir, Services};
use partnerit_link::files::{check_name, check_size, MAX_FILE_BYTES};
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The most uploads one web session holds at once.
pub const MAX_UPLOADS: usize = 16;

/// The event that announces a finished download the person kept.
pub const DOWNLOAD_EVENT: &str = "web-download";

struct Upload {
    session: String,
    path: PathBuf,
    done: bool,
}

#[derive(Default)]
struct State {
    next: u64,
    uploads: HashMap<String, Upload>,
}

/// The files the window sent for the file choosers of the login's web sessions.
pub struct FileStore {
    root: PathBuf,
    state: Mutex<State>,
}

/// Where a file that is arriving goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutPlan {
    pub id: String,
    pub path: PathBuf,
}

impl FileStore {
    /// A store below `root`; what an earlier run left there is removed.
    pub fn new(root: PathBuf) -> FileStore {
        let _ = std::fs::remove_dir_all(&root);
        FileStore { root, state: Mutex::new(State::default()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Makes room for a file of `size` bytes named `name` that the window sends for `session`.
    pub fn begin_put(&self, session: &str, name: &str, size: u64) -> Result<PutPlan, ApiError> {
        check_size(size).map_err(|r| ApiError::with(r.code(), json!({ "limit": MAX_FILE_BYTES, "size": size })))?;
        check_name(name).map_err(|r| ApiError::new(r.code()))?;
        let mut state = self.lock();
        if state.uploads.values().filter(|u| u.session == session).count() >= MAX_UPLOADS {
            return Err(ApiError::with("too_many_uploads", json!({ "limit": MAX_UPLOADS })));
        }
        state.next += 1;
        let id = format!("u{}", state.next);
        let dir = self.root.join(&id);
        create_private_dir(&self.root).and_then(|_| create_private_dir(&dir)).map_err(|e| ApiError::with("file_store_failed", json!({ "detail": e.kind().to_string() })))?;
        let path = dir.join(name);
        state.uploads.insert(id.clone(), Upload { session: session.to_string(), path: path.clone(), done: false });
        Ok(PutPlan { id, path })
    }

    /// Every byte of the upload arrived.
    pub fn finish_put(&self, id: &str) {
        if let Some(u) = self.lock().uploads.get_mut(id) {
            u.done = true;
        }
    }

    /// The upload did not arrive: nothing of it stays.
    pub fn abort_put(&self, id: &str) {
        self.lock().uploads.remove(id);
        let _ = std::fs::remove_dir_all(self.root.join(id));
    }

    /// The paths of the finished uploads `ids`, which must all be `session`'s.
    pub fn paths(&self, session: &str, ids: &[String]) -> Result<Vec<PathBuf>, ApiError> {
        let state = self.lock();
        ids.iter()
            .map(|id| match state.uploads.get(id) {
                Some(u) if u.session == session && u.done => Ok(u.path.clone()),
                _ => Err(ApiError::with("file_not_found", json!({ "id": id }))),
            })
            .collect()
    }

    /// The session ended: its uploads go.
    pub fn forget_session(&self, session: &str) {
        let gone: Vec<String> = {
            let mut state = self.lock();
            let ids: Vec<String> = state.uploads.iter().filter(|(_, u)| u.session == session).map(|(id, _)| id.clone()).collect();
            for id in &ids {
                state.uploads.remove(id);
            }
            ids
        };
        for id in gone {
            let _ = std::fs::remove_dir_all(self.root.join(id));
        }
    }

    /// The uploads of sessions that `live` no longer names go (a session ended).
    pub fn retain_sessions(&self, live: impl Fn(&str) -> bool) {
        let sessions: std::collections::BTreeSet<String> = self.lock().uploads.values().map(|u| u.session.clone()).collect();
        for session in sessions.into_iter().filter(|s| !live(s)) {
            self.forget_session(&session);
        }
    }

    /// Every upload goes.
    pub fn clear(&self) {
        self.lock().uploads.clear();
        let _ = std::fs::remove_dir_all(&self.root);
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

// ---- the core's side of the link

/// Where a file of `size` bytes named `name`, sent by the window for the web session `session`, goes: the session must
/// exist, the size and the name are checked. The audit record of a refusal is written here.
pub fn begin_put(services: &Arc<Services>, session: &str, name: &str, size: u64) -> Result<PutPlan, ApiError> {
    let planned = (|| -> Result<PutPlan, ApiError> {
        // The size and the name first: a file the window may never send needs no login and no session to be refused.
        check_size(size).map_err(|r| ApiError::with(r.code(), json!({ "limit": MAX_FILE_BYTES, "size": size })))?;
        check_name(name).map_err(|r| ApiError::new(r.code()))?;
        let r = services.require_login()?;
        match r.web.mgr.session(session) {
            None => return Err(crate::web_view::no_session(session)),
            Some(s) if s.placement() == partnerit_web_tools::Placement::Local => return Err(local_files(&r, &s, "upload")),
            Some(_) => {}
        }
        r.web.files.retain_sessions(|s| r.web.mgr.session(s).is_some());
        r.web.files.begin_put(session, name, size)
    })();
    if let Err(e) = &planned {
        record(services, session, "to_core", name, size, "refused", Some(e.code));
    }
    planned
}

/// Every byte of the upload arrived: it can answer a file chooser.
pub fn finish_put(services: &Arc<Services>, session: &str, id: &str, name: &str, size: u64) {
    if let Some(r) = services.running() {
        r.web.files.finish_put(id);
    }
    record(services, session, "to_core", name, size, "completed", None);
}

/// The upload ended before it was whole (or failed): nothing of it stays.
pub fn abort_put(services: &Arc<Services>, session: &str, id: &str, name: &str, size: u64, code: &str) {
    if let Some(r) = services.running() {
        r.web.files.abort_put(id);
    }
    record(services, session, "to_core", name, size, "interrupted", Some(code));
}

/// A kept download of a web session, ready to go to the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetPlan {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
}

/// The kept, finished download `id` of the web session `session`. The audit record of a refusal is written here.
pub fn begin_get(services: &Arc<Services>, session: &str, id: &str) -> Result<GetPlan, ApiError> {
    let found = (|| -> Result<GetPlan, ApiError> {
        let r = services.require_login()?;
        let s = r.web.mgr.session(session).ok_or_else(|| crate::web_view::no_session(session))?;
        if s.placement() == partnerit_web_tools::Placement::Local {
            return Err(local_files(&r, &s, "download"));
        }
        let d = s.kept_download(id).ok_or_else(|| ApiError::with("file_not_found", json!({ "id": id })))?;
        // The size now: the file is read as far as the size the window is told.
        let size = std::fs::metadata(&d.path).map_err(|_| ApiError::with("file_not_found", json!({ "id": id })))?.len();
        Ok(GetPlan { path: d.path, name: d.name, size })
    })();
    if let Err(e) = &found {
        record(services, session, "from_core", "", 0, "refused", Some(e.code));
    }
    found
}

/// A download was sent to the window, or was not.
pub fn finish_get(services: &Arc<Services>, session: &str, plan: &GetPlan, outcome: Result<(), &str>) {
    match outcome {
        Ok(()) => record(services, session, "from_core", &plan.name, plan.size, "completed", None),
        Err(code) => record(services, session, "from_core", &plan.name, plan.size, "interrupted", Some(code)),
    }
}

fn record(services: &Arc<Services>, session: &str, direction: &str, name: &str, size: u64, outcome: &str, code: Option<&str>) {
    let Some(r) = services.running() else { return };
    let mut data = json!({ "direction": direction, "name": name, "size": size, "outcome": outcome });
    if let Some(c) = code {
        data["code"] = json!(c);
    }
    r.web.mgr.record_file_transfer(session, data);
}

// ---- the commands of the page

/// The user's answer to a file chooser: the files the window sent for it (`uploads`, ids from `files.put`). An empty
/// list refuses the chooser. A chooser that takes one file takes one upload.
pub fn web_files_answer(services: &Arc<Services>, id: u64, uploads: Vec<String>) -> Result<(), ApiError> {
    let r = services.require()?;
    let (session, multiple) = r.web.prompts.file_question(id).ok_or_else(|| ApiError::new("prompt_not_found"))?;
    if uploads.is_empty() {
        return r.web.prompts.answer(id, crate::web_prompts::WebChoice::Refuse, None, None).map_err(|e| ApiError::new(e.code()));
    }
    if uploads.len() > 1 && !multiple {
        return Err(ApiError::with("invalid_arguments", json!({ "detail": "the file chooser takes one file" })));
    }
    let local = r.web.mgr.session(&session).is_some_and(|s| s.placement() == partnerit_web_tools::Placement::Local);
    let paths = if local { staged_names(&uploads)? } else { r.web.files.paths(&session, &uploads)? };
    r.web.prompts.answer_files(id, paths).map_err(|e| ApiError::new(e.code()))
}

/// A local session's files stay on the window's computer.
///
/// While no window is attached the refusal is also a refused step of the core's list (`web_files_local`); the summary
/// is the session's purpose and a fixed sentence: no file name, no host.
fn local_files(r: &crate::services::Running, s: &partnerit_web_tools::Session, direction: &str) -> ApiError {
    r.web.prompts.record_step(
        "web_files_local",
        Some(&s.name()),
        None,
        None,
        &format!("{}: a file {direction} of a session whose browser runs on the window's computer; its files stay there", s.purpose()),
    );
    ApiError::with("web_files_local", json!({ "detail": "the session's browser runs on the window's computer; its files stay there" }))
}

/// The staged names of a local session's file chooser (`<n>/<name>`, relative to the browser's staging directory on
/// the window's computer). Only their form is checked here; the window's gate resolves them inside that directory.
fn staged_names(names: &[String]) -> Result<Vec<PathBuf>, ApiError> {
    names
        .iter()
        .map(|n| {
            let p = Path::new(n);
            let plain = !n.is_empty() && p.components().all(|c| matches!(c, std::path::Component::Normal(_))) && p.components().count() == 2;
            if plain { Ok(p.to_path_buf()) } else { Err(ApiError::with("file_name_invalid", json!({ "detail": "a staged name is <n>/<name>" }))) }
        })
        .collect()
}

/// The user's answer to a download's question.
pub fn web_download_answer(services: &Arc<Services>, id: u64, keep: bool) -> Result<(), ApiError> {
    let r = services.require()?;
    r.web.prompts.answer_download(id, keep).map_err(|e| ApiError::new(e.code()))
}

/// A kept download as the page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DownloadRow {
    pub id: String,
    pub name: String,
    pub size: u64,
}

/// The finished downloads of `session` that the person kept.
pub fn web_downloads(services: &Arc<Services>, session: String) -> Result<Vec<DownloadRow>, ApiError> {
    let r = services.require()?;
    let s = r.web.mgr.session(&session).ok_or_else(|| crate::web_view::no_session(&session))?;
    Ok(s.kept_downloads().into_iter().map(|d| DownloadRow { id: d.id, name: d.name, size: d.size }).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_session_takes_only_staged_names() {
        assert_eq!(staged_names(&["3/report.txt".into()]).unwrap(), [PathBuf::from("3/report.txt")]);
        for bad in ["report.txt", "../3/report.txt", "/etc/passwd", "3/../x", "1/2/x", ""] {
            assert_eq!(staged_names(&[bad.to_string()]).unwrap_err().code, "file_name_invalid", "{bad}");
        }
    }

    fn store() -> (tempfile::TempDir, FileStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path().join("uploads"));
        (dir, store)
    }

    #[test]
    fn a_file_above_the_limit_or_with_a_path_for_a_name_is_refused() {
        let (_d, s) = store();
        let e = s.begin_put("ai-web-x", "huge.bin", MAX_FILE_BYTES + 1).unwrap_err();
        assert_eq!(e.code, "file_too_large");
        assert_eq!(e.data["limit"], json!(MAX_FILE_BYTES));
        for bad in ["", "..", "a/b", "..\\x", "a\nb"] {
            assert_eq!(s.begin_put("ai-web-x", bad, 1).unwrap_err().code, "file_name_invalid", "{bad:?}");
        }
        assert!(s.begin_put("ai-web-x", "ok.txt", MAX_FILE_BYTES).is_ok(), "a file at the limit is taken");
    }

    #[test]
    fn an_upload_answers_only_the_chooser_of_its_session_and_only_when_whole() {
        let (_d, s) = store();
        let a = s.begin_put("ai-web-a", "report.txt", 10).unwrap();
        assert_eq!(s.paths("ai-web-a", &[a.id.clone()]).unwrap_err().code, "file_not_found", "not whole yet");
        s.finish_put(&a.id);
        assert_eq!(s.paths("ai-web-a", &[a.id.clone()]).unwrap(), vec![a.path.clone()]);
        assert_eq!(s.paths("ai-web-b", &[a.id.clone()]).unwrap_err().code, "file_not_found", "another session's");
        assert_eq!(s.paths("ai-web-a", &["u99".into()]).unwrap_err().code, "file_not_found");
    }

    #[test]
    fn an_aborted_upload_leaves_nothing_and_a_session_holds_a_limited_number() {
        let (_d, s) = store();
        let a = s.begin_put("ai-web-a", "x.txt", 1).unwrap();
        let dir = a.path.parent().unwrap().to_path_buf();
        assert!(dir.is_dir());
        s.abort_put(&a.id);
        assert!(!dir.exists());
        for i in 0..MAX_UPLOADS {
            s.begin_put("ai-web-a", &format!("f{i}"), 1).unwrap();
        }
        assert_eq!(s.begin_put("ai-web-a", "one-more", 1).unwrap_err().code, "too_many_uploads");
        assert!(s.begin_put("ai-web-b", "other-session", 1).is_ok());
        s.forget_session("ai-web-a");
        assert!(s.begin_put("ai-web-a", "again", 1).is_ok());
    }
}
