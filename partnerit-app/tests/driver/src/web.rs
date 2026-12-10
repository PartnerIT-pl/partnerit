//! The web layer of the driver (work package 8.2): the `tmux_web_*` tools on the host, the browser session's questions
//! answered by a script file in place of the window. Test code only.
//!
//! The script file (JSON, kept outside the state and launch directories, so the CLI never sees it):
//!
//! ```json
//! {"origins": {"http://localhost:8701": "allow"}, "certificates": {"https://127.0.0.1:8702": "accept"},
//!  "password": "<visibly fake test password>", "one_time_code": "", "auth_user": "admin",
//!  "auth_password": "<visibly fake>", "ask_user": "done", "downloads": "refuse"}
//! ```
//!
//! An origin or certificate not listed is refused; an empty `password` or `one_time_code` cancels the question; HTTP
//! authentication without `auth_password` is cancelled; `ask_user` is `done` or `declined` (default); downloads are
//! refused unless `keep`; a file chooser is always refused. The kinds of questions asked are kept, never the answers.
//! At the end every web session is ended (`end_all`).

use super::{App, R};
use partnerit_web::SecretKind;
use partnerit_web_tools::{
    Answer, AuthAnswer, AuthQuestion, CertificateAnswer, CertificateQuestion, DownloadAnswer, DownloadQuestion, OriginAnswer, OriginQuestion, Secret,
    SecretAnswer, SecretQuestion, UserAnswer, UserRequest, WebManager, WebResponder, WebSettings,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex};

struct ScriptAnswers {
    v: Value,
    asked: Mutex<Vec<String>>,
}

impl ScriptAnswers {
    fn note(&self, s: String) {
        self.asked.lock().unwrap().push(s);
    }
    fn text(&self, key: &str) -> String {
        self.v[key].as_str().unwrap_or_default().to_string()
    }
}

impl WebResponder for ScriptAnswers {
    fn origin(&self, q: OriginQuestion) -> Answer<OriginAnswer> {
        let allow = self.v["origins"][&q.origin] == "allow";
        self.note(format!("origin {}", q.origin));
        Box::pin(async move { if allow { OriginAnswer::Allow } else { OriginAnswer::Refuse } })
    }

    fn certificate(&self, q: CertificateQuestion) -> Answer<CertificateAnswer> {
        let accept = self.v["certificates"][&q.origin] == "accept";
        self.note(format!("certificate {} {}", q.origin, if q.known.is_some() { "changed" } else { "unknown" }));
        Box::pin(async move { if accept { CertificateAnswer::Accept } else { CertificateAnswer::Refuse } })
    }

    fn secret(&self, q: SecretQuestion) -> Answer<SecretAnswer> {
        let value = match q.kind {
            SecretKind::Password => self.text("password"),
            SecretKind::OneTimeCode => self.text("one_time_code"),
        };
        self.note(format!("{} for {}", q.kind.as_str(), q.origin));
        Box::pin(async move { if value.is_empty() { SecretAnswer::Cancel } else { SecretAnswer::Provide(Secret::new(value)) } })
    }

    fn auth(&self, q: AuthQuestion) -> Answer<AuthAnswer> {
        let (user, password) = (self.text("auth_user"), self.text("auth_password"));
        self.note(format!("http auth for {}", q.origin));
        Box::pin(async move { if password.is_empty() { AuthAnswer::Cancel } else { AuthAnswer::Provide { username: user, password: Secret::new(password) } } })
    }

    fn download(&self, q: DownloadQuestion) -> Answer<DownloadAnswer> {
        let keep = self.v["downloads"] == "keep";
        self.note(format!("download from {}", q.origin));
        Box::pin(async move { if keep { DownloadAnswer::Keep } else { DownloadAnswer::Refuse } })
    }

    fn ask_user(&self, q: UserRequest) -> Answer<UserAnswer> {
        let done = self.v["ask_user"] == "done";
        self.note(format!("ask_user on {}", q.session));
        Box::pin(async move { if done { UserAnswer::Done } else { UserAnswer::Declined } })
    }
}

pub(crate) struct Web {
    pub(crate) mgr: Arc<WebManager>,
    script: Arc<ScriptAnswers>,
    runtime: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Web {
    pub(crate) fn start(script: &Path, app: &App) -> R<Web> {
        let v: Value = serde_json::from_slice(&std::fs::read(script)?)?;
        let script = Arc::new(ScriptAnswers { v, asked: Mutex::new(Vec::new()) });
        let dir = tempfile::Builder::new().prefix("partnerit-w-").tempdir()?;
        let runtime = dir.path().join("web");
        let mut settings = WebSettings::new(&runtime, dir.path().join("known-web-certificates"));
        settings.user_id = Some("user-test-driver".into());
        let mgr = WebManager::new(app.audit.clone(), script.clone(), settings);
        mgr.set_approvals(app.approvals.clone());
        mgr.set_incident_sink(app.incidents.clone());
        partnerit_web_tools::register_tools(app.host.registry(), &mgr).map_err(|e| format!("register the web tools: {e:?}"))?;
        Ok(Web { mgr, script, runtime, _dir: dir })
    }

    /// Ends every session and reports what is left (profiles and download directories).
    pub(crate) async fn finish(self) -> Value {
        let ended = self.mgr.end_all("test driver finished").await;
        let left = |d: &str| std::fs::read_dir(self.runtime.join(d)).map(|d| d.count()).unwrap_or(0);
        json!({
            "ended": ended, "asked": self.script.asked.lock().unwrap().clone(),
            "profiles_left": left("profiles"), "download_dirs_left": left("downloads"),
        })
    }
}
