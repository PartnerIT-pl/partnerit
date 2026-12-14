//! The window's side of the SSH transport (plan, "Remote cores and the jumphost", "Transports", SSH).
//!
//! - **The command.** The window runs the system `ssh` to the jumphost (`partnerit_link::process`): `ssh -T [options]
//!   <account>@<jumphost> partnerit-core stdio`, with the options of the core's entry. Agent forwarding and X11
//!   forwarding (off, untrusted or trusted) are the entry's settings and off unless it says so; the window passes no
//!   other forwarding.
//! - **Credentials.** `ssh`'s questions (the jumphost's password, a key's passphrase, a one-time code, the host key) go
//!   to the window's own askpass endpoint (`partnerit_ssh::AskpassService`) and from there to the page ([`Prompts`]);
//!   the answer travels only from the page's dialog through [`Prompts::answer`], the endpoint's socket and the program
//!   in askpass mode into `ssh`. The window stores none, and the page's events carry the question's text (which is
//!   public) and never an answer. The program in askpass mode is, for now, the core's executable found as the window
//!   finds the core ([`SshLinks::askpass_program`]); the separate helper `partnerit-askpass` is gone, and the window's
//!   own askpass mode comes with work package WP3 of `credential-handoff.md`.
//! - **Pairing.** The first link of a core that does not know the window's key pairs in the same SSH login:
//!   `partnerit-core stdio --pair-for <window key>` sends the core's pairing code before the link and the window pairs
//!   in that handshake (`partnerit_link::process`), so the person answers `ssh`'s questions once. A link after a break
//!   never pairs.
//!
//! The page's side (to be built by the designer): the event `ssh-link-prompt` `{id, core, kind, text, fingerprint,
//! purpose, yes_no}` (`core`: the id of the core on the list of cores whose link asks) shows a question and is answered with the command `ssh_link_prompt_answer {id, choice, value}`, `choice`
//! being `text` (with `value`), `yes`, `no` or `cancel`; the event `ssh-link-prompt-withdrawn` `{id}` takes the
//! question away (the login ended or gave up); `ssh-link-notice` `{kind, text}` is information only (for example a
//! security key waiting for a touch; with `core` too); `ssh_link_prompts_open` lists the questions open now.

use crate::core_link::PageError;
use partnerit_link::process::{self, Remote, Ssh};
use partnerit_link::{HandshakeError, Options, Questions, Secret, Welcomed, WindowEnd, WindowHello};
use partnerit_ssh::askpass::{AskpassConfig, AskpassService, NoAskpassObserver, PromptAnswer, PromptFuture, PromptRequest, PromptResponder};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tauri::State;
use tokio::sync::{oneshot, OnceCell};

/// How long a question waits for the person before the login is given up.
const ASK_TIME_LIMIT: Duration = Duration::from_secs(120);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where the questions go: the page's events, or a test's list.
pub type Emit = Arc<dyn Fn(&str, Value) + Send + Sync>;

struct Open {
    answer: oneshot::Sender<PromptAnswer>,
    shown: Value,
}

/// The questions of `ssh` the page answers.
pub struct Prompts {
    emit: Emit,
    open: Mutex<BTreeMap<u64, Open>>,
}

impl Prompts {
    pub fn new(emit: Emit) -> Arc<Prompts> {
        Arc::new(Prompts { emit, open: Mutex::new(BTreeMap::new()) })
    }

    /// The questions open now, as the page was shown them.
    pub fn open(&self) -> Vec<Value> {
        lock(&self.open).values().map(|o| o.shown.clone()).collect()
    }

    /// The person's answer to question `id`. A typed `value` goes only into the answer.
    ///
    /// The host key question (`host_key_unknown`) and its retry (`host_key_retry`, "Please type 'yes', 'no' or the
    /// fingerprint:", which `ssh` asks again after an answer it does not know) take the same choices, and the askpass
    /// helper turns `yes` and `no` into exactly those words. Checked on 2026-12-13 against OpenSSH 10.6p2 and a test
    /// sshd, with an askpass program that answered the first question with an invalid word: at the retry `yes` (in any
    /// case) and the host's fingerprint are accepted and the login goes on; `no` and an empty answer end it with `Host
    /// key verification failed`. So a `yes` or `no` answer is valid at the retry as it is at the first question.
    pub fn answer(&self, id: u64, choice: &str, value: Option<Secret>) -> Result<(), PageError> {
        let answer = match (choice, value) {
            ("text", Some(value)) => PromptAnswer::Text(value),
            ("yes", _) => PromptAnswer::Yes,
            ("no", _) => PromptAnswer::No,
            ("cancel", _) => PromptAnswer::Cancel,
            _ => return Err(PageError::new("invalid_arguments")),
        };
        let open = lock(&self.open).remove(&id).ok_or_else(|| PageError::new("question_not_found"))?;
        open.answer.send(answer).map_err(|_| PageError::new("question_not_found"))
    }
}

fn shown(req: &PromptRequest) -> Value {
    json!({
        "id": req.id,
        // The askpass launch of a link is registered under the core's id (`SshLinks::link`).
        "core": req.session,
        "kind": req.kind.as_str(),
        "text": req.text,
        "fingerprint": req.fingerprint,
        "purpose": req.purpose,
        "yes_no": req.kind.is_yes_no(),
    })
}

impl PromptResponder for Prompts {
    fn ask(&self, req: PromptRequest) -> PromptFuture {
        let (answer, wait) = oneshot::channel();
        let shown = shown(&req);
        lock(&self.open).insert(req.id, Open { answer, shown: shown.clone() });
        (self.emit)("ssh-link-prompt", shown);
        Box::pin(async move { wait.await.unwrap_or(PromptAnswer::Cancel) })
    }

    fn dismissed(&self, id: u64) {
        if lock(&self.open).remove(&id).is_some() {
            (self.emit)("ssh-link-prompt-withdrawn", json!({ "id": id }));
        }
    }

    fn notice(&self, req: &PromptRequest) {
        (self.emit)("ssh-link-notice", json!({ "core": req.session, "kind": req.kind.as_str(), "text": req.text }));
    }
}

/// The window's SSH links: the askpass endpoint (started with the first link) and the questions.
pub struct SshLinks {
    prompts: Arc<Prompts>,
    dir: PathBuf,
    /// The program `ssh` runs in askpass mode ([`SshLinks::askpass_program`]).
    askpass_program: PathBuf,
    /// The system `ssh`.
    program: OsString,
    service: OnceCell<Arc<AskpassService>>,
}

impl SshLinks {
    /// `dir` is a short path for the endpoint's socket; `askpass_program` the program `ssh` runs in askpass mode.
    pub fn new(emit: Emit, dir: PathBuf, askpass_program: PathBuf) -> Arc<SshLinks> {
        Arc::new(SshLinks { prompts: Prompts::new(emit), dir, askpass_program, program: "ssh".into(), service: OnceCell::new() })
    }

    /// The same with another program in place of `ssh` (a test's stand-in).
    #[cfg(test)]
    pub(crate) fn with_program(self: Arc<Self>, program: &str) -> Arc<SshLinks> {
        let this = Arc::try_unwrap(self).ok().expect("one owner");
        Arc::new(SshLinks { program: program.into(), ..this })
    }

    /// The program `ssh` runs in askpass mode. Until the window has its own askpass mode (work package WP3 of
    /// `credential-handoff.md`) it is the core's executable, found where the window finds the core
    /// (`crate::sidecar::locate`): the separate helper `partnerit-askpass` it replaced was found beside that core too,
    /// so a window without a core on its computer still cannot answer a password, as before.
    pub fn askpass_program() -> PathBuf {
        crate::sidecar::locate().unwrap_or_else(|_| PathBuf::from("/nonexistent").join(crate::sidecar::file_name()))
    }

    pub fn prompts(&self) -> &Arc<Prompts> {
        &self.prompts
    }

    async fn service(&self) -> Result<&Arc<AskpassService>, HandshakeError> {
        self.service
            .get_or_try_init(|| async {
                let cfg = AskpassConfig { dir: self.dir.clone(), program: self.askpass_program.clone(), ask_timeout: ASK_TIME_LIMIT };
                AskpassService::start(cfg, self.prompts.clone(), Arc::new(NoAskpassObserver))
            })
            .await
            .map_err(|e| HandshakeError::Refused { code: "ssh_askpass_unavailable".into(), message: format!("the window's endpoint for ssh's questions could not start: {e}") })
    }

    /// The system `ssh` (a test's stand-in in the tests).
    pub(crate) fn program(&self) -> &std::ffi::OsStr {
        &self.program
    }

    /// An askpass launch for another login of the window than a link's (the core's installation, `core_install`): its
    /// questions reach the page as `ssh-link-prompt` under `session`, as a link's do. The launch must live as long as
    /// the `ssh` that uses its environment.
    pub(crate) async fn askpass_launch(&self, session: &str, purpose: &str) -> Result<partnerit_ssh::askpass::AskpassLaunch, HandshakeError> {
        Ok(self.service().await?.register(session, purpose))
    }

    /// The link to the core `core` (its id on the list of cores) on the jumphost over the system `ssh`; `again` is a
    /// link after a break, which never pairs. A link is one `ssh` login (the first one pairs in it); its questions belong
    /// to one askpass launch, named by the core.
    pub async fn link(&self, core: &str, ssh: &Ssh, hello: &WindowHello<'_>, opts: Options, again: bool) -> Result<(Welcomed, WindowEnd, Questions), HandshakeError> {
        let service = self.service().await?;
        let launch = service.register(core, &format!("ssh {}", ssh.destination));
        let env = launch.env();
        let spawn = |remote: Remote| {
            let mut c = ssh.command(&self.program, remote);
            c.envs(&env);
            c
        };
        let x11 = ssh.x11.forwards();
        if again {
            process::link_paired_only(&spawn, hello, x11, opts).await
        } else {
            process::link(&spawn, hello, x11, opts).await
        }
    }
}

/// The person's answer to a question of `ssh` shown as `ssh-link-prompt`.
#[tauri::command]
pub fn ssh_link_prompt_answer(links: State<'_, Arc<SshLinks>>, id: u64, choice: String, value: Option<String>) -> Result<(), PageError> {
    links.prompts().answer(id, &choice, value.map(Secret::new))
}

/// The questions of `ssh` open now, so a page that subscribed late still shows them.
#[tauri::command]
pub fn ssh_link_prompts_open(links: State<'_, Arc<SshLinks>>) -> Vec<Value> {
    links.prompts().open()
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_ssh::askpass::PromptKind;

    fn request(id: u64, kind: PromptKind, text: &str) -> PromptRequest {
        PromptRequest { id, launch: 1, session: "ssh:op@jump".into(), purpose: "ssh op@jump".into(), kind, text: text.into(), fingerprint: None, conversation: None }
    }

    fn prompts() -> (Arc<Prompts>, Arc<Mutex<Vec<(String, Value)>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = log.clone();
        (Prompts::new(Arc::new(move |name, payload| lock(&sink).push((name.to_string(), payload)))), log)
    }

    #[tokio::test]
    async fn a_question_is_shown_without_an_answer_and_the_answer_reaches_ssh() {
        let (prompts, log) = prompts();
        let ask = prompts.ask(request(7, PromptKind::Password, "op@jump's password: "));
        assert_eq!(lock(&log)[0].0, "ssh-link-prompt");
        assert_eq!(lock(&log)[0].1["kind"], "password");
        assert_eq!(lock(&log)[0].1["core"], "ssh:op@jump", "the question names the core whose link asks");
        assert_eq!(prompts.open().len(), 1);
        prompts.answer(7, "text", Some(Secret::new("fake-password-0001"))).unwrap();
        match ask.await {
            PromptAnswer::Text(s) => assert_eq!(s.expose(), "fake-password-0001"),
            other => panic!("{other:?}"),
        }
        assert!(prompts.open().is_empty());
        assert!(!format!("{:?}", lock(&log)).contains("fake-password"), "the events carry no answer");
        assert_eq!(prompts.answer(7, "yes", None).unwrap_err().code, "question_not_found");
    }

    #[tokio::test]
    async fn a_host_key_question_is_answered_yes_or_no_and_a_dismissed_one_is_withdrawn() {
        let (prompts, log) = prompts();
        let ask = prompts.ask(request(1, PromptKind::HostKeyUnknown, "Are you sure you want to continue connecting (yes/no)? "));
        assert_eq!(lock(&log)[0].1["yes_no"], true);
        prompts.answer(1, "yes", None).unwrap();
        assert!(matches!(ask.await, PromptAnswer::Yes));
        let _gone = prompts.ask(request(2, PromptKind::Password, "p: "));
        prompts.dismissed(2);
        assert_eq!(lock(&log).last().unwrap().0, "ssh-link-prompt-withdrawn");
        assert!(prompts.open().is_empty());
        assert_eq!(prompts.answer(3, "maybe", None).unwrap_err().code, "invalid_arguments");
        let _ = prompts.ask(request(4, PromptKind::Password, "p: "));
        assert_eq!(prompts.answer(4, "text", None).unwrap_err().code, "invalid_arguments", "a typed answer carries its value");
    }

    #[tokio::test]
    async fn a_notice_is_information_only() {
        let (prompts, log) = prompts();
        prompts.notice(&request(5, PromptKind::Notice, "Confirm user presence for key ED25519-SK"));
        assert_eq!(lock(&log)[0], ("ssh-link-notice".to_string(), json!({ "core": "ssh:op@jump", "kind": "notice", "text": "Confirm user presence for key ED25519-SK" })));
        assert!(prompts.open().is_empty());
    }
    /// A stand-in for `ssh`: asks one question through the askpass program the way `ssh` does (and ends when the answer
    /// is wrong), then runs the core's end of the link in place of the remote command (the last argument). The remote
    /// command of a real `ssh` runs on another host without `ssh`'s environment; here it would inherit the askpass
    /// selector and refuse to run, so the stand-in drops it first. The remote command itself runs (`sh` finds the core,
    /// `partnerit_link::process::Remote::command`): the core it finds is a wrapper that adds the test's directories.
    fn fake_ssh(dir: &std::path::Path, core: &std::path::Path, state: &std::path::Path, data: &std::path::Path) -> PathBuf {
        let bin = dir.join("remote-bin");
        std::fs::create_dir_all(&bin).unwrap();
        let wrapper = bin.join("partnerit-core");
        std::fs::write(&wrapper, format!("#!/bin/sh\n[ \"$1\" = stdio ] || exit 126\nexec '{}' \"$@\" --state-dir '{}' --data-dir '{}'\n", core.display(), state.display(), data.display())).unwrap();
        std::fs::set_permissions(&wrapper, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let script = format!(
            "#!/bin/sh\n\
             for a; do last=$a; done\n\
             [ \"$SSH_ASKPASS_REQUIRE\" = force ] || exit 7\n\
             answer=$(\"$SSH_ASKPASS\" \"op@jump's password: \") || exit 5\n\
             [ \"$answer\" = fake-password-0001 ] || exit 6\n\
             unset PARTNERIT_ASKPASS_MODE\n\
             PATH='{bin}':$PATH exec sh -c \"$last\"\n",
            bin = bin.display(),
        );
        let path = dir.join("ssh");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        path
    }

    /// A program the build installed in `sidecars/bin` (`<name>-<target triple>`). A test binary has no sidecar next to
    /// it, so `crate::sidecar::locate` cannot find the core here; the test fails with the way to build it instead of
    /// passing without testing anything.
    fn sidecar(name: &str) -> PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../sidecars/bin");
        let prefix = format!("{name}-");
        let found = std::fs::read_dir(&dir).ok().and_then(|d| d.flatten().map(|e| e.path()).find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(&prefix))));
        found.unwrap_or_else(|| panic!("no {name} in {}: build it first (sidecars/build-core.sh for the core, the sidecars' build scripts for the helpers)", dir.display()))
    }

    /// The whole of the window's side against a real core: every login asks its question through the askpass endpoint
    /// (the answer reaches `ssh`, no event carries it); the first link starts the core, pairs in its own login and reads
    /// the welcome, so the person is asked once; a link after a break is refused for an unpaired key and reaches the
    /// same core for a paired one.
    #[tokio::test]
    async fn the_first_link_pairs_over_the_login_and_a_link_after_a_break_does_not() {
        // The core's executable is also the askpass program (see `SshLinks::askpass_program`).
        let core = sidecar("partnerit-core");
        let base = tempfile::Builder::new().prefix("pit-sl-").tempdir_in("/tmp").unwrap();
        let (state, data) = (base.path().join("s"), base.path().join("d"));
        let stand_in = fake_ssh(base.path(), &core, &state, &data);
        let events = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let sink = events.clone();
        let links = SshLinks::new(Arc::new(move |name, payload| lock(&sink).push((name.to_string(), payload))), base.path().join("a"), core.clone()).with_program(stand_in.to_str().unwrap());
        // The person: answers a question when it is shown.
        let person = links.prompts().clone();
        let answering = tokio::spawn(async move {
            loop {
                if let Some(id) = person.open().first().and_then(|q| q["id"].as_u64()) {
                    person.answer(id, "text", Some(Secret::new("fake-password-0001"))).unwrap();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let key = partnerit_link::WindowKeyPair::generate().unwrap();
        let hello = WindowHello { id: "w-test", key: &key, resume: None, desktop: None };
        let ssh = Ssh { destination: "op@jump.test".into(), options: vec![], forward_agent: false, x11: process::X11Mode::Off };

        let asked = || lock(&events).iter().filter(|(name, _)| name == "ssh-link-prompt").count();
        let refused = links.link("ssh:op@jump.test", &ssh, &hello, Options::default(), true).await.unwrap_err();
        assert_eq!(refused.code(), "window_key_not_accepted", "a link after a break never pairs: {refused}");
        assert_eq!(asked(), 1, "one login, one question");
        let (first, end, _q) = links.link("ssh:op@jump.test", &ssh, &hello, Options::default(), false).await.expect("the first link pairs in its login");
        assert!(first.paired, "the key was paired");
        assert_eq!(asked(), 2, "the first pairing asks the person once");
        assert_eq!(first.transport, partnerit_link::Transport::Ssh, "stdio states the transport");
        let instance = first.core.instance.clone();
        end.close();
        let (second, end, _q) = links.link("ssh:op@jump.test", &ssh, &hello, Options::default(), true).await.expect("a paired key links again");
        assert!(!second.paired);
        assert_eq!(second.core.instance, instance, "the same core");
        end.close();
        let (third, end, _q) = links.link("ssh:op@jump.test", &ssh, &hello, Options::default(), false).await.expect("a first link of a paired key");
        assert!(!third.paired, "a first link of a key the core accepts does not pair again");
        assert!(partnerit_link::CodeFile::in_dir(&state).current().unwrap().is_none(), "no pairing code was issued for a key the core accepts");
        assert_eq!(third.core.instance, instance);
        end.close();
        assert_eq!(asked(), 4, "a question per login");

        answering.abort();
        let asked = lock(&events).clone();
        assert!(asked.iter().all(|(_, p)| p["kind"] == "password" || p["id"].is_u64()), "{asked:?}");
        assert!(!format!("{asked:?}").contains("fake-password"), "no event carries an answer");
        let stopped = std::process::Command::new(&core).arg("stop").arg("--state-dir").arg(&state).status().unwrap();
        assert!(stopped.success());
    }
}
