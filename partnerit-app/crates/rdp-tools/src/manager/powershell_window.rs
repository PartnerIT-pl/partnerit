//! The window's side of a session's PowerShell worker (job-0mrf): its state for the sessions panel, starting it, the
//! person's commands and passwords in it, and handing it back to the agents without them. The bookkeeping is in
//! [`crate::powershell`].
//!
//! Everything here follows the control the session already has (the pause of an agent's session, the custody of the
//! person's own one); there is no second lock. A command of the person passes no approval gate: the gate is for agents.
//! The records carry the job, the person and the exit code, not the text: as in the person's own SSH session, what a
//! person types is not recorded (design job-w646.1, 6.3).

use super::*;
use crate::powershell::{Lost, Page, State, Status};

/// The longest command of the person, bytes.
pub const MAX_PERSON_COMMAND: usize = 64 * 1024;
/// How long the person's start waits for an agent's action to end.
const PERSON_LOCK_WAIT: Duration = Duration::from_secs(5);
/// How long the files of a person's command are still looked for after its PowerShell ended or stopped answering.
const LATE_END: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 60 });

impl RdpManager {
    fn named(&self, name: &str) -> Result<Arc<RdpSession>, Fail> {
        self.by_name(name).ok_or_else(|| Fail::new(code::NOT_AVAILABLE, "no_session", format!("There is no RDP session '{}'.", shown(name))))
    }

    pub(super) fn powershell_status(&self, s: &RdpSession) -> Status {
        let mut st = s.ps.status();
        if st.state == State::NotStarted && matches!(s.rdp.drive_status(), DriveStatus::Refused(_) | DriveStatus::NotConfigured) {
            st.reason = Some("no_drive");
        }
        st
    }

    /// The commands of a session's PowerShell ([`PowerShell::page`]) and its state, for the window.
    pub fn powershell_view(&self, name: &str, after: Option<u64>, limit: Option<usize>) -> Result<(Status, Page), Fail> {
        let s = self.named(name)?;
        Ok((self.powershell_status(&s), s.ps.page(after, limit)))
    }

    /// Changes with every change of a PowerShell command, in any session.
    pub fn powershell_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.ps_changes.subscribe()
    }

    /// Every session and the number of the last change of its commands.
    pub fn powershell_revisions(&self) -> Vec<(String, u64)> {
        self.all().into_iter().map(|s| (s.name(), s.ps.revision())).collect()
    }

    /// The agents' side of [`crate::powershell::PowerShell::submit`].
    pub(super) fn agents_turn(&self, s: &RdpSession, who: &ConversationId) -> Result<(), Fail> {
        self.still(s, who)?;
        self.not_paused(s)
    }

    fn persons_turn(&self, s: &RdpSession) -> Result<(), Fail> {
        self.connected(s)?;
        if self.person_controls(s) {
            return Ok(());
        }
        Err(Fail::new(code::BUSY, "not_paused", "You do not have control of this session any more. Nothing was sent.").with("session", json!(s.name())))
    }

    /// The control has gone from the person to the agents: the person's commands that still wait do not run, and the
    /// person's passwords go at once when nothing runs (the check before an agent's command is
    /// [`RdpManager::without_passwords`]).
    pub(super) fn powershell_to_agents(&self, s: &Arc<RdpSession>) {
        s.ps.sweep(Side::Person, None);
        // Behind a command that runs it would only keep the action lock from the agents for as long as it waits.
        if !s.ps.has_passwords() || s.ps.status().state != State::Idle {
            return;
        }
        let (Some(m), s) = (self.me.upgrade(), s.clone()) else { return };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let Ok(_g) = m.action(&s).await else { return };
                let turn = || if m.person_controls(&s) { Err(Fail::new(code::BUSY, "paused", "")) } else { Ok(()) };
                let done = s.ps.forget_passwords(&turn).await;
                m.record_worker(&s, None, json!({"what": "passwords removed", "confirmed": matches!(done, Ok(true))}));
            });
        }
    }

    /// Before an agent's command: no password of the person is in PowerShell. When the person used one, or the worker does
    /// not confirm the removal, it is replaced; the note for the agent says so. `locked`: the caller has the action lock.
    pub(super) async fn without_passwords(&self, s: &RdpSession, who: &ConversationId, locked: bool) -> Result<Option<String>, Fail> {
        if !s.ps.has_passwords() {
            return Ok(None);
        }
        let _g = if locked { None } else { Some(self.action(s).await?) };
        let turn = || self.agents_turn(s, who);
        turn()?;
        if !s.ps.passwords_used() && s.ps.forget_passwords(&turn).await? {
            return Ok(None);
        }
        // Twice: nobody asked for this start, and a busy desktop can open its Run window after the line was typed (seen once in
        // eleven starts on the test VM of job-0mrf, just after its boot).
        let mut st = WorkerState::NotRunning;
        for _ in 0..2 {
            turn()?;
            st = match self.type_start(s, None).await {
                Ok(starting) => self.wait_started(s, None, starting, self.settings.worker_wait).await,
                Err(st) => st,
            };
            if st.running() || matches!(st, WorkerState::NotEntered(_)) {
                break;
            }
        }
        turn()?;
        if !st.running() {
            return Err(Fail::new(
                code::NOT_AVAILABLE,
                "no_worker",
                format!("The person had put a password into this PowerShell, so a new PowerShell worker was started; it is not running ({}). Nothing was sent. Take a screenshot, then start it: tmux_rdp_worker with action start.", st.describe()),
            )
            .with("session", json!(s.name())));
        }
        Ok(Some("NOTE: this is a new PowerShell: the earlier one was ended because a password of the person may still have been in it. Its current directory, variables and modules are gone.".into()))
    }

    /// The person starts the worker from the window, also in the place of one that runs or hangs: the steps of
    /// `tmux_rdp_worker` (Win+R types into the desktop), so only while the person may send input. Returns when it runs.
    pub async fn user_powershell_start(&self, name: &str, by: &str) -> Result<(), Fail> {
        let s = self.named(name)?;
        self.connected(&s)?;
        if self.settings.worker == WorkerStart::Disabled {
            return Err(Fail::new(code::NOT_AVAILABLE, "worker_disabled", "The PowerShell worker is disabled in this application."));
        }
        if self.powershell_status(&s).reason == Some("no_drive") {
            return Err(Fail::new(code::NOT_AVAILABLE, "no_drive", "The server did not accept the shared drive, and PowerShell gets its commands through it. A policy of the server may forbid drives."));
        }
        let typed = {
            let person = self.user_may_act(&s, "the start of PowerShell").await?;
            // An agent's `exec` keeps the lock until its command ends or its time runs out, and a command that hangs is
            // why the person starts a new PowerShell. The person has control, so that call sends nothing, and because it has the
            // lock nobody else does. Its job is lost with the start, and that ends the call (`run_job`).
            let _g = if s.ps.agent_job_runs() {
                None
            } else {
                Some(tokio::time::timeout(PERSON_LOCK_WAIT, s.action.lock()).await.map_err(|_| {
                    Fail::new(code::BUSY, "locked", "Another action on this session has not ended yet. Nothing was sent; try again in a moment.").with("session", json!(s.name()))
                })?)
            };
            self.persons_turn(&s)?;
            let typed = self.type_start(&s, Some(by)).await;
            drop(person);
            typed
        };
        let st = match typed {
            Ok(starting) => self.wait_started(&s, Some(by), starting, self.settings.worker_wait.max(Duration::from_secs(25))).await,
            Err(st) => st,
        };
        self.connected(&s)?;
        if !st.running() {
            let text = match &st {
                WorkerState::NotEntered(why) => format!("PowerShell was not started: {why}. Look at the desktop."),
                _ => "PowerShell did not report. Look at the desktop: it may be locked or show a sign-in window, or a policy may block scripts from \\\\tsclient.".to_string(),
            };
            return Err(Fail::new(code::NOT_AVAILABLE, "worker_not_started", text)
            .with("session", json!(s.name())));
        }
        Ok(())
    }

    /// The person's command in the session's PowerShell, behind what already waits there. Returns the job at once; the
    /// command is followed in [`RdpManager::powershell_view`]. It has no time limit.
    pub async fn user_powershell_run(&self, name: &str, by: &str, command: &str) -> Result<String, Fail> {
        let s = self.named(name)?;
        if command.trim().is_empty() {
            return Err(Fail::usage("The command is empty."));
        }
        if command.len() > MAX_PERSON_COMMAND || command.contains('\0') {
            return Err(Fail::new(code::USAGE, "bad_command", format!("A command may have at most {MAX_PERSON_COMMAND} bytes and no null characters. Nothing was sent.")).with("max_bytes", json!(MAX_PERSON_COMMAND)));
        }
        let _person = self.user_may_act(&s, "a command").await?;
        self.connected(&s)?;
        self.person_worker(&s).await?;
        if s.ps.person_jobs() >= powershell::MAX_PERSON_JOBS {
            return Err(Fail::new(code::BUSY, "too_many_commands", format!("{} of your commands still wait or run. Nothing was sent.", powershell::MAX_PERSON_JOBS)));
        }
        let id = worker::new_person_job_id();
        let text = guard::written(command);
        let job = Job { id: &id, by: By::Person(by.to_string()), side: Side::Person, label: None, kind: Kind::Command, shown: &text, listed: true };
        s.ps.submit(job, powershell::PERSON_OWNER, command, &|| self.persons_turn(&s))?;
        s.ctx.note_person_input();
        record_with(&self.audit, &s.ctx.user_context(), &s.name(), "rdp_exec_sent", json!({"job": id, "by": "user", "user": by}));
        if let Some(m) = self.me.upgrade() {
            let (s, id, by) = (s.clone(), id.clone(), by.to_string());
            tokio::spawn(async move { m.follow_person_job(&s, &id, &by).await });
        }
        Ok(id)
    }

    async fn person_worker(&self, s: &RdpSession) -> Result<(), Fail> {
        let st = s.share.alive().await;
        if st.running() {
            return Ok(());
        }
        Err(Fail::new(code::NOT_AVAILABLE, "no_worker", format!("PowerShell is not running in this session ({}). Start it first. Nothing was sent.", st.describe())).with("session", json!(s.name())))
    }

    /// Waits for the end of the person's command, keeps its output for the view and removes its files. A PowerShell that was
    /// replaced may still finish the command, so its files are waited for; one that ended gets [`LATE_END`]. After that time the files
    /// of a silent one go too, and what it still writes later goes as it comes, until the session ends.
    async fn follow_person_job(&self, s: &RdpSession, id: &str, by: &str) {
        let _watched = Watched { s, id };
        let (mut content, mut abandoned) = (None, false);
        let mut lost: Option<(Instant, Lost)> = None;
        loop {
            if s.ended() {
                return;
            }
            if s.ps.not_run(id) {
                record_with(&self.audit, &s.ctx.user_context(), &s.name(), "rdp_exec_abandoned", json!({"job": id, "ran": false, "by": "user", "user": by}));
                return;
            }
            // Before the look for the end file: a worker that ended by itself wrote that first.
            if lost.is_none() {
                lost = s.ps.lost(id).map(|how| (Instant::now(), how));
            }
            let end = match s.share.done(id) {
                Ok(None) => None,
                // On Windows the file exists before its content (spike pitfall 14).
                Ok(Some(t)) if worker::strip_bom(&t).trim().is_empty() && content.get_or_insert_with(Instant::now).elapsed() < worker::DONE_CONTENT_WAIT => None,
                Ok(Some(t)) => Some(Some(worker::parse_done(&t))),
                Err(_) => Some(None),
            };
            if let Some(exit_code) = end {
                let out = s.share.output(id);
                s.share.erase(id);
                let red = partnerit_secrets::redact(out.as_ref().map_or("", |o| o.text.as_str())).text;
                s.ps.finished(id, exit_code, out.as_ref().map(|o| (red.as_str(), o.cut_from)));
                let bytes = out.as_ref().map(|o| o.cut_from.unwrap_or(o.text.len() as u64));
                record_with(&self.audit, &s.ctx.user_context(), &s.name(), "rdp_exec_result", json!({"job": id, "exit_code": exit_code, "output_bytes": bytes, "by": "user", "user": by}));
                return;
            }
            if let Some((_, how)) = lost.filter(|(since, how)| *how != Lost::Replaced && since.elapsed() >= LATE_END) {
                s.share.erase(id);
                if std::mem::replace(&mut abandoned, true) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                record_with(&self.audit, &s.ctx.user_context(), &s.name(), "rdp_exec_abandoned", json!({"job": id, "ran": true, "by": "user", "user": by}));
                if how == Lost::Ended {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(if lost.is_some() { 1000 } else { 300 })).await;
        }
    }

    /// The person's password in a variable of the session's PowerShell ([`PowerShell::set_password`]). The record has the
    /// variable's name, nothing of the value.
    pub async fn user_powershell_password(&self, name: &str, by: &str, variable: &str, account: Option<&str>, password: &Secret) -> Result<(), Fail> {
        let s = self.named(name)?;
        // Not kept through the wait, as for a command: the check is made again with every job.
        drop(self.user_may_act(&s, "a password").await?);
        self.connected(&s)?;
        self.person_worker(&s).await?;
        s.ctx.note_person_input();
        let r = s.ps.set_password(by, variable, account, password, &|| self.persons_turn(&s)).await;
        let shown_name = if powershell::valid_variable(variable) { variable } else { "(not a valid name)" };
        let mut data = json!({"what": if r.is_ok() { "password set" } else { "password not set" }, "variable": shown_name, "with_account": account.is_some()});
        if let Err(f) = &r {
            data["reason"] = json!(f.kind);
        }
        self.record_worker(&s, Some(by), data);
        r
    }
}
