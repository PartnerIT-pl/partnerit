//! What is on a session's screen: the text screenshot (job-yz55), a login that ends in a program instead of a shell, and the proof
//! of a shell's prompt (job-8wgj; `partnerit_term_proto`'s `proof.rs`).
//!
//! # A login without a shell
//!
//! Appliances start a menu instead of a shell. The original waited for a shell prompt until its limit and said that it was waiting
//! for the user. Here such a login is over, and the session has the state `NO_SHELL`: its screen can be read, keys and answers
//! go to the program, and everything that needs a shell is refused until one is there.
//!
//! Text may only be typed once `ssh` asks nothing more itself. Known by two things together: `ssh`, started with
//! `LogLevel=VERBOSE`, has written its line `Authenticated to <host> …`, which it does when the authentication is over; and no
//! question of `ssh` or `su` is open in the password window. A server could write such a line into its banner. That gains it
//! nothing: `ssh`'s own questions never read the terminal (`SSH_ASKPASS_REQUIRE=force`), so what is typed reaches that server
//! in any case. A connection shared with another `ssh` (`ControlMaster`) has no such line; it stays `CONNECTING` until a shell
//! prompt is recognised, as before.

use super::*;
use crate::shield::SCREEN_LEAD_LINES;
use partnerit_term_proto::{reads_like_a_question, Highlight, ScreenModel, ScreenView};
use partnerit_tool_common::command::asks_for_password;

/// Longest `wait_s` of `tmux_ssh_capture`.
pub(crate) const MAX_STILL_WAIT: Duration = Duration::from_secs(30);
/// No output for this long: the screen is finished.
const STILL: Duration = Duration::from_millis(300);
/// Longest wait for that after input.
const SETTLE: Duration = Duration::from_secs(2);
/// How long a login's last line stands unchanged before it is taken for a program that waits.
const WAITS: Duration = Duration::from_secs(3);
/// The same when a call finds the login in that state.
const WAITS_SHORT: Duration = Duration::from_millis(1500);
const LOOK: Duration = Duration::from_millis(250);

/// The options of an agent's session, for [`login_line`].
pub(super) const VERBOSE: [&str; 2] = ["-o", "LogLevel=VERBOSE"];

/// `Authenticated to web01 ([192.0.2.7]:22) using "password".`, `… (via proxy) …`.
pub(super) fn login_line() -> regex::bytes::Regex {
    regex::bytes::Regex::new(r#"(?m)^(?:\x1b\[[0-9;?]*[A-Za-z])*Authenticated to \S+ \((?:\[[^\]]+\]:\d+|via proxy)\)(?: using "[^"]*")?\.\r*$"#).expect("login line")
}

/// `ssh`'s own last lines at that level: no reason of a failure.
pub(super) fn is_transfer_line(line: &str) -> bool {
    line.starts_with("Transferred: sent ") || line.starts_with("Bytes per second: sent ") || line.starts_with("Authenticated to ")
}

/// What a terminal that is not at a free prompt shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Showing {
    FullScreen,
    Password,
    Question,
    /// A line waits at the cursor that is no known prompt.
    Line,
    /// Output, or nothing.
    Output,
}

impl Showing {
    fn of(s: &SshSession, m: &ScreenModel) -> Showing {
        if m.full_screen() {
            return Showing::FullScreen;
        }
        let last = m.last_nonblank_line();
        if asks_for_password(&last) {
            return Showing::Password;
        }
        match m.waiting_line().filter(|l| !l.trim().is_empty()) {
            Some(l) if reads_like_a_question(&l) || s.term.is_question(m) => Showing::Question,
            Some(_) => Showing::Line,
            None => Showing::Output,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Showing::FullScreen => "full_screen_program",
            Showing::Password => "password_question",
            Showing::Question => "question",
            Showing::Line => "unrecognised_line",
            Showing::Output => "output",
        }
    }

    /// What it means and what to do next.
    fn says(self) -> &'static str {
        match self {
            Showing::FullScreen => "A full-screen program has the terminal. Look at it with tmux_ssh_capture, press one key at a time with tmux_ssh_keys and look at the screen in each answer; leave it with its own key (often q or F10).",
            Showing::Password => "A program asks for a password. Only the user answers that, in the session's terminal: ask them, and do not ask for the value.",
            Showing::Question => "A program waits for an answer (a question or a menu). Read it with tmux_ssh_capture, answer with tmux_ssh_send_raw (text and Enter) or tmux_ssh_keys.",
            Showing::Line => "The last line is not a shell prompt the application knows: a command that is still running, or a shell with an unusual prompt. Look with tmux_ssh_capture. When you see that a shell waits for a command there, call tmux_ssh_prompt with that line: it finds out with a harmless test.",
            Showing::Output => "A command is running, or nothing has been written yet. Look with tmux_ssh_capture, wait, or stop the command with tmux_ssh_keys C-c.",
        }
    }
}

impl SshSession {
    /// Whether `ssh` has finished the authentication (see the module).
    pub(super) fn logged_in(&self) -> bool {
        self.term.login_seen() && !self.question_open()
    }

    /// Whether a question of `ssh` or `su` is open in the password window.
    fn question_open(&self) -> bool {
        self.launch.lock().unwrap_or_else(|p| p.into_inner()).as_ref().is_some_and(AskpassLaunch::question_open)
    }

    /// The login ended in a program, and no shell has been found since.
    pub(super) fn without_shell(&self) -> bool {
        self.phase() == Phase::Connecting && self.no_shell.load(Ordering::SeqCst)
    }

    /// The lines on which a program's menu may stand, while the terminal is not at a free prompt, and whether a full-screen
    /// program drew them. Of a session with the person's earlier screen only the lines after the baseline.
    pub(super) fn menu_lines(&self) -> Option<(Vec<String>, bool)> {
        let (free, full, rows) = self.term.with_model(|m| (self.term.is_free_now(m), m.full_screen(), usize::from(m.size().1)));
        if free {
            return None;
        }
        let lines = if self.person.is_some() || self.term.is_person_origin() { self.person_lines() } else { self.term.with_model(|m| m.visible_lines()) };
        Some((lines[lines.len().saturating_sub(rows)..].to_vec(), full))
    }

    /// Whether the login's screen shows something that waits, unchanged for `for_`: a line at the cursor or a full-screen program
    /// (which may go on drawing). Not a shell prompt and not the forced password change, which have their own ways.
    async fn waits_for(&self, for_: Duration) -> bool {
        let look = || {
            self.term.with_model(|m| {
                let there = m.is_live() && !self.term.is_free_now(m) && !password_change_screen(&model_tail(m, 8));
                match (there, m.page(), m.waiting_line().filter(|l| !l.trim().is_empty())) {
                    (true, Some(page), _) => Some((page, 0, String::new())),
                    (true, None, Some(line)) => Some((m.generation(), m.line_now() + 1, line)),
                    _ => None,
                }
            })
        };
        let Some(first) = look() else { return false };
        let until = Instant::now() + for_;
        while Instant::now() < until {
            tokio::time::sleep(LOOK).await;
            if !self.logged_in() || look().as_ref() != Some(&first) {
                return false;
            }
        }
        true
    }

    /// Ends when the login is over and a program waits instead of a shell.
    pub(super) async fn program_waits(&self) {
        loop {
            if self.logged_in() && self.waits_for(WAITS).await {
                return;
            }
            tokio::time::sleep(LOOK).await;
        }
    }

    /// The same for a call that comes later. Remembers it.
    pub(super) async fn finds_program(&self) -> bool {
        if !self.no_shell.load(Ordering::SeqCst) && self.logged_in() && self.waits_for(WAITS_SHORT).await {
            self.no_shell.store(true, Ordering::SeqCst);
        }
        self.without_shell()
    }

    /// Keys during a login: before `ssh` has said that it is over, only when something on the screen waits for them, so that a menu
    /// that appears later does not get an answer that nobody could judge.
    pub(super) fn refuse_early_keys(&self, keys: &[String]) -> Result<(), Fail> {
        let only_stops = keys.iter().all(|k| matches!(k.as_str(), "C-c" | "C-d" | "C-\\"));
        if self.phase() != Phase::Connecting || only_stops || self.logged_in() {
            return Ok(());
        }
        let waits = self.term.with_model(|m| m.full_screen() || m.waiting_line().is_some_and(|l| !l.trim().is_empty()));
        if waits && !self.question_open() {
            return Ok(());
        }
        Err(Fail::new(code::NOT_READY, "connecting", format!("Session '{}' is still logging in and nothing on its screen waits for keys. Nothing was sent.", self.name()))
            .with("session", json!(self.name()))
            .with("state", json!("CONNECTING"))
            .pending(format!("NOT SENT — session '{}' is still logging in.", self.name()), Some(format!("Next: check the state with tmux_ssh_status (session '{}').", self.name()))))
    }
}

/// Lets the case of the last line be compared: a repeated line may have lost its blanks and the symbols of a private font.
fn plain(line: &str) -> String {
    let shown = line.chars().filter(|c| !matches!(*c as u32, 0xe000..=0xf8ff | 0xf0000..=0x10fffd));
    shown.collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ")
}

impl SshManager {
    /// The fields that tell a full-screen program, a question and a running command apart.
    pub(super) fn showing(&self, s: &SshSession, v: &mut Value) {
        let (showing, full) = s.term.with_model(|m| (Showing::of(s, m), m.full_screen()));
        v["showing"] = json!(showing.as_str());
        v["full_screen"] = json!(full);
        v["next"] = json!(showing.says());
    }

    /// The answer about a session whose login ended in a program.
    pub(super) fn no_shell_state(&self, s: &SshSession) -> Value {
        let mut v = json!({
            "session": s.name(), "state": "NO_SHELL", "target": s.target.label(), "last_line": s.shown_last_line(&self.incidents, "last_line"),
            "message": "The login is finished, but no shell prompt was recognised: a program of the server (a menu, a question, a full-screen program) or a shell with an unusual prompt is on the screen. tmux_ssh_capture, tmux_ssh_keys and tmux_ssh_send_raw work; run, start, su and the job tools are refused until a shell is there. When the menu has an entry for a shell, choose it: a prompt that is recognised finishes the login by itself.",
        });
        self.showing(s, &mut v);
        v
    }

    /// The same as the refusal of a call that needs a shell.
    pub(super) fn no_shell(&self, s: &SshSession) -> Fail {
        let v = self.no_shell_state(s);
        let text = format!("REFUSED: session '{}' is logged in, but there is no shell on its screen that the application knows. Nothing was sent. {}", s.name(), v["next"].as_str().unwrap_or_default());
        let mut f = Fail::new(code::NOT_READY, "no_shell", text);
        for k in ["session", "state", "last_line", "showing", "full_screen"] {
            f = f.with(k, v[k].clone());
        }
        f
    }

    /// A login that ended in a program: recorded once, with what is known about the host.
    pub(super) async fn login_without_shell(&self, s: &Arc<SshSession>) {
        s.no_shell.store(true, Ordering::SeqCst);
        if s.told_opened.swap(true, Ordering::SeqCst) {
            return;
        }
        self.read_evidence(s, None).await;
        event(&self.audit, &s.ctx, Event::SessionOpened { transport: "ssh".into() });
        let showing = s.term.with_model(|m| Showing::of(s, m)).as_str();
        record(&self.audit, &s.ctx, "ssh_connected", json!({"target": s.target.destination(), "port": s.target.port, "without_shell": true, "showing": showing}));
    }

    /// Asks the workspace gate again about a session that it judged without the machine's name, once a shell has told it.
    pub(super) async fn judge_again(&self, s: &Arc<SshSession>) -> Result<(), Fail> {
        if s.phase() != Phase::Ready || !s.judge_again.load(Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(who) = s.passage.opener().cloned() {
            if let Some(gate) = self.gate.of(&who) {
                self.identify(&gate, s, &who).await?;
            }
        }
        s.judge_again.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// The fields of a screenshot (see [`SshManager::capture`]).
    ///
    /// The search for secrets reads the whole text with the history above it, as for the tail. Its hits are then put on the rows, so
    /// that a row without one is exactly the row on the screen and the cursor and the highlights stay true. When the two do not
    /// give the same text, the redacted text is shown without them.
    pub(super) fn picture(&self, s: &SshSession, who: &ConversationId, sh: &mut Shield) -> Result<Value, TermError> {
        let v = s.term.view(SCREEN_LEAD_LINES, s.baseline_for(who))?;
        let red = s.ctx.redact_screen(&v.text);
        let (rows, highlights, hits) = place(&v, &red);
        let screen = sh.redacted("screen", partnerit_secrets::Redaction { text: rows.join("\n"), hits });
        let mut out = json!({
            "session": s.name(), "screen": screen, "size": {"columns": v.cols, "rows": v.rows},
            "cursor": {"row": v.cursor.0, "column": v.cursor.1, "visible": v.cursor_visible},
            "full_screen": v.full_screen, "alternate_screen": v.alternate_screen,
            "highlighted": highlights.iter().map(|h| match &h.text {
                Some(t) => json!({"row": h.row, "columns": format!("{}-{}", h.from, h.to), "text": t, "shown_as": h.how}),
                None => json!({"row": h.row, "shown_as": h.how}),
            }).collect::<Vec<_>>(),
        });
        if v.more_highlights > 0 {
            out["more_highlighted"] = json!(v.more_highlights);
        }
        Ok(out)
    }

    /// The screen after `keys` / `send_raw`: of a full-screen program the finished page, otherwise the last `n` lines.
    /// `was_full`: a full-screen program ran before the input.
    pub(super) async fn after_typing(&self, s: &SshSession, who: &ConversationId, sh: &mut Shield, was_full: bool, own: &str, n: usize) -> Value {
        // A page that a program just left may end in a row that looks like a prompt.
        if was_full || !s.term.with_model(|m| s.term.is_free_now(m)) {
            s.term.still(STILL, SETTLE).await;
        }
        if s.term.with_model(|m| m.full_screen()) {
            if let Ok(v) = self.picture(s, who, sh) {
                return v;
            }
        }
        let screen = self.input_screen(s, who, sh, own, n);
        json!({"session": s.name(), "alternate_screen": s.term.with_model(|m| m.alternate_screen()), "full_screen": s.term.with_model(|m| m.full_screen()), "screen": screen})
    }

    /// The agent says that the last line is a shell's prompt: the application finds out (`tmux_ssh_prompt`). The word alone
    /// decides nothing; it only starts the test, after everything that can be seen without typing was checked.
    pub async fn prompt(&self, who: &ConversationId, name: Option<&str>, line: &str) -> Result<Value, Fail> {
        let s = self.resolve(who, name)?;
        let sh = self.shield(&s, who, "tmux_ssh_prompt");
        let r = self.in_turn(&s, who, "tmux_ssh_prompt", self.prompt_on(&s, who, line)).await;
        let mut r = r;
        if let Ok(v) = &mut r {
            if v["first"] == json!(true) {
                self.add_knowledge(who, v).await;
            }
            if let Some(m) = v.as_object_mut() {
                m.remove("first");
            }
        }
        self.done(sh, r).map(|v| self.after_send(&s, v))
    }

    async fn prompt_on(&self, s: &Arc<SshSession>, who: &ConversationId, line: &str) -> Result<Value, Fail> {
        let refuse = |kind: &'static str, text: String| Err(Fail::new(code::NOT_READY, kind, format!("REFUSED: {text} Nothing was typed.")).with("session", json!(s.name())));
        self.refuse_if_paused(s, who, "tmux_ssh_prompt")?;
        s.term.refuse_if_held().map_err(|e| self.term_error(s, e).with("session", json!(s.name())))?;
        let t = self.lease(s, who, Duration::from_secs(60))?;
        if s.phase() == Phase::Closed || s.term.with_model(|m| matches!(m.status(), ModelStatus::Closed(_))) {
            self.ensure_ready(s).await?;
        }
        if s.phase() == Phase::Connecting && !s.logged_in() {
            return Err(self.connecting(s));
        }
        if asks_for_password(&s.last_line()) {
            return refuse("prompt_not_proven", "the last line asks for a password. Only the user answers that, in the session's terminal; ask them, and do not ask for the value.".into());
        }
        if s.question_open() {
            return refuse("prompt_not_proven", "the user is answering a question in the password window.".into());
        }
        let shown = s.shown_last_line(&self.incidents, "last_line");
        if plain(&shown).is_empty() || plain(&shown) != plain(line) {
            let mut f = refuse("prompt_not_proven", "`line` is not the last line of the screen now. Look again with tmux_ssh_capture; when a shell waits there, call this with the line as it is shown.".into());
            if let Err(f) = &mut f {
                f.data["last_line"] = json!(shown);
            }
            return f;
        }
        let op = self.operation(s).await?;
        s.ctx.note_send();
        let proof = s.term.prove_prompt().await;
        let proof = match proof {
            Ok(p) => p,
            Err(e) => return Err(self.term_fail(s, e).await),
        };
        record(&self.audit, &s.ctx, "ssh_prompt_proven", json!({"shell": proof.shell}));
        let first = s.phase() == Phase::Connecting;
        let mut notes = t.notes.clone();
        if first {
            drop(op);
            self.finish_connecting(s).await?;
            self.judge_again(s).await?;
        } else {
            s.ctx.set_internal(true);
            let r = s.term.run(":", RunOptions::default()).await;
            s.ctx.set_internal(false);
            drop(op);
            match r {
                Ok(o) => s.note_identity(&o.identity),
                Err(e) => return Err(self.term_fail(s, e).await),
            }
        }
        notes.extend(proof.notes);
        Ok(json!({
            "session": s.name(), "state": "READY", "target": s.target.label(), "identity": s.identity(), "shell": proof.shell, "first": first,
            "message": "A shell answered: the session is ready for tmux_ssh_run, and this prompt is recognised from now on.", "notes": notes,
        }))
    }
}

/// A highlight as it is shown: without its text and place where the row has a secret.
struct Shown {
    row: u16,
    from: u16,
    to: u16,
    how: String,
    text: Option<String>,
}

const HIDDEN: &str = "(rows from before this conversation had the session are not shown)";

/// The rows of `v` with the markers of `red` in place of the secrets, the highlights, and the hits that are on the shown rows.
fn place(v: &ScreenView, red: &partnerit_secrets::Redaction) -> (Vec<String>, Vec<Shown>, Vec<partnerit_secrets::RedactedHit>) {
    let mut hits: Vec<_> = red.hits.iter().filter(|h| h.original.start <= h.original.end && h.original.end <= v.text.len()).collect();
    hits.sort_by_key(|h| h.original.start);
    let mut rebuilt = String::new();
    let mut at = 0;
    let whole = hits.len() == red.hits.len()
        && hits.iter().all(|h| {
            let ok = h.original.start >= at && v.text.is_char_boundary(h.original.start) && v.text.is_char_boundary(h.original.end);
            if ok {
                rebuilt.push_str(&v.text[at..h.original.start]);
                rebuilt.push_str(&h.marker());
                at = h.original.end;
            }
            ok
        });
    if whole {
        rebuilt.push_str(&v.text[at..]);
    }
    if !whole || rebuilt != red.text {
        if v.screen.iter().any(|r| r.hidden) {
            return (vec![HIDDEN.into()], Vec::new(), Vec::new());
        }
        let lines: Vec<&str> = red.text.lines().collect();
        return (lines[lines.len().saturating_sub(v.screen.len())..].iter().map(|l| l.to_string()).collect(), Vec::new(), red.hits.clone());
    }
    let (mut rows, mut touched) = (Vec::new(), Vec::new());
    let mut used = vec![false; hits.len()];
    for r in &v.screen {
        if r.hidden {
            let told = rows.iter().any(|r| r == HIDDEN);
            rows.push(if !told && !v.text[r.range.clone()].trim().is_empty() { HIDDEN.to_string() } else { String::new() });
            touched.push(false);
            continue;
        }
        let (mut out, mut at, mut any) = (String::new(), r.range.start, false);
        for (i, h) in hits.iter().enumerate().filter(|(_, h)| h.original.start < r.range.end && h.original.end > r.range.start) {
            any = true;
            out.push_str(&v.text[at..h.original.start.max(at)]);
            // On its first shown row; the others have only lost their part.
            if !std::mem::replace(&mut used[i], true) {
                out.push_str(&h.marker());
            }
            at = h.original.end.min(r.range.end);
        }
        out.push_str(&v.text[at..r.range.end]);
        rows.push(out);
        touched.push(any);
    }
    while rows.last().is_some_and(|r| r.trim().is_empty()) {
        rows.pop();
    }
    let show = |h: &Highlight| {
        let clean = !touched[usize::from(h.row) - 1];
        Shown { row: h.row, from: h.from, to: h.to, how: h.how.clone(), text: clean.then(|| h.text.clone()) }
    };
    let highlights = v.highlights.iter().map(show).collect();
    let hits = hits.into_iter().zip(used).filter(|(_, u)| *u).map(|(h, _)| h.clone()).collect();
    (rows, highlights, hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_term_proto::ScreenOptions;

    fn view(cols: u16, rows: u16, bytes: &[u8]) -> ScreenView {
        let mut m = ScreenModel::new(cols, rows, ScreenOptions::default());
        m.repaint(b"");
        m.feed(bytes);
        m.view(100)
    }

    /// A visibly fake token, built from parts so that the source holds no secret-shaped literal.
    fn fake_token() -> String {
        ["gh", "p_", "FaKe0ExAmPlE1q7W9z2X", "FaKe0ExAmPlE1q7W"].concat()
    }

    #[test]
    fn a_secret_leaves_neither_its_row_nor_its_highlight() {
        let t = fake_token();
        // The first is wrapped over two rows, the second is highlighted.
        let v = view(30, 8, format!("\x1b[?1049h\x1b[2;1Htoken {t}\x1b[5;1Hplain\x1b[6;1H\x1b[7mk {}\x1b[m", &t[..]).as_bytes());
        let red = partnerit_secrets::RedactionContext::new().redact(&v.text);
        let (rows, high, hits) = place(&v, &red);
        let all = rows.join("\n");
        assert!(rows[1].starts_with("token [REDACTED:github-token:1]") && rows[4] == "plain" && rows[5].starts_with("k ghp_[REDACTED:github-token:"), "{rows:?}");
        for part in [&t[4..14], &t[20..30], &t[30..]] {
            assert!(!all.contains(part) && high.iter().all(|h| h.text.as_deref().is_none_or(|t| !t.contains(part))), "{rows:?}");
        }
        assert_eq!((hits.len(), high.first().map(|h| h.text.is_none())), (2, Some(true)));
        // Hidden rows give neither text nor a finding.
        let mut v = v;
        v.screen[1].hidden = true;
        v.screen[2].hidden = true;
        let (rows, _, hits) = place(&v, &red);
        assert!(!rows.join("\n").contains("token [") && hits.len() == 1, "{rows:?}");
    }

    #[test]
    fn the_login_line_is_sshs_own() {
        let re = login_line();
        for l in [
            "Authenticated to 127.0.0.1 ([127.0.0.1]:2222) using \"password\".\r\n",
            "motd\r\nAuthenticated to web01 ([2001:db8::1]:22) using \"publickey\".\r\n",
            // As the terminal gets it: ssh ends its lines with CR LF, and the terminal adds a CR.
            "Authenticated to web01 ([192.0.2.1]:22) using \"password\".\r\r\n",
            "Authenticated to web01 (via proxy) using \"publickey\".\r\n",
            "Authenticated to old ([192.0.2.1]:22).\r\n",
        ] {
            assert!(re.is_match(l.as_bytes()), "{l}");
        }
        for l in ["Authenticated to web01\r\n", "You are Authenticated to web01 ([192.0.2.1]:22) using \"x\".\r\n", "Permission denied\r\n"] {
            assert!(!re.is_match(l.as_bytes()), "{l}");
        }
    }

    #[test]
    fn a_repeated_line_is_compared_without_blanks_and_private_symbols() {
        assert_eq!(plain("\u{e0b0} web01  ~ :: "), plain("web01 ~ ::"));
        assert_ne!(plain("web01 ~ ::"), plain("web02 ~ ::"));
    }
}
