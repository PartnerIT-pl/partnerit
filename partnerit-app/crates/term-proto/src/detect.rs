//! Awaiting-input detection: port of `pane_awaiting_input` (`tmux.sh:686-718`) with the original expressions.
//!
//! Sending a command while a program waits for an answer would type it into that prompt; in the worst case the
//! text of the command lands in a password field and in the server's logs. The decision is made in three steps,
//! in the original order:
//!
//! 1. the alternate screen is active: a full-screen program (less, vim, top, htop) runs. Added by the port: one that draws its page
//!    on the main screen counts too ([`ScreenModel::full_screen`]);
//! 2. the last non-blank line matches [`INTERACTIVE_PATTERNS`] (case-insensitive): password, login, MFA, `[y/n]`,
//!    pager, shell continuation prompt;
//! 3. positive check: the terminal is free only when the last non-blank line ends like a shell prompt
//!    ([`DEFAULT_PROMPT_RE`]). A list of "busy" patterns can never be complete.
//!
//! A line that as a whole is an ordinary prompt with the account, the host or a path is no question, whatever words
//! those names contain (`SHELL_PROMPT_RE`).
//!
//! Two additions of the port, in [`classify_screen`]: a prompt with a right-hand part (zsh `RPROMPT`) is judged by the
//! text left of the cursor, and the unusual prompts of [`crate::prompts`] are known by their shape and the cursor.
//!
//! The foreground process (`terminal.get`, the counterpart of tmux's `#{pane_current_command}`) is deliberately
//! *not* part of this decision. The original never consulted it here (its comment: over SSH it is always `ssh`, so
//! it says nothing about the remote side), and the core polls it only about twice a second, so right after a
//! command starts or ends it is stale. It is reported next to the decision as data ([`PaneReport::foreground`])
//! for the caller that knows what should run in the terminal (the SSH layer checks for `ssh` there, as
//! `in_remote_shell` did).

use regex::Regex;

use crate::screen::ScreenModel;

/// `INTERACTIVE_PATTERNS` of `tmux.sh:696`. Matched case-insensitively against the last non-blank line. The Polish
/// words (`hasło`, `dotknij`, `naciśnij`) stay: they are prompts of programs in a Polish locale.
///
/// Deliberate difference: the zsh continuation prompt. zsh's default `PS2` is `%_> `, the stack of open parser
/// states, so it can name several (`dquote cmdsubst> ` after `echo "$(`) and states the original did not list
/// (`bquote> `, `cursh> `, `cmdand> `, `if> `, `math> `, `case> `, ...). The original's
/// `^(dquote|quote|then|for|while|cmdsubst|pipe|heredoc)> ` missed those, and since they end in `> ` the free-prompt
/// expression took them for a prompt: the next command would have been typed into the unfinished one. Found by the
/// shell matrix (`tests/shells.rs`). Here every state name zsh prints (`cmdnames` in zsh's `Src/prompt.c`) is
/// accepted, one or more of them.
pub const INTERACTIVE_PATTERNS: &str = r"(password|hasł[oa]|passphrase|username|login[: ]|user name|token|verification code|one-?time|otp|2fa|touch|dotknij|\(yes/no|\[y/n\]|\[n/y\]|\[yn\]|\(y/n\)|\(n/y\)|\[yes/no\]|\? *$|sure you want to|are you sure|press enter|naciśnij|--more--|\(END\)|^:$|^>+ $|^((for|while|repeat|select|until|if|then|else|elif|math|cond|cmdor|cmdand|pipe|errpipe|foreach|case|function|subsh|cursh|array|quote|dquote|bquote|cmdsubst|mathsubst|elif-then|heredoc|heredocd|brace|braceparam|always) )*(for|while|repeat|select|until|if|then|else|elif|math|cond|cmdor|cmdand|pipe|errpipe|foreach|case|function|subsh|cursh|array|quote|dquote|bquote|cmdsubst|mathsubst|elif-then|heredoc|heredocd|brace|braceparam|always)> )";

/// Default of `PROMPT_RE` (`tmux.sh:700`): a prompt character (`# $ % > ❯ »`) and optional blanks at the end of
/// the line. `AI_TMUX_PROMPT_RE` overrode it in the original; here it is [`PromptPatterns::new`]'s argument.
pub const DEFAULT_PROMPT_RE: &str = r"[#$%>❯»][[:space:]]*$";

/// A last line that as a whole is an ordinary shell prompt naming the account, the host or a path: `[adm@otp01 ~]$ `,
/// `adm@login:/etc# `, `user@host ~ % `, `(venv) adm@token-srv:~$ `, `otp01:~ # `.
///
/// Deliberate difference from the original (job-9xkx): its question words are searched anywhere in the line, so a host,
/// an account or a directory called for example `otp01`, `login` or `passwords` made every prompt a question, and the
/// session was never ready. The whole line must have the shape: the names first, and the prompt character directly after
/// the path. A question that names an account (`adm@db01's password: `, `Password for adm@db01: `) does not have it.
/// Without an account the path must start with `~` or `/`.
const SHELL_PROMPT_RE: &str = concat!(
    r"^(?:\([^()\s]+\) ?)*(?:",
    r"\[[\w.+\\-]+@[\w.-]+(?:[ :][^\[\]]*)?\]",
    r"|\[[\w.-]+[ :][~/][^\[\]]*\]",
    r"|[\w.+\\-]+@[\w.-]+(?::[^\s:]*| [~/][^\s:]*)?",
    r"|[\w.-]+:[~/][^\s:]*",
    r") ?[#$%>❯»]\s*$",
    // zsh's `user@host directory % ` names the directory alone; with `>` that could be a program's question.
    r"|^[\w.+\\-]+@[\w.-]+ [^\s:>]+ ?[#$%]\s*$"
);

/// The compiled expressions.
#[derive(Debug, Clone)]
pub struct PromptPatterns {
    interactive: Regex,
    prompt: Regex,
    shell_prompt: Regex,
}

impl PromptPatterns {
    /// `prompt_re` replaces [`DEFAULT_PROMPT_RE`] for an unusual prompt (the original's `AI_TMUX_PROMPT_RE`).
    pub fn new(prompt_re: Option<&str>) -> Result<PromptPatterns, regex::Error> {
        Ok(PromptPatterns {
            // `grep -Eqi`: case-insensitive.
            interactive: Regex::new(&format!("(?i){INTERACTIVE_PATTERNS}"))?,
            // `grep -Eq`: case-sensitive.
            prompt: Regex::new(prompt_re.unwrap_or(DEFAULT_PROMPT_RE))?,
            shell_prompt: Regex::new(SHELL_PROMPT_RE)?,
        })
    }

    pub fn is_interactive(&self, line: &str) -> bool {
        self.interactive.is_match(line) && !self.shell_prompt.is_match(line)
    }

    pub fn is_prompt(&self, line: &str) -> bool {
        self.prompt.is_match(line)
    }
}

impl Default for PromptPatterns {
    fn default() -> Self {
        PromptPatterns::new(None).expect("built-in expressions compile")
    }
}

/// What the terminal is doing, as far as the screen shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneState {
    /// The last line ends like a shell prompt: a command may be typed.
    Free,
    /// A full-screen program runs (step 1).
    AlternateScreen,
    /// A program asks for an answer: password, login, confirmation, pager, continuation prompt (step 2).
    InteractivePrompt,
    /// The last line is not a prompt: a program runs in the foreground or the shell has not drawn its prompt yet
    /// (step 3).
    NotAtPrompt,
}

impl PaneState {
    /// `pane_awaiting_input` returned 0 ("awaiting") for everything except a free prompt.
    pub fn awaiting_input(self) -> bool {
        self != PaneState::Free
    }
}

/// The foreground process as `terminal.get` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundInfo {
    pub pid: u32,
    pub name: String,
    pub argv: Vec<String>,
}

/// The decision with what it was based on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaneReport {
    pub state: PaneState,
    pub alternate_screen: bool,
    pub last_line: String,
    /// Data for the caller; not used in the decision (see the module documentation). `None` when not asked for
    /// or when the terminal has finished.
    pub foreground: Option<ForegroundInfo>,
}

/// Port of `pane_awaiting_input`: the three steps of the module documentation.
pub fn classify(alternate_screen: bool, last_line: &str, patterns: &PromptPatterns) -> PaneState {
    if alternate_screen {
        return PaneState::AlternateScreen;
    }
    if patterns.is_interactive(last_line) {
        return PaneState::InteractivePrompt;
    }
    if patterns.is_prompt(last_line) {
        return PaneState::Free;
    }
    PaneState::NotAtPrompt
}

/// [`classify`] on a screen model, with the port's additions: a right-hand prompt, and the unusual prompts of
/// [`crate::prompts`].
///
/// Deliberate difference from the original (job-8vg.53): zsh's `RPROMPT` and one-line powerlevel10k prompts end the
/// line with the right-hand text, so step 3 never saw a prompt and every command was refused until the user wrote a
/// prompt expression. When the last line is not a prompt and the cursor's row has the shape of a prompt with a
/// right-hand part, the text left of the cursor is judged by the same three steps. The addition can only turn "not at
/// a prompt" into "free": a line the original takes for a question stays one, and a line it accepts (also through a
/// configured prompt expression that covers the right-hand part) is accepted as before.
pub fn classify_screen(m: &ScreenModel, patterns: &PromptPatterns) -> PaneState {
    let state = classify(m.full_screen(), &m.last_nonblank_line(), patterns);
    // The second addition (job-8wgj): the prompts of `crate::prompts`, which need the cursor to be told from other text.
    let unusual = |state: PaneState| if crate::prompts::unusual_prompt(m, state == PaneState::InteractivePrompt) { PaneState::Free } else { state };
    match state {
        PaneState::InteractivePrompt => return unusual(state),
        PaneState::NotAtPrompt => {}
        _ => return state,
    }
    match m.left_of_right_prompt() {
        Some(left) if classify(false, &left, patterns) == PaneState::Free => PaneState::Free,
        _ => unusual(state),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::ScreenOptions;

    /// A screen recorded as raw terminal bytes, fed through the model as live output would be.
    fn model(bytes: &[u8]) -> ScreenModel {
        let mut m = ScreenModel::new(80, 24, ScreenOptions::default());
        m.repaint(b"\x1b[H\x1b[2J");
        m.feed(bytes);
        m
    }

    /// Classifies such a screen.
    fn screen(bytes: &[u8]) -> PaneState {
        classify_screen(&model(bytes), &PromptPatterns::default())
    }

    /// What zsh draws for `PROMPT` = `left` and `RPROMPT` = `right` on the 80-column screen: the left prompt, a
    /// jump to the right-hand text, which ends one column before the edge, and a jump back.
    fn with_right_prompt(left: &str, right: &str) -> Vec<u8> {
        let (l, r) = (left.chars().count(), right.chars().count());
        let start = 79 - r;
        format!("{left}\x1b[{}C{right}\x1b[{}D", start - l, 79 - l).into_bytes()
    }

    #[test]
    fn a_right_hand_prompt_is_judged_left_of_the_cursor() {
        let prompt = with_right_prompt("user@host ~ % ", "[12:34:56]");
        let m = model(&prompt);
        assert_eq!(m.cursor(), (0, 14));
        assert!(m.last_nonblank_line().ends_with("[12:34:56]"));
        assert_eq!(m.left_of_right_prompt().as_deref(), Some("user@host ~ % "));
        assert_eq!(m.prompt_line(), "user@host ~ % ");
        // The original's three steps alone refuse it; the addition frees it.
        assert_eq!(classify(false, &m.last_nonblank_line(), &PromptPatterns::default()), PaneState::NotAtPrompt);
        assert_eq!(screen(&prompt), PaneState::Free);
        // Right-hand text that ends at the very edge (`ZLE_RPROMPT_INDENT=0`), and one with single blanks inside.
        assert_eq!(screen(b"host% \x1b[66C12:34:56\x1b[74D"), PaneState::Free);
        assert_eq!(screen(&with_right_prompt("\u{276f} ", "\u{2714} took 3s at 12:34:56")), PaneState::Free);
        // A prompt after earlier output, lower on the screen.
        let mut later = b"user@host ~ % ls\r\nfile-a  file-b\r\n".to_vec();
        later.extend(with_right_prompt("user@host ~ % ", "[12:34:57]"));
        assert_eq!(screen(&later), PaneState::Free);
    }

    #[test]
    fn a_right_hand_prompt_does_not_free_a_busy_or_asking_terminal() {
        let busy = |bytes: &[u8], what: &str| {
            let m = model(bytes);
            assert_ne!(classify_screen(&m, &PromptPatterns::default()), PaneState::Free, "{what}: {:?}", m.last_nonblank_line());
        };
        let prompt = with_right_prompt("user@host ~ % ", "[12:34:56]");
        let then = |more: &str| [prompt.clone(), more.as_bytes().to_vec()].concat();
        // A command was started: zsh leaves the right-hand text on the line, the cursor is on the next row.
        busy(&then("sleep 100\r\n"), "a running command");
        busy(&then("sleep 100\r\nhalf a line"), "a running command with output");
        // Text typed at the prompt, the cursor after it or moved back to its start.
        busy(&then("ls -la"), "typed text");
        busy(&then("ls -la\x1b[6D"), "typed text, cursor at its start");
        busy(&then("  ls\x1b[4D"), "typed text that starts with blanks, cursor at its start");
        // Text right of the cursor that does not reach the edge, or that sits right after the cursor.
        busy(b"user@host ~ % \x1b[20Cnote\x1b[24D", "text in the middle of the row");
        busy(b"user@host ~ % \x1b[1C[12:34:56]\x1b[11D", "no gap");
        // Something is drawn below the prompt row (a completion list).
        busy(&then("\x1b[s\r\nfile-a  file-b\x1b[u"), "a list below the prompt");
        // A question left of the cursor stays a question, whatever is on the right.
        for q in ["Continue? ", "Password: ", "Overwrite [y/n] > "] {
            let m = model(&with_right_prompt(q, "[12:34:56]"));
            assert_ne!(classify_screen(&m, &PromptPatterns::default()), PaneState::Free, "{q}");
        }
        // A line the original takes for a question is not re-judged: the right-hand text names a password.
        assert_eq!(screen(&with_right_prompt("user@host ~ % ", "[password vault]")), PaneState::InteractivePrompt);
        // A wrapped line is not a prompt row.
        let wrapped = format!("{}% \x1b[10C[12:34:56]\x1b[20D", "w".repeat(100));
        busy(wrapped.as_bytes(), "a wrapped line");
        // The alternate screen wins, as before.
        assert_eq!(screen(&[b"\x1b[?1049h".to_vec(), prompt.clone()].concat()), PaneState::AlternateScreen);
    }

    #[test]
    fn a_configured_prompt_expression_still_sees_the_whole_line() {
        let m = model(&with_right_prompt("user@host ~ % ", "[12:34:56]"));
        let whole = PromptPatterns::new(Some(r"%\s+\[[0-9:]+\]\s*$")).unwrap();
        assert_eq!(classify(false, &m.last_nonblank_line(), &whole), PaneState::Free);
        assert_eq!(classify_screen(&m, &whole), PaneState::Free);
        // An expression that matches neither the whole line nor the left part keeps the terminal busy.
        let other = PromptPatterns::new(Some(r"READY>$")).unwrap();
        assert_eq!(classify_screen(&m, &other), PaneState::NotAtPrompt);
    }

    #[test]
    fn free_prompts_of_several_shells_and_styles() {
        for p in [
            &b"bash-5.3$ "[..],
            b"\x1b[?2004hbash-5.3$ ",
            b"user@host:~/src$ ",
            b"\x1b[01;32muser@host\x1b[00m:\x1b[01;34m~\x1b[00m$ ",
            b"root@db01:/etc# ",
            b"[root@rocky ~]# ",
            b"$ ",
            b"# ",
            b"host% ",
            b"user@host ~ % ",
            b"\x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m                    \r \r\x1b[0m\x1b[27m\x1b[24m\x1b[Juser@host ~ % ",
            "\u{276f} ".as_bytes(),
            "~/src on main \u{276f} ".as_bytes(),
            "\u{bb} ".as_bytes(),
            b"PS C:\\> ",
            b"bash-5.3$    ",
        ] {
            assert_eq!(screen(p), PaneState::Free, "{:?}", String::from_utf8_lossy(p));
        }
        // A prompt after earlier output.
        assert_eq!(screen(b"$ ls\r\na b c\r\n$ "), PaneState::Free);
    }

    #[test]
    fn names_in_a_prompt_that_contain_a_question_word() {
        for p in [
            "[adm@login ~]$ ",
            "[adm@otp01 ~]$ ",
            "[root@token-srv ~]# ",
            "[adm@footprint ~]$ ",
            "[username@web01 ~]$ ",
            "[adm@web01 passwords]$ ",
            "[adm@web01 my login data]$ ",
            "[EXAMPLE\\adm@login etc]$ ",
            "adm@login:/etc/one-time$ ",
            "adm@otp01:~/token# ",
            "(venv) adm@token-srv:~$ ",
            "(base) [adm@login ~]$ ",
            "touch@mac01 ~ % ",
            "adm@mac01 tokens % ",
            "adm@otp01 ~> ",
            "otp01:~ # ",
            "[login ~]$ ",
        ] {
            assert_eq!(screen(p.as_bytes()), PaneState::Free, "{p:?}");
        }
    }

    #[test]
    fn a_question_that_names_an_account_or_a_path_stays_a_question() {
        for p in [
            "adm@otp01's password: ",
            "(adm@otp01) Password: ",
            "(adm@otp01) Verification code: ",
            "Password for adm@login: ",
            "Password for adm@login:# ",
            "Enter token for [adm@web01 ~]$ ",
            "[adm@web01 ~]$ Enter token: ",
            "[adm@web01 ~]$ password# ",
            "adm@web01: password> ",
            "adm@web01 password> ",
            "adm@web01 enter token > ",
            "[token required]# ",
            "password:# ",
            "dquote> ",
        ] {
            assert_eq!(screen(p.as_bytes()), PaneState::InteractivePrompt, "{p:?}");
        }
    }

    #[test]
    fn programs_waiting_for_input() {
        for p in [
            &b"[sudo] password for admin: "[..],
            "[sudo] hasło użytkownika admin: ".as_bytes(),
            "HASŁO: ".as_bytes(),
            b"admin@db01's password: ",
            b"Enter passphrase for key '/home/u/.ssh/id_ed25519': ",
            b"Username for 'https://github.com': ",
            b"Password for 'https://u@github.com': ",
            b"login: ",
            b"Verification code: ",
            b"One-time password (OATH) for `u': ",
            b"Confirm user presence for key ECDSA-SK SHA256:abc\r\nTouch your security key",
            b"Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            b"Do you want to continue? [Y/n] ",
            b"Proceed [y/N]: ",
            b"Overwrite? (y/n) ",
            b"Is this ok [y/N]: ",
            b"Continue? ",
            b"Press ENTER to continue",
            b"line 1\r\nline 2\r\n--More--(42%)",
            b"(END)",
            b":",
            b"$ echo 'a\r\n> ",
            b"$ for i in 1 2\r\n>> ",
            b"% echo \"x\r\ndquote> ",
            b"% if true\r\nthen> ",
            b"% cat <<EOF\r\nheredoc> ",
            // zsh's `%_> ` beyond the original's list, as zsh 5.9 draws them (see INTERACTIVE_PATTERNS).
            b"% echo \"$(\r\ndquote cmdsubst> ",
            b"% echo `true\r\nbquote> ",
            b"% {\r\ncursh> ",
            b"% true &&\r\ncmdand> ",
            b"% if true\r\nif> ",
            b"% echo $((\r\nmath> ",
            b"% case x in\r\ncase> ",
            b"% f() {\r\nfunction> ",
            b"% for i in 1; do if true; then echo \"\r\nfor then dquote> ",
            b"Enter token: ",
        ] {
            assert_eq!(screen(p), PaneState::InteractivePrompt, "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn alternate_screen_wins() {
        // `less` on a long file shows only the file name in its status line: no text pattern would catch it.
        let less = b"$ less /etc/services\r\n\x1b[?1049h\x1b[22;0;0t\x1b[?1h\x1b=\rservices line 1\r\nservices line 2\r\n\x1b[7m/etc/services\x1b[27m\x1b[K";
        assert_eq!(screen(less), PaneState::AlternateScreen);
        // Back on the main screen at a prompt.
        let mut back = less.to_vec();
        back.extend_from_slice(b"\r\x1b[K\x1b[?1l\x1b>\x1b[?1049l\x1b[23;0;0t$ ");
        assert_eq!(screen(&back), PaneState::Free);
    }

    #[test]
    fn busy_and_unfinished_output() {
        for p in [
            &b"$ sleep 100\r\n"[..],
            b"$ read x\r\n",
            b"$ freebsd-update fetch\r\nPreparing to download files...",
            b"$ make\r\ncompiling 3/10",
            b"",
        ] {
            assert_eq!(screen(p), PaneState::NotAtPrompt, "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn continuation_prompt_without_the_space_is_a_prompt() {
        // Documents the dependence on the written space: a bare '>' is a prompt character for step 3.
        assert_eq!(screen(b"$ x\r\n>"), PaneState::Free);
    }

    #[test]
    fn custom_prompt_expression() {
        let p = PromptPatterns::new(Some(r"\]\s*$")).unwrap();
        assert_eq!(classify(false, "[db01 ~] ", &p), PaneState::Free);
        assert_eq!(classify(false, "bash$ ", &p), PaneState::NotAtPrompt);
    }

    #[test]
    fn awaiting_input_matches_the_original_return_value() {
        assert!(!PaneState::Free.awaiting_input());
        for s in [PaneState::AlternateScreen, PaneState::InteractivePrompt, PaneState::NotAtPrompt] {
            assert!(s.awaiting_input());
        }
    }
}
