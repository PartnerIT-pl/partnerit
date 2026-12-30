//! Answers to a menu that a program shows in the terminal: which entry a typed `5` selects, and whether that entry is risky.
//!
//! Appliances (firewalls, storage, consoles) log in to a menu whose entries reset, reboot or halt the machine. For the guard's
//! patterns `5` is harmless text, and the original typed it without a question. Deliberate difference (job-8wgj): the entry's
//! words are read from the screen, and an answer that selects a risky one is held for the person's approval, with those words
//! in the hold. The judgement is by words, for any menu; no product's menu is known by name.
//!
//! What it does not see: an entry chosen with the arrow keys and Enter, a menu that has left the screen (then the hold says that
//! the words could not be read), and entries whose words say nothing of what they do. The guard is against mistakes.

use partnerit_classify::guard::label_guard;
use partnerit_term_proto::TypedInput;
use regex::Regex;
use std::sync::LazyLock;

/// Words of an entry that changes, stops or cuts off something. Beside the rule for the buttons of a graphical interface.
/// `enable` too: a menu names a switch by what it does next, or by both (`Enable/Disable`).
static RISKY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(re-?set|re-?boot|re-?root|re-?start|re-?load|halt|shut ?down|power ?(off|down|cycle)|factory|defaults?|delete|remove|erase|wipe|purge|clear|destroy|",
        r"format|re-?install|install|uninstall|disable|enable|stop|kill|restore|roll ?back|revert|recover|update|upgrade|downgrade|single[ -]user|",
        r"usuń|usuwanie|skasuj|wyczyść|zresetuj|przywróć|przywracanie|uruchom ponownie|wyłącz|włącz|zatrzymaj|zamknij system|zaktualizuj|aktualizacja|sformatuj)\b",
        r"|\b(assign|set|change|configure|edit)\b.*\b(interfaces?|ip|address|network|password|vlans?)\b"
    ))
    .expect("risky entries")
});

/// The start of an entry: `5) `, `5. `, `[5] `, `(5) `, `5 - `, `5: `, `Y/y: `.
static HEAD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^\s*[│|]?\s*|\s{2,}|[│|]\s*)[\[(]?([0-9]{1,3}|[A-Za-z](?:/[A-Za-z])?)(?:[\])][.:]?|[.:]| -)\s+").expect("menu entries"));

/// The last line of a menu asks for a choice.
static ASKS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(options?|choice|choose|selection|select|menu|item|wybierz|wybór|opcj[aęi]|pozycj[aęi])\b[^$#%]*[:>?\])]\s*$").expect("menu questions"));

/// The entry taken by Enter alone: `Choice [5]: `.
static DEFAULT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\[(](?:default[ :=]*)?([0-9]{1,3}|[A-Za-z])[\])]\s*[:>?]?\s*$").expect("default entry"));

/// What an answer selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Selected {
    /// Its words are on the screen.
    pub read: bool,
    /// For the person and the agent: `menu entry 5: Reboot system`.
    pub says: String,
}

/// The entries of the menus on `lines`, top to bottom: the keys and the words.
fn entries(lines: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for l in lines {
        let heads: Vec<_> = HEAD.captures_iter(l).filter_map(|c| Some((c.get(0)?, c.get(2)?.as_str().to_string()))).collect();
        for (i, (head, key)) in heads.iter().enumerate() {
            let end = heads.get(i + 1).map_or(l.len(), |(next, _)| next.start());
            let words = l[head.end()..end].trim_matches(|c: char| c.is_whitespace() || matches!(c, '│' | '|'));
            if !words.is_empty() {
                out.push((key.clone(), words.to_string()));
            }
        }
    }
    out
}

/// The key as menus compare it: without zeros in front and without the signs around it.
fn key_of(answer: &str) -> Option<String> {
    let a = answer.trim().trim_end_matches([')', '.']);
    let ok = !a.is_empty() && (a.len() <= 3 && a.bytes().all(|b| b.is_ascii_digit()) || a.len() == 1 && a.bytes().all(|b| b.is_ascii_alphabetic()));
    ok.then(|| if a.len() > 1 { a.trim_start_matches('0').to_string() } else { a.to_string() }).map(|a| if a.is_empty() { "0".into() } else { a })
}

fn is_key(entry: &str, key: &str) -> bool {
    entry == key || entry.split('/').any(|k| k.eq_ignore_ascii_case(key))
}

/// The risky entry that one of `answers` selects in the menu on `lines` (the visible screen; the terminal is not at a shell
/// prompt), or the first one whose words are not there although the last line asks for a choice.
fn selected(lines: &[String], answers: &[String]) -> Option<Selected> {
    let all = entries(lines);
    let menu = all.len() >= 2;
    let last = lines.iter().rev().find(|l| !l.trim().is_empty()).map(String::as_str).unwrap_or_default();
    let asks = ASKS.is_match(last);
    let mut unread = None;
    for a in answers {
        let default = a.trim().is_empty().then(|| DEFAULT.captures(last).map(|c| c[1].to_string())).flatten();
        let Some(key) = default.or_else(|| key_of(a)) else { continue };
        // The exact letter first: `S` and `s` may be two entries. The lowest one: an earlier menu may still be on the screen.
        let of = |same: &dyn Fn(&str) -> bool| all.iter().rev().find(|(k, _)| same(k)).filter(|_| menu);
        match of(&|k| k == key).or_else(|| of(&|k| is_key(k, &key))) {
            Some((_, words)) if RISKY.is_match(words) || label_guard(words, false).is_err() => {
                return Some(Selected { read: true, says: format!("menu entry {key}: {words}") });
            }
            Some(_) => {}
            None if asks && !matches!(key.as_str(), "y" | "Y" | "n" | "N" | "q" | "Q") => {
                unread.get_or_insert(Selected { read: false, says: format!("menu entry {key}: its words could not be read from the screen, so it is not known what it does") });
            }
            None => {}
        }
    }
    unread
}

/// What `typed` selects. Judged are this call's text and the same after what earlier calls left on the line: a menu that acts on one
/// key has taken the earlier ones, and one that reads lines has not.
///
/// `full_screen`: a full-screen program drew the lines. Its letters are commands of its own (`d` in a pager), whatever list the
/// text it shows has, so only numbers are judged there.
pub(crate) fn selects(lines: &[String], full_screen: bool, typed: &TypedInput) -> Option<Selected> {
    let own = typed.shown().replace(" <Enter>", "\n").replace("<Enter>", "\n");
    let whole = format!("{}{own}", typed.pending());
    let mut answers: Vec<String> = Vec::new();
    for t in [&own, &whole] {
        // Without a line end the text itself is the answer of a menu that acts on one key.
        answers.extend(t.strip_suffix('\n').unwrap_or(t).split('\n').map(str::to_string));
    }
    if !typed.ends_a_line() {
        answers.retain(|a| !a.trim().is_empty());
    }
    if full_screen {
        answers.retain(|a| a.trim().starts_with(|c: char| c.is_ascii_digit()));
    }
    selected(lines, &answers)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MENU: &str = "\
*** Welcome to the test appliance ***

 0) Logout / Disconnect SSH            9) pfTop
 1) Assign Interfaces                 10) Filter Logs
 2) Set interface(s) IP address       11) Restart GUI
 3) Reset admin account and password  12) PHP shell
 4) Reset to factory defaults         13) Update from console
 5) Reboot system                     14) Enable/Disable sshd
 6) Halt system                       15) Restore recent configuration
 7) Ping host                         16) Restart PHP-FPM
 8) Shell

Enter an option: ";

    fn on(screen: &str, answer: &str) -> Option<Selected> {
        selected(&screen.lines().map(str::to_string).collect::<Vec<_>>(), &[answer.to_string()])
    }

    #[test]
    fn risky_entries_of_a_menu_are_held_by_their_words() {
        for (key, words) in [
            ("3", "Reset admin account and password"),
            ("4", "Reset to factory defaults"),
            ("5", "Reboot system"),
            ("05", "Reboot system"),
            ("6", "Halt system"),
            ("11", "Restart GUI"),
            ("13", "Update from console"),
            ("14", "Enable/Disable sshd"),
            ("15", "Restore recent configuration"),
            ("16", "Restart PHP-FPM"),
            ("1", "Assign Interfaces"),
            ("2", "Set interface(s) IP address"),
        ] {
            let s = on(MENU, key).unwrap_or_else(|| panic!("{key}"));
            assert_eq!((s.read, s.says.split_once(": ").unwrap().1), (true, words), "{key}");
        }
        for key in ["0", "7", "8", "9", "10", "12", " 8 ", "y", "ls", "", "192.0.2.1"] {
            assert_eq!(on(MENU, key), None, "{key}");
        }
    }

    #[test]
    fn the_second_question_of_a_reboot_is_read_too() {
        let s = format!("{MENU}5\n\nThe appliance will reboot.\nDo you want to proceed?\n\n    Y/y: Reboot normally\n    R/r: Reroot (Stop processes, remount disks)\n    S: Reboot into Single User Mode (requires console access!)\nEnter an option: ");
        for key in ["y", "Y", "R", "r", "S", "s"] {
            assert_eq!(on(&s, key).map(|s| s.read), Some(true), "{key}");
        }
        assert_eq!(on(&s, "n"), None);
        assert_eq!(on(&s, "8"), None);
    }

    #[test]
    fn other_forms_of_menus_and_no_menu() {
        for menu in ["1. Status\n2. Reboot\nChoice: ", "[1] Status\n[2] Reboot\n> ", "(1) Status  (2) Reboot\nSelect: ", "1 - Status\n2 - Reboot\nOption? ", "│ 1) Status │\n│ 2) Uruchom ponownie │\nWybierz: ", "1: Status\n2: Delete all\n"] {
            assert!(on(menu, "2").is_some() && on(menu, "1").is_none(), "{menu}");
        }
        // Enter takes the entry in brackets.
        assert!(on("1) Status\n2) Reboot\nChoice [2]: ", "").is_some());
        assert!(on("1) Status\n2) Reboot\nChoice [1]: ", "").is_none());
        // The lowest menu counts.
        assert!(on("1) Reboot\n2) Halt\nChoice: 9\n1) Status\n2) Logs\nChoice: ", "1").is_none());
        // One numbered line is no menu, and an ordinary question asks for no entry.
        for text in ["step 2) Reboot\nContinue? ", "Days to keep: ", "Overwrite the file [y/n] "] {
            assert!(on(text, "2").is_none() && on(text, "y").is_none(), "{text}");
        }
    }

    #[test]
    fn an_entry_that_cannot_be_read_says_so() {
        let s = on("some output\nEnter an option: ", "5").unwrap();
        assert!(!s.read && s.says.contains("could not be read"), "{s:?}");
        assert!(!on(MENU, "42").unwrap().read);
        assert_eq!(on("Enter an option: ", "n"), None);
    }
}
