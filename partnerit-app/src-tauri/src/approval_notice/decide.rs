//! When a notification about held commands is shown and withdrawn, and what it says. Pure: no desktop, no clock of its
//! own, so every rule is unit-tested.
//!
//! - A command is announced when it waits, the person is not in the window and it was not announced before (its core, that
//!   core's instance and its id name it, so a link that is resumed announces nothing again).
//! - Commands that start to wait together are announced together: the first waits [`SETTLE`] for the others, and after a
//!   notification the next one comes [`PERIOD`] later at the earliest. It names everything that waits by then and takes
//!   the place of the one before.
//! - A command that starts to wait while the person is in the window is never announced: the window shows it.
//! - The notification is withdrawn when none of the commands it stood for waits any more. While one of them does, it stays
//!   as it is: a corrected number would pop up again on most desktops.
//!
//! What a notification says comes from [`Waiting`], which has no field for the command: a notification centre keeps a
//! history and shows it on a locked screen.

use partnerit_i18n::{t, t_args, Locale};
use serde_json::Value;
use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

/// How long the first command waits for others that come with it.
pub const SETTLE: Duration = Duration::from_millis(700);
/// The shortest time between two notifications.
pub const PERIOD: Duration = Duration::from_secs(15);
/// How many announced commands are remembered; the core holds far fewer at a time.
const REMEMBERED: usize = 1024;
/// The longest name (a host, a core) in a notification, in characters.
const NAME_MAX: usize = 48;
/// How many places a notification names.
const PLACES_MAX: usize = 3;

/// One held command, by its core on the window's list, that core's instance and its id there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub core: String,
    pub instance: String,
    pub id: String,
}

/// A held command as far as a notification may know it: never its text, arguments or output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    pub key: Key,
    /// The host it is meant for (or its session's name); `None` for a command of the core's own computer.
    pub target: Option<String>,
}

impl Waiting {
    /// Reads a hold (`HoldView` of `crates/services`, the payload of the link question `approval`): its id and where it
    /// goes, nothing else.
    pub fn read(core: &str, instance: &str, hold: &Value) -> Option<Waiting> {
        let id = hold.get("id")?.as_str()?.to_string();
        let origin = hold.get("origin");
        let text = |key: &str| origin.and_then(|o| o.get(key)).and_then(Value::as_str);
        let target = match text("kind") {
            Some("web") => text("origin").map(host_of).or_else(|| text("session").map(String::from)),
            Some("ssh" | "rdp" | "vnc" | "console") => text("target").map(host_of).or_else(|| text("session").map(String::from)),
            // The agent's own shell runs on the core. The origin of another kind is a free text and is not shown.
            _ => None,
        };
        Some(Waiting { key: Key { core: core.into(), instance: instance.into(), id }, target: target.filter(|t| !t.is_empty()) })
    }
}

/// The host of `user@host:port` or of a page's origin: no account, no port, no path.
fn host_of(target: &str) -> String {
    let rest = target.split_once("://").map_or(target, |(_, r)| r.split(['/', '?', '#']).next().unwrap_or(r));
    // A serial port (`/dev/ttyUSB0`) has none of these parts and stays whole.
    let rest = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    if let Some((address, _)) = rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
        return address.to_string();
    }
    match rest.split_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host.to_string(),
        _ => rest.to_string(),
    }
}

/// A name from a session or a core, fit for a notification: one line, no control or direction characters, none of the
/// characters that start markup (the body of a Linux notification may be read as markup), and not longer than
/// [`NAME_MAX`].
pub fn plain_name(name: &str) -> String {
    let kept: String = name
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | '&' | '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}'))
        .collect();
    let kept = kept.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
    if kept.chars().count() <= NAME_MAX {
        return kept;
    }
    let mut cut: String = kept.chars().take(NAME_MAX - 1).collect();
    cut.push('…');
    cut
}

/// The text of a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub body: String,
    /// The words for what a click does, for a desktop that shows them.
    pub open: String,
}

/// The notification about `waiting`. `core_name`: the name of a core on the window's list (`None`: this computer's own);
/// `several`: more than one core is linked, so each place names its core.
pub fn note(waiting: &[Waiting], core_name: &dyn Fn(&str) -> Option<String>, several: bool, locale: Locale) -> Note {
    let mut places: Vec<String> = Vec::new();
    for w in waiting {
        let core = core_name(&w.key.core).map(|n| plain_name(&n)).filter(|n| !n.is_empty()).unwrap_or_else(|| t(locale, "notice.approval.local_core").to_string());
        let place = match w.target.as_deref().map(plain_name).filter(|n| !n.is_empty()) {
            Some(target) if several => format!("{target} ({core})"),
            Some(target) => target,
            None => core,
        };
        if !places.contains(&place) {
            places.push(place);
        }
    }
    let more = places.len() > PLACES_MAX;
    places.truncate(PLACES_MAX);
    let mut list = places.join(", ");
    if more {
        list.push_str(", …");
    }
    let title = match waiting.len() {
        1 => t(locale, "notice.approval.one").to_string(),
        n => t_args(locale, "notice.approval.many", &[("count", &n.to_string())]),
    };
    Note { title, body: t_args(locale, "notice.approval.where", &[("places", &list)]), open: t(locale, "notice.approval.open").to_string() }
}

/// What is to be done now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Show a notification about these commands, in the place of the one before.
    Show(Vec<Waiting>),
    /// Take the shown notification back.
    Withdraw,
}

#[derive(Debug, Default)]
pub struct Decider {
    /// The commands that are not to be announced (again), oldest first.
    done: VecDeque<Key>,
    /// The commands to be announced, and since when the first of them waits for the others.
    pending: BTreeSet<Key>,
    pending_since: Option<Instant>,
    last_shown: Option<Instant>,
    /// The commands the shown notification stands for; empty when none is shown.
    shown: BTreeSet<Key>,
}

impl Decider {
    /// Takes in everything that waits on every linked core now. `here`: the person is in the window. `on`: the setting.
    pub fn step(&mut self, now: Instant, waiting: &[Waiting], here: bool, on: bool) -> Option<Step> {
        let keys: BTreeSet<&Key> = waiting.iter().map(|w| &w.key).collect();
        // One that went before it was announced is forgotten, not done: after a break of its link it may be back.
        self.pending.retain(|k| keys.contains(k));
        for k in keys.iter().filter(|k| !self.done.contains(k)) {
            self.pending.insert((*k).clone());
        }
        if here || !on {
            for k in std::mem::take(&mut self.pending) {
                self.remember(k);
            }
        }
        if self.pending.is_empty() {
            self.pending_since = None;
        } else {
            self.pending_since.get_or_insert(now);
        }
        if self.due().is_some_and(|at| at <= now) {
            for k in std::mem::take(&mut self.pending) {
                self.remember(k);
            }
            self.pending_since = None;
            self.last_shown = Some(now);
            self.shown = waiting.iter().map(|w| w.key.clone()).collect();
            return Some(Step::Show(waiting.to_vec()));
        }
        if !self.shown.is_empty() && (!on || !self.shown.iter().any(|k| keys.contains(k))) {
            self.shown.clear();
            return Some(Step::Withdraw);
        }
        None
    }

    /// When the pending commands are to be announced, if any are.
    pub fn due(&self) -> Option<Instant> {
        let settled = self.pending_since? + SETTLE;
        Some(self.last_shown.map_or(settled, |shown| settled.max(shown + PERIOD)))
    }

    /// The notification is gone by the person's hand: there is nothing to withdraw.
    pub fn closed(&mut self) {
        self.shown.clear();
    }

    fn remember(&mut self, key: Key) {
        if self.done.len() >= REMEMBERED {
            self.done.pop_front();
        }
        self.done.push_back(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn held(core: &str, id: &str) -> Waiting {
        Waiting { key: Key { core: core.into(), instance: "i-1".into(), id: id.into() }, target: Some(format!("host-{id}")) }
    }

    fn after(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// Runs the decider past the settling time.
    fn announced(d: &mut Decider, at: Instant, waiting: &[Waiting]) {
        assert_eq!(d.step(at, waiting, false, true), None, "it waits for others first");
        assert_eq!(d.step(at + SETTLE, waiting, false, true), Some(Step::Show(waiting.to_vec())));
    }

    #[test]
    fn a_command_is_announced_only_while_the_person_is_not_in_the_window() {
        let t = Instant::now();
        let mut d = Decider::default();
        assert_eq!(d.step(t, &[held("local", "a")], true, true), None);
        assert_eq!(d.due(), None);
        // The person leaves later: the window showed it already.
        assert_eq!(d.step(t + PERIOD, &[held("local", "a")], false, true), None);
        assert_eq!(d.due(), None);
        // The person comes back within the settling time: nothing is shown, then or later.
        let both = [held("local", "a"), held("local", "b")];
        assert_eq!(d.step(t + PERIOD, &both, false, true), None);
        assert!(d.due().is_some());
        assert_eq!(d.step(t + PERIOD + SETTLE, &both, true, true), None);
        assert_eq!(d.step(t + PERIOD * 3, &both, false, true), None);
    }

    #[test]
    fn commands_that_wait_together_are_one_notification_and_the_next_comes_after_the_period() {
        let t = Instant::now();
        let mut d = Decider::default();
        let (a, b, c) = (held("local", "a"), held("wss:x", "b"), held("local", "c"));
        assert_eq!(d.step(t, &[a.clone()], false, true), None);
        let two = [a.clone(), b.clone()];
        assert_eq!(d.step(t + after(300), &two, false, true), None);
        assert_eq!(d.due(), Some(t + SETTLE), "the first one is not put off by the second");
        assert_eq!(d.step(t + SETTLE, &two, false, true), Some(Step::Show(two.to_vec())));
        let three = [a, b, c];
        assert_eq!(d.step(t + SETTLE + after(1000), &three, false, true), None);
        assert_eq!(d.due(), Some(t + SETTLE + PERIOD));
        assert_eq!(d.step(t + SETTLE + PERIOD - after(1), &three, false, true), None);
        assert_eq!(d.step(t + SETTLE + PERIOD, &three, false, true), Some(Step::Show(three.to_vec())), "all that wait, not the new one alone");
        assert_eq!(d.step(t + PERIOD * 9, &three, false, true), None);
    }

    #[test]
    fn a_command_is_never_announced_twice_also_after_its_link_was_resumed() {
        let t = Instant::now();
        let mut d = Decider::default();
        let a = [held("wss:x", "a")];
        announced(&mut d, t, &a);
        assert_eq!(d.step(t + PERIOD, &[], false, true), Some(Step::Withdraw), "the link ended");
        assert_eq!(d.step(t + PERIOD * 2, &a, false, true), None, "the link is back with the same command");
        assert_eq!(d.due(), None);
        // The same id of another instance of the core is another command.
        let mut other = a.clone();
        other[0].key.instance = "i-2".into();
        assert_eq!(d.step(t + PERIOD * 3, &other, false, true), None);
        assert!(d.due().is_some());
    }

    #[test]
    fn a_command_that_a_break_took_before_it_was_announced_is_announced_when_it_is_back() {
        let t = Instant::now();
        let mut d = Decider::default();
        let a = [held("wss:x", "a")];
        assert_eq!(d.step(t, &a, false, true), None);
        assert_eq!(d.step(t + after(100), &[], false, true), None);
        assert_eq!(d.due(), None);
        announced(&mut d, t + PERIOD, &a);
    }

    #[test]
    fn the_notification_is_withdrawn_when_nothing_it_stood_for_waits() {
        let t = Instant::now();
        let mut d = Decider::default();
        let two = [held("local", "a"), held("local", "b")];
        announced(&mut d, t, &two);
        assert_eq!(d.step(t + after(2000), &two[1..], false, true), None, "one still waits");
        assert_eq!(d.step(t + after(3000), &[], false, true), Some(Step::Withdraw));
        assert_eq!(d.step(t + after(4000), &[], false, true), None, "once");
        // Dismissed by the person: nothing to withdraw.
        let mut d = Decider::default();
        announced(&mut d, t, &two);
        d.closed();
        assert_eq!(d.step(t + after(3000), &[], false, true), None);
    }

    #[test]
    fn switched_off_nothing_is_announced_and_the_shown_one_goes() {
        let t = Instant::now();
        let mut d = Decider::default();
        assert_eq!(d.step(t, &[held("local", "a")], false, false), None);
        assert_eq!(d.due(), None);
        assert_eq!(d.step(t + PERIOD, &[held("local", "a")], false, true), None, "what waited while it was off stays unannounced");
        let both = [held("local", "a"), held("local", "b")];
        announced(&mut d, t + PERIOD, &both);
        assert_eq!(d.step(t + PERIOD * 2, &both, false, false), Some(Step::Withdraw));
    }

    #[test]
    fn the_memory_of_announced_commands_is_bounded() {
        let mut d = Decider::default();
        for n in 0..REMEMBERED + 10 {
            d.step(Instant::now(), &[held("local", &n.to_string())], true, true);
        }
        assert_eq!(d.done.len(), REMEMBERED);
    }

    #[test]
    fn the_text_of_the_command_never_gets_into_the_notification() {
        let hold = json!({
            "id": "ap-1-SECRETID", "command": "mysql -pSECRETCOMMAND", "incident": "SECRETINCIDENT", "conversation": "SECRETCONVERSATION",
            "asker": { "id": "SECRETASKER" }, "summary": "SECRETSUMMARY", "sections": [{ "title": "SECRETTITLE", "items": ["SECRETITEM"] }],
            "origin": { "kind": "ssh", "session": "ai-web01", "target": "SECRETUSER@web01.example.org:2222" },
        });
        let w = Waiting::read("local", "i", &hold).unwrap();
        assert_eq!(w.target.as_deref(), Some("web01.example.org"));
        for locale in [Locale::En, Locale::Pl] {
            for several in [false, true] {
                for waiting in [vec![w.clone()], vec![w.clone(), w.clone()]] {
                    let shown = format!("{:?}", note(&waiting, &|_| None, several, locale));
                    assert!(!shown.contains("SECRET"), "{shown}");
                    assert!(shown.contains("web01.example.org"), "{shown}");
                }
            }
        }
        // An origin that is a free text (it could be the command) is not shown either.
        let other = json!({ "id": "x", "origin": { "kind": "other", "origin": "SECRET" } });
        assert_eq!(Waiting::read("local", "i", &other).unwrap().target, None);
        let local = json!({ "id": "x", "origin": { "kind": "local", "directory": "/home/SECRET" } });
        assert_eq!(Waiting::read("local", "i", &local).unwrap().target, None);
        assert_eq!(Waiting::read("local", "i", &json!({ "command": "x" })), None, "no id");
    }

    #[test]
    fn the_target_is_the_host_only() {
        for (target, host) in [("root@db:22", "db"), ("db", "db"), ("[2001:db8::1]:22", "2001:db8::1"), ("u@[::1]:22", "::1"), ("fe80::1", "fe80::1"), ("LAB\\u@win:3389", "win"), ("/dev/ttyUSB0", "/dev/ttyUSB0"), ("COM3", "COM3"), ("https://u:p@shop.example:8443/a?token=x", "shop.example"), ("a@b@c:1", "c")] {
            assert_eq!(host_of(target), host, "{target}");
        }
        let gone = json!({ "id": "x", "origin": { "kind": "rdp", "session": "ai-win", "target": null } });
        assert_eq!(Waiting::read("c", "i", &gone).unwrap().target.as_deref(), Some("ai-win"));
        let web = json!({ "id": "x", "origin": { "kind": "web", "session": "ai-shop", "origin": "https://shop.example" } });
        assert_eq!(Waiting::read("c", "i", &web).unwrap().target.as_deref(), Some("shop.example"));
    }

    #[test]
    fn names_are_one_plain_short_line() {
        assert_eq!(plain_name("<b>web</b>&amp;\u{1b}[31m"), "bweb/bamp;[31m");
        assert_eq!(plain_name("  a\r\n\tb\u{202e}c\u{200b}\u{2066}\u{2028}d "), "a bc d");
        assert_eq!(plain_name("zażółć"), "zażółć");
        let long = plain_name(&"ż".repeat(500));
        assert_eq!(long.chars().count(), NAME_MAX);
        assert!(long.ends_with('…'));
        assert_eq!(plain_name("\u{0}\u{7}"), "");
    }

    #[test]
    fn the_words() {
        let name = |id: &str| (id != "local").then(|| "Jump <host>".to_string());
        let mut own = held("local", "x");
        own.target = None;
        let one = note(&[held("local", "a")], &name, false, Locale::En);
        assert_eq!((one.title.as_str(), one.body.as_str()), ("A command is waiting for approval", "Where: host-a"));
        let one = note(&[held("wss:j", "a")], &name, true, Locale::En);
        assert_eq!(one.body, "Where: host-a (Jump host)");
        assert_eq!(note(std::slice::from_ref(&own), &name, false, Locale::En).body, "Where: this computer");
        let many = note(&[held("local", "a"), held("wss:j", "a"), held("wss:j", "a"), own, held("local", "b")], &name, true, Locale::Pl);
        assert_eq!(many.title, "Polecenia czekające na zatwierdzenie: 5");
        assert_eq!(many.body, "Gdzie: host-a (ten komputer), host-a (Jump host), ten komputer, …");
    }
}
