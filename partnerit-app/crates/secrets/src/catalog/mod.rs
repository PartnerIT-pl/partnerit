//! The rule catalog of Kingfisher (<https://github.com/mongodb/kingfisher>, Apache-2.0; rules from Betterleaks, MIT, Veles /
//! OSV-SCALIBR, Apache-2.0, and Kingfisher itself), evaluated here in Rust. Detection only: Kingfisher's live validation and
//! revocation are not part of it, nothing here uses the network, and no crate of Kingfisher is linked.
//!
//! The data is `vendor/kingfisher/catalog.json`, made from a pinned release by `scripts/kingfisher-rules.sh`. The notices of
//! every source are next to it and go into the packages.
//!
//! # How a text is scanned
//!
//! 1. One pass of an automaton over the keywords of all rules gives the candidates: a rule runs when one of its
//!    keywords stands anywhere in the text. The automaton also looks for the literals an expression cannot match without
//!    (`literals.rs`). A text without any of them costs only this pass.
//! 2. The expression of each candidate, compiled on first use, runs around those literals when the length of its match is
//!    bounded, else over the whole text.
//! 3. Each match passes the rule's own tests: entropy, required digits and letters, checksum, filter expression
//!    (`filter.rs`). A filter that cannot be evaluated keeps the finding.
//! 4. Rules that need another rule's match nearby are dropped without it.
//! 5. Helper rules and the rules of `catalog-exclusions.tsv` are never reported (they still serve step 4).
//!
//! `detect::whole` then applies our placeholder test and merges the rest with our own rules, which win an overlap.
//!
//! # Differences from Kingfisher
//!
//! Compared with the original engine on 1374 texts (`tests/catalog.rs` keeps a version of that comparison): the same
//! rules, except where this engine goes on after a filter error that makes the original drop the whole scan, rules of low
//! confidence, which the original leaves out by default (`generic-api-key`, excluded here), and incomplete private keys,
//! which the original tests with `malformedPrivateKey` (not ported: that rule is excluded, ours finds private keys). Not
//! done here: decoding of base64 and UTF-16, the rules that need a file path, the column part of a window between two
//! rules. The context a filter sees is bounded ([`CONTEXT`]), so that one long line cannot make a scan quadratic.

pub(crate) mod checksum;
mod filter;
mod literals;
mod tokens;

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::{Mutex, OnceLock, PoisonError};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use regex_automata::meta::{Cache, Regex};
use regex_automata::util::{captures::Captures, primitives::PatternID, syntax};
use regex_automata::Input;
use serde::Deserialize;

use crate::placeholder::is_placeholder;
use crate::rules::{Rule, Shape, CATALOG_PREFIX, RULES};
use crate::validate;
use filter::{Expression, Loader, Subject};
use literals::Literals;

static CATALOG: &str = include_str!("../../vendor/kingfisher/catalog.json");
static EXCLUSIONS: &str = include_str!("../../catalog-exclusions.tsv");

/// How far from a match a filter sees the text around it (its line).
const CONTEXT: usize = 4096;
/// Shortest derived literal that counts as a filter.
const MIN_LITERAL: usize = 3;

/// Rules that need another rule's finding nearby in Kingfisher (`needs`), where the neighbour (an account's name, an address)
/// serves to validate the key online and not to recognise it: the value names its vendor itself, by a prefix or a shape of its
/// own. [`Catalog::hits`] reports them without the neighbour, because a key alone is as much a secret; [`Catalog::raw`] keeps
/// the original engine's condition.
const NEED_NO_NEIGHBOUR: &[&str] = &[
    "betterleaks.aikido-client-secret",
    "betterleaks.artifactory-api-key",
    "betterleaks.artifactory-reference-token",
    "betterleaks.azure-ad-client-secret",
    "betterleaks.canva-client-secret",
    "betterleaks.langfuse-secret-key.1",
    "betterleaks.mongodb-atlas-service-account-secret",
    "betterleaks.planetscale-api-token",
    "betterleaks.ramp-client-secret",
    "betterleaks.salesforce-access-token.1",
    "betterleaks.supabase-project-api-key",
];

/// Whether a finding of this rule holds more than the secret, so that what stands around the value inside it may stay readable:
/// a connection string with the name of its queue, a JSON object with the names and addresses of an account, an address and the
/// key behind it.
pub(crate) fn holds_more(id: &str) -> bool {
    const RULES: &[&str] = &[
        "betterleaks.azure-servicebus-connection-string",
        "betterleaks.gcp-application-default-credentials",
        "betterleaks.gcp-service-account",
        "betterleaks.upstash-developer-api-key.1",
    ];
    id.strip_prefix(CATALOG_PREFIX).is_some_and(|id| RULES.contains(&id))
}

#[derive(Deserialize)]
struct File {
    format: u32,
    sources: HashMap<String, Source>,
    filters: Vec<serde_json::Value>,
    rules: Vec<Definition>,
}

#[derive(Deserialize)]
struct Source {
    name: String,
    license: String,
}

/// One rule as the catalog stores it. Unknown fields are an error: they could change what a rule detects.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    id: String,
    source: String,
    name: String,
    pattern: String,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    confidence: Confidence,
    /// A value whose entropy is not above this is no secret.
    #[serde(default)]
    min_entropy: f64,
    /// The group with the secret; 0: the first group that is not empty, or the whole match.
    #[serde(default)]
    group: usize,
    /// Exists only for `needs` of other rules.
    #[serde(default)]
    helper: bool,
    #[serde(default)]
    needs: Vec<Need>,
    requirements: Option<Requirements>,
    filter: Option<usize>,
    /// The rule applies to files with such a path only.
    path: Option<String>,
    #[serde(default)]
    specificity: i32,
    /// Kingfisher can ask the provider about a finding; here only a rank between two sources (see `priority`).
    #[serde(default)]
    validated: bool,
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Confidence {
    Low,
    #[default]
    Medium,
    High,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Need {
    rule: String,
    /// `0`: anywhere in the text; `5L`: within five lines, the line of the match included.
    within: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Requirements {
    #[serde(default)]
    min_digits: usize,
    #[serde(default)]
    min_uppercase: usize,
    #[serde(default)]
    min_lowercase: usize,
    #[serde(default)]
    min_special_chars: usize,
    special_chars: Option<String>,
    #[serde(default)]
    ignore_if_contains: Vec<String>,
    checksum: Option<String>,
}

impl Requirements {
    fn pass(&self, value: &[u8]) -> bool {
        const SPECIAL: &str = "!@#$%^&*()_+-=[]{}|;:'\",.<>?/\\`~";
        let count = |f: &dyn Fn(u8) -> bool| value.iter().filter(|c| f(**c)).count();
        if count(&|c| c.is_ascii_digit()) < self.min_digits
            || count(&|c| c.is_ascii_uppercase()) < self.min_uppercase
            || count(&|c| c.is_ascii_lowercase()) < self.min_lowercase
            || (self.min_special_chars > 0
                && count(&|c| self.special_chars.as_deref().unwrap_or(SPECIAL).as_bytes().contains(&c)) < self.min_special_chars)
        {
            return false;
        }
        if !self.ignore_if_contains.is_empty() {
            let lower = value.to_ascii_lowercase();
            if self.ignore_if_contains.iter().any(|t| memchr::memmem::find(&lower, t.trim().to_ascii_lowercase().as_bytes()).is_some()) {
                return false;
            }
        }
        true
    }
}

/// A match of a catalog rule: its place in [`Catalog::definitions`] and the bytes of the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    rule: u16,
    pub range: Range<usize>,
}

pub(crate) struct Catalog {
    /// In the order of `priority`: where two findings overlap, the rule that comes first names the hit.
    definitions: Vec<Definition>,
    /// What the rest of the crate sees of each definition, in the same order.
    rules: Vec<Rule>,
    reported: Vec<bool>,
    /// Reported, or needed next to a reported rule. The others run only to compare with the original engine.
    active: Vec<bool>,
    filters: Vec<Expression>,
    needs: Vec<Vec<(usize, Option<usize>)>>,
    keywords: AhoCorasick,
    /// The rule of each pattern of the automaton, and what the pattern says about it.
    keyword_rules: Vec<(u16, Sign)>,
    /// Rules without a keyword and without a usable literal: they run on every text.
    always: Vec<usize>,
    /// Rules that run around their anchors only.
    anchored: Vec<bool>,
    compiled: Vec<Compiled>,
}

/// What it means for a rule that a literal stands in the text.
#[derive(Debug, Clone, Copy)]
enum Sign {
    /// The rule can match, anywhere.
    Keyword,
    /// Every match of the rule contains this literal or a sibling of it, and is at most so many bytes long.
    Anchor(usize),
}

/// Memory the lazily built automaton of one rule may take.
const DFA_LIMIT: usize = 1 << 20;

/// The expression of a rule, compiled on first use.
///
/// With its own search buffers behind a lock instead of `regex::bytes::Regex`, which keeps one set for every thread that
/// uses it at the same time, about 0.1 MiB for each rule: eight threads in texts with every keyword took 590 MiB that way.
/// Here the catalog's memory has a limit that does not depend on the number of threads, and a thread waits at most for
/// another one's pass with the same rule.
type Compiled = Mutex<Option<Expressed>>;

struct Expressed {
    regex: Regex,
    cache: Cache,
    groups: Captures,
    /// More than one group, or a named one: Kingfisher then tests the requirements on the whole match.
    several_groups: bool,
}

impl Expressed {
    /// Calls `take` with every match in `range`, which sees the text around it, and goes on where `take` says.
    fn each(&mut self, text: &[u8], range: Range<usize>, mut take: impl FnMut(&Captures) -> usize) {
        let mut at = range.start;
        while at < range.end {
            let input = Input::new(text).span(at..range.end);
            self.regex.search_captures_with(&mut self.cache, &input, &mut self.groups);
            let Some(m) = self.groups.get_match() else { break };
            at = take(&self.groups).min(m.end()).max(at + 1);
        }
    }
}

/// The longest match for which a rule runs around its anchors only.
const ANCHORED: usize = 16 << 10;

/// Where a candidate has to look.
enum Places {
    Everywhere,
    /// Sorted ranges, apart from each other, that contain every match of the rule.
    Around(Vec<Range<usize>>),
}

/// The catalog, loaded on first use (about 30 ms; expressions are compiled later, one by one).
pub(crate) fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(Catalog::load)
}

/// The identifiers of `catalog-exclusions.tsv`: `rule<TAB>why<TAB>explanation`, `#` starts a comment line.
fn exclusions() -> impl Iterator<Item = (&'static str, &'static str)> {
    EXCLUSIONS.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).map(|l| {
        let mut f = l.split('\t');
        (f.next().unwrap_or(""), f.next().unwrap_or(""))
    })
}

/// The pattern without its comments, as Kingfisher strips them before compiling.
fn without_comments(pattern: &str) -> Cow<'_, str> {
    static COMMENTS: OnceLock<regex::Regex> = OnceLock::new();
    COMMENTS.get_or_init(|| regex::Regex::new(r"(?m)(\(\?#[^)]*\))|(\s\#[\sa-zA-Z]*$)").expect("comment expression")).replace_all(pattern, "")
}

/// The type in the marker, from the rule's identifier, or from its name where the identifier says too little
/// (`gitlab-ptt` is a "Pipeline Trigger Token").
fn kind(d: &Definition) -> &'static str {
    // The first word that fits wins, so the more telling ones stand first. `1password` is a provider.
    const KINDS: &[(&str, &str)] = &[
        ("private-key", "private-key"),
        ("webhook", "webhook"),
        ("cookie", "session-cookie"),
        ("-password", "password"),
        (".password", "password"),
        ("connection-string", "connection-string"),
        ("sensitive-url", "connection-string"),
        ("secret-key", "api-key"),
        ("api-key", "api-key"),
        ("apikey", "api-key"),
        ("token", "token"),
        ("jwt", "token"),
        ("secret", "secret"),
        ("-pat", "token"),
        ("key", "key"),
        ("credential", "credentials"),
        ("service-account", "credentials"),
    ];
    let of = |text: &str| KINDS.iter().find(|(word, _)| text.contains(word)).map(|(_, kind)| *kind);
    of(d.id.trim_start_matches("veles.secrets/")).or_else(|| of(&clause(&d.name).to_lowercase().replace(' ', "-"))).unwrap_or("credentials")
}

/// The first clause of a rule's name; the rest says what a leak could lead to.
fn clause(name: &str) -> &str {
    let end = [", ", ". ", " which "].iter().filter_map(|s| name.find(s)).min().unwrap_or(name.len());
    let clause = name[..end].trim_end_matches('.');
    match clause.rsplit_once(" (") {
        Some((before, open)) if !open.contains(')') => before,
        _ => clause,
    }
}

fn description(d: &Definition, source: &Source) -> String {
    format!("{} (rule {} of the Kingfisher catalog; source {}, {}).", clause(&d.name), d.id, source.name, source.license)
}

impl Catalog {
    fn load() -> Catalog {
        let mut file: File = serde_json::from_str(CATALOG).expect("the embedded rule catalog");
        assert_eq!(file.format, 1, "format of the embedded rule catalog");
        file.rules.sort_by_cached_key(priority);
        let definitions = file.rules;
        let place: HashMap<&str, usize> = definitions.iter().enumerate().map(|(i, d)| (d.id.as_str(), i)).collect();
        let excluded: std::collections::HashSet<&str> = exclusions().map(|(id, _)| id).collect();

        let (mut words, mut keyword_rules, mut always, mut anchored) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (i, d) in definitions.iter().enumerate() {
            let own: Vec<Vec<u8>> = d.keywords.iter().filter(|k| !k.is_empty()).map(|k| k.as_bytes().to_vec()).collect();
            let literals = literals::of(&without_comments(&d.pattern), MIN_LITERAL);
            let mut add = |literals: Vec<Vec<u8>>, sign: Sign| {
                keyword_rules.extend(literals.iter().map(|_| (i as u16, sign)));
                words.extend(literals);
            };
            let unfiltered = own.is_empty() && literals.is_none();
            if unfiltered {
                always.push(i);
            }
            let keywords = !own.is_empty();
            anchored.push(literals.as_ref().is_some_and(|l| l.longest.is_some_and(|n| n <= ANCHORED)));
            add(own, Sign::Keyword);
            match literals {
                Some(Literals { any, longest: Some(n) }) if n <= ANCHORED => add(any, Sign::Anchor(n)),
                Some(Literals { any, .. }) if !keywords => add(any, Sign::Keyword),
                _ => {}
            }
        }
        let keywords = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .kind(Some(AhoCorasickKind::DFA))
            .build(&words)
            .expect("keyword automaton");
        let needs: Vec<Vec<(usize, Option<usize>)>> = definitions
            .iter()
            .map(|d| {
                d.needs
                    .iter()
                    .map(|n| (place[n.rule.as_str()], n.within.strip_suffix('L').map(|l| l.parse::<usize>().expect("a window in lines"))))
                    .collect()
            })
            .collect();
        let mut loader = Loader::default();
        let filters = file.filters.iter().map(|f| loader.expression(f)).collect();
        let rules = definitions
            .iter()
            .map(|d| Rule {
                // Leaked once per process: a rule is `&'static` everywhere, as our own table is.
                id: format!("{CATALOG_PREFIX}{}", d.id.replace('/', ".")).leak(),
                kind: kind(d),
                description: description(d, &file.sources[&d.source]).leak(),
                triggers: &[],
                shape: Shape::Catalog,
                pattern: "",
                check: crate::rules::Check::None,
                min_len: 1,
                trim_comma: false,
            })
            .collect();
        let reported: Vec<bool> = definitions.iter().map(|d| !d.helper && d.path.is_none() && !excluded.contains(d.id.as_str())).collect();
        let mut active = reported.clone();
        // No rule that another one needs has needs of its own (`tests::the_catalog_is_consistent`), so one step is enough.
        for needed in needs.iter().zip(&reported).filter(|(_, r)| **r).flat_map(|(n, _)| n) {
            active[needed.0] = true;
        }
        let compiled = definitions.iter().map(|_| Mutex::default()).collect();
        Catalog { rules, reported, active, filters, needs, keywords, keyword_rules, always, anchored, compiled, definitions }
    }

    /// The rules that can be reported, in priority order.
    pub(crate) fn reported(&'static self) -> impl Iterator<Item = &'static Rule> {
        self.rules.iter().zip(&self.reported).filter(|(_, r)| **r).map(|(r, _)| r)
    }

    /// The rule of a [`crate::Hit`] whose number is behind our own table.
    pub(crate) fn rule(&'static self, number: usize) -> &'static Rule {
        &self.rules[number - RULES.len()]
    }

    fn compile(&self, i: usize) -> Option<Expressed> {
        let config = Regex::config().utf8_empty(false).nfa_size_limit(Some(16 << 20)).hybrid_cache_capacity(DFA_LIMIT);
        // ASCII mode, as the original: the patterns are written for it, and Unicode classes are ten times larger.
        let syntax = syntax::Config::new().unicode(false).utf8(false);
        let regex = Regex::builder().configure(config).syntax(syntax).build(&without_comments(&self.definitions[i].pattern)).ok()?;
        let groups = regex.group_info();
        let several_groups = groups.group_len(PatternID::ZERO) > 2 || groups.pattern_names(PatternID::ZERO).flatten().next().is_some();
        Some(Expressed { cache: regex.create_cache(), groups: regex.create_captures(), several_groups, regex })
    }

    /// The rules that can match in `text`, and where. Keywords inside `skip` (sorted ranges: our own markers, whose type
    /// could be a keyword) do not count, so that a redacted text is not looked at with more rules than the original.
    fn candidates(&self, text: &[u8], skip: &[Range<usize>]) -> Vec<(usize, Places)> {
        // A rule with keywords and anchors needs both: the keyword is Kingfisher's condition, the anchor follows from the
        // expression. Without keywords the anchor is enough.
        let mut keyword: Vec<bool> = self.definitions.iter().map(|d| d.keywords.is_empty()).collect();
        let mut places: Vec<Option<Vec<Range<usize>>>> = vec![None; self.definitions.len()];
        let mut found = vec![false; self.definitions.len()];
        for m in self.keywords.find_overlapping_iter(text) {
            let (i, sign) = self.keyword_rules[m.pattern().as_usize()];
            let i = usize::from(i);
            // The last marker that starts before the keyword's end is the only one that can overlap it.
            let inside = || skip[..skip.partition_point(|s| s.start < m.end())].last().is_some_and(|s| m.start() < s.end);
            match sign {
                Sign::Keyword if found[i] && keyword[i] => {}
                Sign::Keyword if !inside() => (found[i], keyword[i]) = (true, true),
                Sign::Anchor(longest) if !inside() => {
                    let mut around = m.start().saturating_sub(longest)..(m.end() + longest).min(text.len());
                    let list = places[i].get_or_insert_with(Vec::new);
                    while let Some(last) = list.pop_if(|last| around.start <= last.end) {
                        around = last.start.min(around.start)..last.end.max(around.end);
                    }
                    list.push(around);
                }
                _ => {}
            }
        }
        let candidate = |i: usize| match (places[i].take(), self.anchored[i]) {
            (Some(list), _) => keyword[i].then_some((i, Places::Around(list))),
            (None, true) => None,
            (None, false) => (found[i] || self.always.contains(&i)).then_some((i, Places::Everywhere)),
        };
        (0..self.definitions.len()).filter_map(candidate).collect()
    }

    /// Every finding, also of helper rules, after the rules' own tests and the tests between
    /// rules. Ordered by place. `run` says which rules take part.
    ///
    /// `adjacent`: the character that ends a match may also be the one that the next match needs in front of it (`token\ntoken`).
    /// The original engine goes on behind it and misses the second of two tokens.
    fn findings(&self, text: &[u8], skip: &[Range<usize>], adjacent: bool, run: impl Fn(usize) -> bool) -> Vec<Finding> {
        let mut found = Vec::new();
        let fragment = OnceCell::new();
        for (i, places) in self.candidates(text, skip) {
            if !run(i) {
                continue;
            }
            // A panic under the lock leaves nothing or a whole expression, so a poisoned lock is as good as any.
            let mut slot = self.compiled[i].lock().unwrap_or_else(PoisonError::into_inner);
            if slot.is_none() {
                *slot = self.compile(i);
            }
            let Some(expressed) = &mut *slot else { continue };
            let several_groups = expressed.several_groups;
            let mut take = |groups: &Captures| {
                if let Some(range) = self.accept(i, text, groups, several_groups, &fragment) {
                    found.push(Finding { rule: i as u16, range });
                }
                let end = groups.get_group(0).map_or(0, |m| m.end);
                let secret = self.secret(i, groups).map_or(end, |s| s.end);
                if adjacent && secret < end { end - 1 } else { end }
            };
            match places {
                Places::Everywhere => expressed.each(text, 0..text.len(), take),
                // The same matches: each lies whole in one range, and none starts between two ranges.
                Places::Around(list) => list.into_iter().for_each(|range| expressed.each(text, range, &mut take)),
            }
        }
        self.drop_unaccompanied(text, &mut found, |i| adjacent && NEED_NO_NEIGHBOUR.contains(&self.definitions[i].id.as_str()));
        found.sort_by_key(|f| (f.range.start, f.range.end, f.rule));
        found
    }

    /// Where the secret stands in a match.
    fn secret(&self, i: usize, groups: &Captures) -> Option<Range<usize>> {
        let whole = groups.get_group(0)?;
        let secret = match self.definitions[i].group {
            0 => (1..groups.group_len()).filter_map(|g| groups.get_group(g)).find(|c| !c.is_empty()).unwrap_or(whole),
            g => groups.get_group(g).unwrap_or(whole),
        };
        Some(secret.range())
    }

    /// The bytes of the secret, when the match passes the rule's own tests.
    fn accept<'t>(&self, i: usize, text: &'t [u8], groups: &Captures, several_groups: bool, fragment: &OnceCell<Cow<'t, str>>) -> Option<Range<usize>> {
        let d = &self.definitions[i];
        let whole = groups.get_group(0)?;
        let secret = self.secret(i, groups)?;
        let value = &text[secret.clone()];
        if validate::entropy(value) <= d.min_entropy {
            return None;
        }
        if let Some(r) = &d.requirements {
            if !r.pass(if several_groups { &text[whole.range()] } else { value }) {
                return None;
            }
            if r.checksum.is_some() && !checksum::azure(value) {
                return None;
            }
        }
        if let Some(f) = d.filter {
            // Not the text itself when it is not UTF-8: each wrong byte becomes one `?`, so positions stay the same.
            let fragment = fragment.get_or_init(|| std::str::from_utf8(text).map_or_else(|_| Cow::Owned(same_length_utf8(text)), Cow::Borrowed));
            let before = |p: usize| (0..=p).rev().find(|p| fragment.is_char_boundary(*p)).unwrap_or(0);
            let after = |p: usize| (p..=text.len()).find(|p| fragment.is_char_boundary(*p)).unwrap_or(text.len());
            let (start, end) = (before(whole.start), after(whole.end));
            let (from, to) = (after(start.saturating_sub(CONTEXT)), before((end + CONTEXT).min(text.len())));
            let subject = Subject {
                secret: &fragment[before(secret.start)..after(secret.end)],
                whole: &fragment[start..end],
                fragment,
                start,
                end,
                line_start: memchr::memrchr(b'\n', &text[from..start]).map_or(from, |n| from + n + 1),
                line_end: memchr::memchr(b'\n', &text[end..to]).map_or(to, |n| end + n),
            };
            if self.filters[f].discards(&subject) == Ok(true) {
                return None;
            }
        }
        Some(secret)
    }

    /// [`Self::findings`] as the original engine reports them, under Kingfisher's identifiers: without helper rules, without a
    /// value that a more specific rule found too, and with one rule where Betterleaks and Veles report the same span.
    /// `hits` does not need the last two: overlapping findings become one hit there.
    pub(crate) fn raw(&self, text: &[u8]) -> Vec<(&str, Range<usize>)> {
        let definition = |f: &Finding| &self.definitions[usize::from(f.rule)];
        let mut found = self.findings(text, &[], false, |i| self.definitions[i].path.is_none());
        found.retain(|f| !definition(f).helper);
        let inside = |f: &Finding, o: &Finding| o.range.start <= f.range.start && f.range.end <= o.range.end;
        let less_specific = |f: &Finding| found.iter().any(|o| definition(o).specificity > definition(f).specificity && inside(f, o));
        let second_source = |f: &Finding| {
            let source = |f: &Finding| definition(f).source.as_str();
            let ranks = |f: &Finding| (definition(f).validated, source(f) == "betterleaks");
            let imported = |f: &Finding| source(f) != "kingfisher";
            let same = |o: &&Finding| o.range == f.range && imported(o) && source(o) != source(f);
            imported(f) && found.iter().filter(same).any(|o| ranks(o) > ranks(f))
        };
        let kept = found.iter().filter(|f| !less_specific(f) && !second_source(f));
        kept.map(|f| (definition(f).id.as_str(), f.range.clone())).collect()
    }

    /// Drops the findings of rules that need another rule's finding nearby when there is none, except those of rules that `alone`
    /// accepts.
    fn drop_unaccompanied(&self, text: &[u8], found: &mut Vec<Finding>, alone: impl Fn(usize) -> bool) {
        if found.iter().all(|f| self.needs[usize::from(f.rule)].is_empty()) {
            return;
        }
        let breaks: Vec<usize> = memchr::memchr_iter(b'\n', text).collect();
        let line = |p: usize| breaks.partition_point(|b| *b < p);
        // The lines on which each needed rule found something, in order.
        let mut lines: HashMap<usize, Vec<usize>> = HashMap::new();
        for &(rule, _) in self.needs.iter().flatten() {
            lines.entry(rule).or_default();
        }
        for f in found.iter() {
            if let Some(v) = lines.get_mut(&usize::from(f.rule)) {
                v.push(line(f.range.start));
            }
        }
        lines.values_mut().for_each(|v| v.sort_unstable());
        found.retain(|f| {
            alone(usize::from(f.rule)) || self.needs[usize::from(f.rule)].iter().all(|(rule, within)| {
                let others = &lines[rule];
                let Some(n) = within else { return !others.is_empty() };
                let (first, last) = (line(f.range.start), line(f.range.end.saturating_sub(1).max(f.range.start)));
                let next = others.partition_point(|l| l + n - 1 < first);
                others.get(next).is_some_and(|l| *l <= last + n - 1)
            })
        });
    }

    /// The findings to hide: of reported rules only, without placeholders, without the whitespace around a value, on
    /// character boundaries, numbered as [`crate::Hit`]s. They may overlap. `markers`: our own markers in `text`.
    pub(crate) fn hits(&self, text: &[u8], markers: &[Range<usize>]) -> Vec<crate::Hit> {
        let mut out = Vec::new();
        for f in self.findings(text, markers, true, |i| self.active[i]) {
            if !self.reported[usize::from(f.rule)] {
                continue;
            }
            let Range { mut start, mut end } = f.range;
            while start < end && text[start].is_ascii_whitespace() {
                start += 1;
            }
            while end > start && text[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let range = whole_characters(text, start..end);
            let mut value = &text[range.clone()];
            // Keys of Asaas start with `$aact_`, which would read as a reference to a variable.
            if self.definitions[usize::from(f.rule)].pattern.contains(r"(\$") {
                value = value.strip_prefix(b"$").unwrap_or(value);
            }
            if !is_placeholder(value) {
                out.push(crate::Hit::new(RULES.len() as u16 + f.rule, range));
            }
        }
        out
    }
}

/// The order in which rules name a hit: the more specific first (the catalog says so for five rules), then the more
/// confident, then, as Kingfisher decides between two sources with the same span, the one it can validate and Betterleaks.
fn priority(d: &Definition) -> (std::cmp::Reverse<(i32, Confidence, bool, bool)>, String) {
    (std::cmp::Reverse((d.specificity, d.confidence, d.validated, d.source == "betterleaks")), d.id.clone())
}

/// `range` widened so that it does not cut a character. The catalog's expressions work on bytes and can stop inside one.
pub(crate) fn whole_characters(text: &[u8], range: Range<usize>) -> Range<usize> {
    // The character that has `p` inside it, if there is one.
    let around = |p: usize| {
        let lead = (1..=3).filter_map(|n| p.checked_sub(n)).find(|i| text[*i] & 0xc0 != 0x80)?;
        let len = match text[lead] {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return None,
        };
        let end = lead + len;
        (end > p && std::str::from_utf8(text.get(lead..end)?).is_ok()).then_some(lead..end)
    };
    let start = around(range.start).map_or(range.start, |c| c.start);
    let end = around(range.end).map_or(range.end, |c| c.end);
    start..end
}

/// `text` as UTF-8 of the same length: every byte that is not part of a character becomes `?`.
fn same_length_utf8(text: &[u8]) -> String {
    let mut out = String::with_capacity(text.len());
    for chunk in text.utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(chunk.invalid().iter().map(|_| '?'));
    }
    out
}

#[cfg(test)]
#[path = "../../tests/common/sample.rs"]
mod sample;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// What the loader and the reader of filters take for granted. Fails after an update of the catalog that brings
    /// something this engine does not know.
    #[test]
    fn the_catalog_is_consistent() {
        let c = catalog();
        assert!(c.definitions.len() > 500);
        for (i, d) in c.definitions.iter().enumerate() {
            assert!(c.compile(i).is_some(), "{} does not compile", d.id);
            assert!(d.requirements.as_ref().is_none_or(|r| matches!(r.checksum.as_deref(), None | Some("azure"))), "{}", d.id);
            for (needed, _) in &c.needs[i] {
                assert!(c.needs[*needed].is_empty() && c.definitions[*needed].path.is_none(), "{} needs a rule with needs", d.id);
            }
            let mut unknown = Vec::new();
            if let Some(f) = d.filter.filter(|_| c.active[i]) {
                c.filters[f].unsupported(&mut unknown);
            }
            assert!(unknown.is_empty(), "{}: the filter uses {unknown:?}", d.id);
        }
        let file: File = serde_json::from_str(CATALOG).unwrap();
        let mut loader = Loader::default();
        file.filters.iter().for_each(|f| drop(loader.expression(f)));
        assert!(loader.patterns.values().all(|p| p.get().is_some()));
        assert!(loader.words.values().all(|w| w.get().is_some()));
        assert!(loader.single.values().all(|p| p.get().is_some()));
        // Rules that run on every text. A new one costs every scan about 1.5 ms per MiB: exclude it or accept it here.
        let always: Vec<&str> = c.always.iter().filter(|i| c.active[**i]).map(|i| c.definitions[*i].id.as_str()).collect();
        assert_eq!(always.len(), 2, "{always:?}");
    }

    #[test]
    fn every_exclusion_has_a_rule_and_a_reason() {
        let definitions: HashMap<&str, &Definition> = catalog().definitions.iter().map(|d| (d.id.as_str(), d)).collect();
        let mut seen = HashSet::new();
        for line in EXCLUSIONS.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let f: Vec<&str> = line.split('\t').collect();
            assert!(f.len() == 3 && !f[2].is_empty(), "{line}");
            let d = definitions.get(f[0]).unwrap_or_else(|| panic!("no rule {}", f[0]));
            assert!(matches!(f[1], "noisy" | "duplicate" | "not-secret" | "path"), "{line}");
            assert_eq!(f[1] == "path", d.path.is_some(), "{line}");
            assert!(seen.insert(f[0]), "{} twice", f[0]);
        }
        let unlisted: Vec<&str> = definitions.values().filter(|d| d.path.is_some() && !seen.contains(d.id.as_str())).map(|d| d.id.as_str()).collect();
        assert!(unlisted.is_empty(), "rules for one kind of file that are not on the list: {unlisted:?}");
    }

    /// Looking only around the literals finds the same matches as looking everywhere.
    #[test]
    fn anchors_lose_nothing() {
        let c = catalog();
        let text: String = sample::definitions().iter().filter_map(sample::text).collect();
        let text = text.as_bytes();
        let mut bounded = 0;
        for (i, places) in c.candidates(text, &[]) {
            let Places::Around(list) = places else { continue };
            let mut e = c.compile(i).unwrap();
            let (mut everywhere, mut around) = (Vec::new(), Vec::new());
            e.each(text, 0..text.len(), |g| {
                everywhere.push(g.get_match());
                g.get_match().map_or(0, |m| m.end())
            });
            list.into_iter().for_each(|r| e.each(text, r, |g| {
                around.push(g.get_match());
                g.get_match().map_or(0, |m| m.end())
            }));
            assert_eq!(everywhere, around, "{}", c.definitions[i].id);
            bounded += usize::from(!around.is_empty());
        }
        assert!(bounded > 300, "{bounded}");
    }

    #[test]
    fn a_filter_without_an_answer_keeps_the_finding() {
        let token = format!("do{}_v1_{}", "o", "3f2a9c1b7d4e5c06".repeat(4));
        let mut c = Catalog::load();
        c.filters = c.filters.iter().map(|_| Expression::Unsupported("new".into())).collect();
        let found = c.findings(token.as_bytes(), &[], false, |_| true);
        assert!(found.iter().any(|f| c.definitions[usize::from(f.rule)].filter.is_some()), "{found:?}");
    }

    #[test]
    fn placeholders_are_dropped_from_what_the_rules_find() {
        let c = catalog();
        let text = |value: &str| format!("Server=db.example.test;Database=main;User Id=sa;Password=\"{value}\";\n");
        for (value, hits) in [("q7Zx1Vb9Kp3Rt8Lw", 1), ("*SENSITIVE*DATA*DELETED*", 0), ("[HIDDEN-by-policy-7]", 0)] {
            let text = text(value);
            assert_eq!(c.findings(text.as_bytes(), &[], true, |i| c.active[i]).len(), 1, "{value}");
            assert_eq!(c.hits(text.as_bytes(), &[]).len(), hits, "{value}");
        }
    }

    #[test]
    fn kinds_are_words_people_know() {
        let of = |id: &str| Rule::by_id(&format!("{CATALOG_PREFIX}{id}")).unwrap().kind();
        assert_eq!(of("betterleaks.1password-service-account-token"), "token");
        assert_eq!(of("betterleaks.gitlab-ptt"), "token");
        assert_eq!(of("betterleaks.planetscale-password"), "password");
        assert_eq!(of("betterleaks.discord-webhook-url"), "webhook");
        assert_eq!(of("veles.secrets.packagistsecret"), "secret");
        assert_eq!(of("veles.secrets.circleciproject"), "token");
        assert_eq!(of("kingfisher.connection-string.password.unquoted"), "password");
    }

    #[test]
    fn rules_without_a_neighbour_exist_and_name_their_vendor() {
        let c = catalog();
        for id in NEED_NO_NEIGHBOUR {
            let i = c.definitions.iter().position(|d| d.id == *id).unwrap_or_else(|| panic!("{id}"));
            assert!(!c.needs[i].is_empty() && c.reported[i] && c.definitions[i].confidence == Confidence::High, "{id}");
        }
    }

    #[test]
    fn neighbours_are_counted_in_lines() {
        let c = catalog();
        let place = |id: &str| c.definitions.iter().position(|d| d.id == id).unwrap();
        let (split, key_id) = (place("kingfisher.higgsfield.split"), place("kingfisher.higgsfield.key-id"));
        assert_eq!(c.needs[split], [(key_id, Some(2))]);
        let kept = |gap: usize, before: bool| {
            let text = format!("{}secret\n{}", if before { "id\n".to_string() + &"\n".repeat(gap - 1) } else { String::new() }, "\n".repeat(gap - 1) + "id");
            let at = text.find("secret").unwrap();
            let id = if before { 0 } else { text.len() - 2 };
            let mut found = vec![Finding { rule: split as u16, range: at..at + 6 }, Finding { rule: key_id as u16, range: id..id + 2 }];
            c.drop_unaccompanied(text.as_bytes(), &mut found, |_| false);
            found.len() == 2
        };
        assert!(kept(1, true) && kept(1, false));
        assert!(!kept(2, true) && !kept(2, false));
    }

    #[test]
    fn ranges_are_widened_to_whole_characters() {
        let text = "aż😀b".as_bytes();
        assert_eq!(whole_characters(text, 2..5), 1..7);
        assert_eq!(whole_characters(text, 1..3), 1..3);
        assert_eq!(whole_characters(b"\x80\x80ab", 1..3), 1..3);
        assert_eq!(same_length_utf8(b"a\xff\xc5\xbc\xf0\x9f"), "a?ż??");
    }
}
