//! Differential test against the JavaScript original (blast-radius `_test` exports: `shq`,
//! `base64`, `REMOTE_RUNNER`, `RM_SCRIPT`, `psValue`, `psMeasureScript`, `readPsMeasure`).
//!
//! Recorded layer: `tests/fixtures/differential.json`, produced by `scripts/differential.mjs` from
//! `tests/fixtures/diff-corpus.json`, runs anywhere. Live layer: when the harness checkout
//! (`PARTNERIT_HARNESS_DIR`, default `~/Projekty/GIT/harness`) and `node` are present, the script runs
//! again; its output must equal the recorded one (otherwise the original changed) and the crate is
//! compared with it too.
//!
//! The port's generated texts are English. The comparison translates the original's PowerShell
//! script and worker output with the fixed table [`PL_EN`] and renders the port's structured
//! reading back into the original's Polish sentences ([`polish`]); both exist only in this test.
//! Cases where the port deliberately differs are listed with the reason in
//! `tests/fixtures/known-differences.json`; a listed case that no longer differs fails as stale.

use std::path::PathBuf;
use std::process::Command;

use partnerit_classify::powershell::{ps_classify, PsWord, Quote};
use partnerit_gate::format::size;
use partnerit_gate::powershell::{ps_measure_script, ps_value, read_ps_measure, PsReading};
use partnerit_gate::remote::{base64, git_part, remote_runner, remote_script, rm_script, shq};
use partnerit_gate::report::{Note, Outcome, PsSkip};
use partnerit_gate::Limits;
use serde_json::Value;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(path: PathBuf) -> Value {
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn fixture(name: &str) -> Value {
    read_json(crate_dir().join("tests").join("fixtures").join(name))
}

/// The original's Polish texts inside the PowerShell script and in the worker's output, and the
/// port's English ones (the deliberate language difference; see `src/powershell.rs`).
const PL_EN: [(&str, &str); 14] = [
    ("# blast-radius: pomiar zasięgu, tylko odczyt", "# partnerit-gate: impact measurement, read-only"),
    ("__ blad", "__ error"),
    ("brak-modulu", "no-module"),
    (" (włączone: ", " (enabled: "),
    (", ostatnie logowanie: ", ", last logon: "),
    (": nie znaleziono", ": not found"),
    ("  włączone: ", "  enabled: "),
    ("członek grup: ", "member of groups: "),
    ("członków: ", "members: "),
    ("obiektów w OU: ", "objects in OU: "),
    (", wolne ", ", free "),
    ("L__ dysk ", "L__ disk "),
    (", partycji: ", ", partitions: "),
    (", systemowy: ", ", system: "),
];

fn to_en(s: &str) -> String {
    PL_EN.iter().fold(s.to_string(), |acc, (pl, en)| acc.replace(pl, en))
}

/// Back to Polish, for the worker lines the port passes through (the markers are not in lines).
fn to_pl(s: &str) -> String {
    let s = match s.strip_prefix("disk ") {
        Some(rest) => format!("dysk {rest}"),
        None => s.to_string(),
    };
    PL_EN[3..].iter().fold(s, |acc, (pl, en)| acc.replace(en, pl))
}

/// A script of the port without its deliberate change: the errors of what reads are kept and reported (job-59cw).
fn without_kept_errors(script: &str) -> String {
    let denied = "  function __brDenied(";
    let mut out: Vec<String> = Vec::new();
    let mut wrapped = false;
    for line in script.split('\n') {
        match line.trim() {
            _ if line.starts_with(denied) => {}
            l if l.starts_with("$no = __brDenied $__brE; if (") => wrapped = true,
            "}" if wrapped => wrapped = false,
            l if l.starts_with("$no = __brDenied $errs;") => {}
            _ => out.push(line.to_string()),
        }
    }
    let glob = "; if ($p -match '[*?\\[]' -and (Split-Path -Path $p)) { $null = Get-ChildItem -LiteralPath (Split-Path -Path $p) -Force -ErrorAction SilentlyContinue -ErrorVariable +__brE | Select-Object -First 1 }";
    let changes = [
        (glob, ""), ("-ErrorAction SilentlyContinue -ErrorVariable +__brE", "-ErrorAction Ignore"), ("-ErrorAction SilentlyContinue -ErrorVariable +errs", "-ErrorAction Ignore"),
        ("$deep, $errs)", "$deep)"), (" + ' ' + [int][bool]$no", ""), ("$__brE = @(); ", ""), ("$true $__brE", "$true"), ("$false $__brE", "$false"),
    ];
    changes.iter().fold(out.join("\n"), |script, (ours, theirs)| script.replace(ours, theirs))
}

/// The deliberate changes of `REMOTE_RUNNER`: the variables and the part for `git`.
fn runner_with_git_insertions(original: &str) -> String {
    let from = "export PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER=\n";
    assert_eq!(original.matches(from).count(), 1, "the original runner changed its export line");
    let run = "$t \"$@\" 2>";
    assert_eq!(original.matches(run).count(), 1, "the original runner changed the line that runs the command");
    original
        .replace(from, "export PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER= GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=none LC_ALL=C\n")
        .replace(run, &format!("{}{run}", git_part()))
}

fn quote(q: &str) -> Quote {
    match q {
        "'" => Quote::Single,
        "\"" => Quote::Double,
        _ => Quote::None,
    }
}

fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(String::from)
}

/// The original's `plural`.
fn plural_pl(n: u64, one: &str, few: &str, many: &str) -> String {
    let form = if n == 1 {
        one
    } else {
        let (d, dd) = (n % 10, n % 100);
        if (2..=4).contains(&d) && !(12..=14).contains(&dd) {
            few
        } else {
            many
        }
    };
    form.to_string()
}

fn skip_pl(s: &PsSkip) -> String {
    match s {
        PsSkip::PipedFrom { command } => format!("usuwanie za potokiem z {} — nie odtwarzam lewej strony", if command.is_empty() { "wyrażenia" } else { command }),
        PsSkip::LeftSideExpression => "lewa strona potoku zawiera wyrażenie — nie mierzę".into(),
        PsSkip::PathExpression => "ścieżka zawiera wyrażenie albo jej brak — nie mierzę".into(),
        PsSkip::ServiceNameExpression => "nazwa usługi zawiera wyrażenie albo jej brak — nie mierzę".into(),
        PsSkip::OtherComputer { computers } => format!("polecenie dotyczy innego komputera (-ComputerName {}) — nie mierzę", computers.join(",")),
        PsSkip::RegistryKeyUnknown => "klucz rejestru nierozpoznany — nie mierzę".into(),
        PsSkip::RegistryValueNameUnknown => "nazwa wartości nierozpoznana — nie mierzę".into(),
        PsSkip::PathOrNameExpression => "ścieżka albo nazwa zawiera wyrażenie — nie mierzę".into(),
        PsSkip::IdentityExpression => "tożsamość zawiera wyrażenie albo jej brak — nie mierzę".into(),
        PsSkip::NoDiskGiven => "nie wskazano dysku ani litery — nie mierzę".into(),
        PsSkip::NoRule => "brak reguły pomiaru dla tego polecenia".into(),
    }
}

fn note_pl(n: &Note) -> String {
    match n {
        Note::PsFilterIgnored { filters } => format!("Filtr -{} pominięty w pomiarze — liczba może być zawyżona.", filters.join("/-")),
        Note::PsNoResult => "Worker nie zwrócił wyniku pomiaru.".into(),
        Note::PsError { error } => format!("Pomiar przerwał błąd PowerShell ({error})."),
        Note::PsNoAdModule => "Brak modułu ActiveDirectory na serwerze — nie da się zmierzyć.".into(),
        other => panic!("no Polish rendering for {other:?}"),
    }
}

/// The port's reading as the original's `{summary, lines, more, note}`.
fn polish(r: &PsReading) -> (String, Vec<String>, u64, Option<String>) {
    let items: Vec<String> = r.items.iter().map(|l| to_pl(l)).collect();
    let note = if r.notes.is_empty() { None } else { Some(r.notes.iter().map(note_pl).collect::<Vec<_>>().join(" ")) };
    let (summary, lines) = match &r.outcome {
        Outcome::PsNoResult { label } => (format!("{label} (pomiar bez wyniku)"), items),
        Outcome::PsFailed { label } => (format!("{label} (pomiar nieudany)"), items),
        Outcome::PsRisk { label } => (label.clone(), items),
        Outcome::PsRemoveNothing => ("usunąć nic: ścieżka nie istnieje".into(), items),
        Outcome::PsRemove { files, bytes, directories, capped_at } => {
            let count = match capped_at {
                Some(n) => format!("ponad {n} elementów"),
                None if *files > 0 => {
                    let dirs = if *directories > 0 { format!(" i {directories} {}", plural_pl(*directories, "katalog", "katalogi", "katalogów")) } else { String::new() };
                    format!("{files} {} (około {}){dirs}", plural_pl(*files, "plik", "pliki", "plików"), size(*bytes))
                }
                None => format!("{directories} {} (klucze/katalogi)", plural_pl(*directories, "element", "elementy", "elementów")),
            };
            (format!("usunąć {count}"), items)
        }
        Outcome::PsRegistryValues { values } => {
            let s = if *values > 0 { format!("usunąć {values} {} rejestru", plural_pl(*values, "wartość", "wartości", "wartości")) } else { "usunąć nic: wartości nie ma".into() };
            (s, items)
        }
        Outcome::PsServiceNotFound => ("nie znaleziono usługi".into(), items),
        Outcome::PsServices { label, services } => {
            let deps: usize = services.iter().map(|s| s.running_dependents.len()).sum();
            let summary = format!(
                "{label}: {}{}",
                services.iter().map(|s| format!("{} ({})", s.name, s.status)).collect::<Vec<_>>().join(", "),
                if deps > 0 { format!("; działające zależne: {deps}") } else { String::new() }
            );
            let lines = services
                .iter()
                .map(|s| {
                    let d = s.running_dependents.join(",");
                    format!("{} — {}: {}, start {}{}", s.name, s.display_name, s.status, s.start_type, if d.is_empty() { String::new() } else { format!(", zależne działające: {d}") })
                })
                .collect();
            (summary, lines)
        }
        Outcome::PsComputer { label, name, boot, sessions } => {
            let summary = format!("{label}: {name}{}", if *sessions > 0 { format!(", zalogowanych sesji: {sessions}") } else { ", brak zalogowanych sesji".into() });
            let mut lines = vec![format!("uruchomiony od: {}", boot.as_deref().unwrap_or("?"))];
            lines.extend(items);
            (summary, lines)
        }
        other => panic!("not a PowerShell reading: {other:?}"),
    };
    (summary, lines, r.more, note)
}

struct Known {
    section: String,
    index: usize,
    field: String,
}

fn known_differences() -> Vec<Known> {
    let v = fixture("known-differences.json");
    v["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            assert!(d["reason"].as_str().is_some_and(|r| r.len() > 20), "every known difference needs a reason: {d}");
            Known { section: d["section"].as_str().unwrap().into(), index: d["index"].as_u64().unwrap() as usize, field: d["field"].as_str().unwrap().into() }
        })
        .collect()
}

/// Compares the crate with the original's results; returns the number of compared values.
fn compare(original: &Value) -> usize {
    let corpus = fixture("diff-corpus.json");
    let limits = Limits::default();
    let known = known_differences();
    let mut used = vec![false; known.len()];
    let mut problems = Vec::new();
    let mut n = 0usize;
    let mut check = |section: &str, index: usize, field: &str, ours: String, theirs: String| {
        n += 1;
        let k = known.iter().position(|k| k.section == section && k.index == index && k.field == field);
        match (ours == theirs, k) {
            (true, None) => {}
            (false, Some(k)) => used[k] = true,
            (true, Some(_)) => {} // reported as stale below
            (false, None) => problems.push(format!("{section}[{index}].{field}:\n  port:     {ours:?}\n  original: {theirs:?}")),
        }
    };

    let strings: Vec<String> = corpus["strings"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
    for (i, s) in strings.iter().enumerate() {
        check("shq", i, "out", shq(s), opt_str(&original["shq"][i]).unwrap());
        check("base64", i, "out", base64(s), opt_str(&original["base64"][i]).unwrap());
    }
    let runner = opt_str(&original["remote_runner"]).unwrap();
    check("remote_runner", 0, "text", remote_runner(), runner_with_git_insertions(&runner));
    check("rm_script", 0, "text", rm_script(&limits), opt_str(&original["rm_script"]).unwrap());
    for (i, case) in corpus["remote"].as_array().unwrap().iter().enumerate() {
        let parts: Vec<String> = case.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
        let theirs = runner_with_git_insertions(original["remote_scripts"][i].as_str().unwrap());
        check("remote_scripts", i, "text", remote_script(&parts[0], &parts[1..]), theirs);
    }
    for (i, case) in corpus["ps_values"].as_array().unwrap().iter().enumerate() {
        let tok = PsWord { w: case[0].as_str().unwrap().into(), q: quote(case[1].as_str().unwrap()), unclear: false };
        check("ps_value", i, "out", format!("{:?}", ps_value(&tok)), format!("{:?}", opt_str(&original["ps_value"][i])));
    }
    for (i, text) in corpus["ps_measure"].as_array().unwrap().iter().enumerate() {
        let theirs = &original["ps_measure"][i];
        let plan = ps_measure_script(&ps_classify(text.as_str().unwrap()), &limits);
        check("ps_measure", i, "script", format!("{:?}", plan.script.as_deref().map(without_kept_errors)), format!("{:?}", opt_str(&theirs["script"]).map(|s| to_en(&s))));
        let tparts = theirs["parts"].as_array().unwrap();
        check("ps_measure", i, "parts", plan.parts.len().to_string(), tparts.len().to_string());
        for (p, t) in plan.parts.iter().zip(tparts) {
            check("ps_measure", i, "kind", p.risk.kind(), opt_str(&t["kind"]).unwrap());
            check("ps_measure", i, "label", p.risk.label(), opt_str(&t["label"]).unwrap());
            check("ps_measure", i, "code", format!("{:?}", p.code.as_deref().map(without_kept_errors)), format!("{:?}", opt_str(&t["code"]).map(|s| to_en(&s))));
            check("ps_measure", i, "skip", format!("{:?}", p.skip.as_ref().map(skip_pl)), format!("{:?}", opt_str(&t["skip"])));
            check("ps_measure", i, "note", format!("{:?}", p.note.as_ref().map(note_pl)), format!("{:?}", opt_str(&t["note"])));
        }
    }
    for (i, case) in corpus["ps_read"].as_array().unwrap().iter().enumerate() {
        let theirs = &original["ps_read"][i];
        let risks = ps_classify(case[0].as_str().unwrap());
        let k = case[1].as_u64().unwrap() as usize;
        let reading = read_ps_measure(k, &risks[k], &to_en(case[2].as_str().unwrap()), None, &limits);
        let (summary, lines, more, note) = polish(&reading);
        check("ps_read", i, "summary", summary, opt_str(&theirs["summary"]).unwrap());
        let tlines: Vec<String> = theirs["lines"].as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
        check("ps_read", i, "lines", format!("{lines:?}"), format!("{tlines:?}"));
        check("ps_read", i, "more", more.to_string(), theirs["more"].as_u64().unwrap().to_string());
        check("ps_read", i, "note", format!("{note:?}"), format!("{:?}", opt_str(&theirs["note"])));
    }
    for (k, u) in known.iter().zip(used) {
        if !u {
            problems.push(format!("stale known difference (the port now agrees, or the case is gone): {}[{}].{}", k.section, k.index, k.field));
        }
    }
    assert!(problems.is_empty(), "{} differences from the original:\n{}", problems.len(), problems.join("\n"));
    n
}

#[test]
fn recorded_original_results() {
    let n = compare(&fixture("differential.json"));
    eprintln!("differential (recorded): {n} values agree with the original, {} known differences", known_differences().len());
}

#[test]
fn live_original_results() {
    let harness = match std::env::var_os("PARTNERIT_HARNESS_DIR") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Projekty").join("GIT").join("harness"),
    };
    if !harness.join("mods/claude/blast-radius/hooks/blast-radius.mjs").is_file() {
        eprintln!("differential (live): SKIPPED, no harness checkout at {}", harness.display());
        return;
    }
    if !Command::new("node").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
        eprintln!("differential (live): SKIPPED, node is not available");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let out_file = tmp.path().join("differential.json");
    let out = Command::new("node").arg(crate_dir().join("scripts/differential.mjs")).arg("--harness").arg(&harness).arg("--out").arg(&out_file).output().expect("run differential.mjs");
    assert!(out.status.success(), "differential.mjs failed: {}", String::from_utf8_lossy(&out.stderr));
    let mut live = read_json(out_file);
    let mut recorded = fixture("differential.json");
    live["harness_commit"] = Value::Null;
    recorded["harness_commit"] = Value::Null;
    assert!(live == recorded, "the original's results changed since tests/fixtures/differential.json was recorded; run scripts/differential.mjs --out tests/fixtures/differential.json and review the diff");
    let n = compare(&live);
    eprintln!("differential (live): {n} values agree with the original at {}", harness.display());
}
