//! What a person is shown of an incident: the original lines (in memory) and the redacted excerpt (stored).

use partnerit_audit::{Reach, Reached};
use partnerit_secrets::{
    command_secret, CommandShell, Detected, Evidence, Excerpt, Gone, HitGroups, Incident, IncidentSink, IncidentStore, Missing, Occurrence, Origin, Redaction,
    RedactionContext, Route, Subject, SubjectKind, Where, Who, MAX_EXCERPT_BYTES, MAX_HELD, MAX_SUBJECT_CHARS,
};
use serde_json::{json, Value};
use time::OffsetDateTime;

/// Visibly fake tokens, assembled at run time.
fn token(seed: &str) -> String {
    ["gh", "p_", &seed.repeat(4)[..36]].concat()
}

fn one() -> String {
    token("FaKe0ExAmPlE1q7W9z2X")
}

fn two() -> String {
    token("ExAmPlE1q7W9z2XFaKe0")
}

fn occurrence(id: &str) -> Occurrence {
    Occurrence {
        id: id.into(),
        who: Who::default(),
        where_: Where::default(),
        at: OffsetDateTime::from_unix_timestamp(1_796_724_000).unwrap(),
        route: Route::ClaudeCodeTool,
        origin: Origin::Hook { cli: "claude".into(), event: "post_tool".into() },
        field: Some("content".into()),
        reached: Reached { model: Reach::No, host: Reach::No, disk: Reach::Unknown },
    }
}

fn redact(text: &str) -> Redaction {
    RedactionContext::with_key([7; 32]).redact(text)
}

fn first(text: &str) -> Detected {
    Detected::from_hit(&redact(text).hits[0], occurrence("inc-1"))
}

/// What `text.slice(start, end)` gives in JavaScript.
fn slice(text: &str, start: usize, end: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    String::from_utf16(&units[start..end]).unwrap()
}

fn marked(e: &Excerpt) -> String {
    slice(&e.text, e.marker.start, e.marker.end)
}

fn valued(e: &Evidence) -> String {
    let v = e.value().expect("a value");
    slice(e.expose(), v.start, v.end)
}

#[test]
fn both_forms_show_the_same_lines_and_the_place_in_javascript_units() {
    let t = one();
    let text = format!("a\nb\nc 🔑\nd żółć\ne 🔑 TOKEN={t} # ż\nf\ng\nh\ni\n");
    let d = first(&text);
    let e = d.evidence.as_ref().unwrap();
    assert_eq!(e.expose(), format!("b\nc 🔑\nd żółć\ne 🔑 TOKEN={t} # ż\nf\ng\nh"));
    assert_eq!((e.first_line(), e.cut_start(), e.cut_end(), e.value_cut()), (2, false, false, false));
    assert!(t.ends_with(&valued(e)) && valued(e).len() >= 36, "{}", valued(e).len());
    let x = d.incident.excerpt.as_ref().unwrap();
    assert_eq!(x.text, "b\nc 🔑\nd żółć\ne 🔑 TOKEN=[REDACTED:github-token:1] # ż\nf\ng\nh");
    assert_eq!((marked(x), x.first_line, x.cut_start, x.cut_end), ("[REDACTED:github-token:1]".to_string(), 2, false, false));
    assert_eq!(d.incident.marker.as_deref(), Some("[REDACTED:github-token:1]"));
    assert_eq!(d.incident.excerpt_missing, None);
}

#[test]
fn two_secrets_on_neighbouring_lines_are_both_gone_from_the_stored_form() {
    let (a, b) = (one(), two());
    let r = redact(&format!("# two\nA={a}\nB={b}\nend\n"));
    assert_eq!(r.hits.len(), 2);
    for (i, h) in r.hits.iter().enumerate() {
        let d = Detected::from_hit(h, occurrence("inc-1"));
        let stored = serde_json::to_string(&d.incident).unwrap();
        assert!(!stored.contains(&a[4..]) && !stored.contains(&b[4..]), "{stored}");
        assert_eq!(marked(d.incident.excerpt.as_ref().unwrap()), format!("[REDACTED:github-token:{}]", i + 1));
        // The person sees both.
        let shown = d.evidence.unwrap();
        assert!(shown.expose().contains(&a) && shown.expose().contains(&b));
    }
}

#[test]
fn long_lines_are_cut_around_the_value_and_never_through_a_marker() {
    let (a, b) = (one(), two());
    // The second secret crosses the edge of the cut, at every place it can.
    for gap in (900..1100).step_by(7) {
        let text = format!("{} A={a} {} B={b} {}", "lorem ".repeat(900), "x ".repeat(gap / 2), "ipsum ".repeat(900));
        let d = first(&text);
        let e = d.evidence.unwrap();
        assert!(e.expose().len() <= MAX_EXCERPT_BYTES && e.cut_start() && e.cut_end() && e.first_line() == 1);
        assert!(a.ends_with(&valued(&e)));
        let x = d.incident.excerpt.expect("an excerpt");
        assert!(x.text.len() <= MAX_EXCERPT_BYTES && x.cut_start && x.cut_end, "{gap}");
        assert_eq!(marked(&x), "[REDACTED:github-token:1]");
        assert_eq!(x.text.matches("[REDACTED").count(), x.text.matches(":1]").count() + x.text.matches(":2]").count(), "{gap}: half a marker");
        for i in 4..b.len() - 6 {
            assert!(!x.text.contains(&b[i..i + 6]), "{gap}: a part of the second secret");
        }
    }
}

#[test]
fn a_value_that_stands_there_again_is_replaced_or_the_excerpt_left_out() {
    // Only the first line says that it is a password.
    let pw = "Fk9Q-EXAMPLE-ST2x";
    let r = redact(&format!("password={pw}\nlogin alice {pw} now\n"));
    let x = Detected::from_hit(&r.hits[0], occurrence("i")).incident.excerpt.expect("an excerpt");
    assert!(!x.text.contains(pw) && x.text.matches("[REDACTED:password:1]").count() == 2, "{}", x.text);
    assert_eq!(marked(&x), "[REDACTED:password:1]");
    // Its marker between ordinary words would tell a value like one.
    let r = redact("password=Fk9Qz\nlogin alice Fk9Qz now\n");
    let d = Detected::from_hit(&r.hits[0], occurrence("i"));
    assert_eq!((d.incident.excerpt, d.incident.excerpt_missing), (None, Some(Missing::Unreliable)));
    assert!(d.evidence.unwrap().expose().contains("Fk9Qz now"));
}

/// The edge of a long line cuts through the second place of the value, which no rule recognises: at every place it can.
#[test]
fn a_repeated_value_is_never_cut_at_the_edge() {
    let pw = "Fk9Q7EXAMPLE5zX3mW8t";
    let base64 = "Rms5UTdFWEFNUExFNXpYM21XOHQ=";
    for again in [pw, base64] {
        for gap in (960..1040).step_by(3) {
            let (near, far) = (".".repeat(gap), ".".repeat(3000));
            for text in [format!("{far} password={pw} {near}{again}{far}"), format!("{far}{again}{near} password={pw} {far}")] {
                let i = Detected::from_hit(&redact(&text).hits[0], occurrence("i")).incident;
                let shown = i.excerpt.map(|e| e.text).unwrap_or_default();
                assert!((0..=again.len() - 5).all(|k| !shown.contains(&again[k..k + 5])), "{gap}: a part of the value");
            }
        }
        let text = format!("{0} password={pw} {1}{again}{0}", ".".repeat(3000), ".".repeat(1010));
        assert!(Detected::from_hit(&redact(&text).hits[0], occurrence("i")).incident.excerpt.is_some(), "the edge moves, the excerpt stays");
    }
}

#[test]
fn a_value_another_field_shows_bare_leaves_the_excerpt_out() {
    let (pw, t) = ("Fk9Q-EXAMPLE-ST2x", one());
    let mut ctx = RedactionContext::with_key([7; 32]);
    let mut groups = HitGroups::new();
    for text in [format!("password={pw}"), format!("login {pw}\nT={t}\n")] {
        for h in ctx.redact(&text).hits {
            groups.add("f", h);
        }
    }
    let found: Vec<Incident> = groups.into_vec().iter().map(|(_, h, _)| Incident::from_hit(h, occurrence("i"))).collect();
    assert!(found[0].excerpt.is_some());
    assert_eq!(found[1].excerpt_missing, Some(Missing::Unreliable));
    assert!(!serde_json::to_string(&found).unwrap().contains(pw));
    // The same for its base64, in the other field and in the subject.
    let base64 = "Rms5US1FWEFNUExFLVNUMng=";
    let mut groups = HitGroups::new();
    for text in [format!("password={pw}"), format!("login {base64}\nT={t}\n")] {
        for h in ctx.redact(&text).hits {
            groups.add("f", h);
        }
    }
    let found: Vec<Incident> = groups.into_vec().iter().map(|(_, h, _)| Incident::from_hit(h, occurrence("i"))).collect();
    assert_eq!(found[1].excerpt_missing, Some(Missing::Unreliable));
    let d = first(&format!("password={pw}\n"));
    assert_eq!(d.about(Subject::new(SubjectKind::Command, &format!("grep {base64} notes"))).incident.subject, None);
}

#[test]
fn a_key_block_shows_its_beginning_and_is_one_marker_in_the_stored_form() {
    let line = "RkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtF";
    let key = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}-----END OPENSSH PRIVATE KEY-----", format!("{line}\n").repeat(40));
    let d = first(&format!("$ cat key\n{key}\n$ date\n"));
    let e = d.evidence.unwrap();
    assert!(e.value_cut() && e.cut_end() && valued(&e).starts_with("-----BEGIN") && valued(&e).len() == 1024);
    let x = d.incident.excerpt.unwrap();
    assert_eq!(x.text, "$ cat key\n[REDACTED:private-key:1]\n$ date\n");
}

#[test]
fn a_text_with_too_many_secrets_has_no_stored_excerpts() {
    let text: String = (0..MAX_HELD + 1).map(|i| format!("password=Fk9Q-EXAMPLE-ST{i}\n")).collect();
    let r = redact(&text);
    assert_eq!(r.hits.len(), MAX_HELD + 1);
    let d = Detected::from_hit(&r.hits[0], occurrence("i"));
    assert_eq!(d.incident.excerpt_missing, Some(Missing::TooMany));
    assert!(d.evidence.is_some());
    assert!(r.hits[MAX_HELD].shown.is_none());
}

/// Behind the limit of groups a value is not kept, so it cannot be looked for in the excerpts and in the subject.
#[test]
fn a_value_behind_the_limit_of_groups_is_in_no_excerpt_and_no_subject() {
    let pw = "Fk9Q-EXAMPLE-V7x";
    let lines = |from: usize, n: usize| (from..from + n).map(|i| format!("password=Zk7q-EXAMPLE-ST{i}\n")).collect::<String>();
    let found = |second: usize| {
        let mut ctx = RedactionContext::with_key([7; 32]);
        let mut groups = HitGroups::new();
        for text in [format!("{}login {pw}\n{}", lines(0, 5), lines(5, 85)), format!("{}password={pw}\n", lines(90, second))] {
            for h in ctx.redact(&text).hits {
                groups.add("f", h);
            }
        }
        let mut found: Vec<Detected> = groups.into_vec().iter().map(|(_, h, _)| Detected::from_hit(h, occurrence("i"))).collect();
        Detected::all_about(&mut found, Subject::new(SubjectKind::Command, &format!("grep {pw} notes")));
        found.into_iter().map(|d| d.incident).collect::<Vec<Incident>>()
    };
    // The value within the limit and behind it.
    for second in [5, 50] {
        assert!(!serde_json::to_string(&found(second)).unwrap().contains(pw), "{second}");
    }
    assert_eq!(found(5)[40].excerpt_missing, None);
    assert_eq!(found(50)[40].excerpt_missing, Some(Missing::TooMany));
}

#[test]
fn a_nul_keeps_the_marker_in_its_place_on_the_server() {
    let x = first(&format!("a\0b {}", one())).incident.excerpt.unwrap();
    assert!(x.text.starts_with("a\u{FFFD}b ") && marked(&x) == "[REDACTED:github-token:1]");
}

#[test]
fn commands() {
    let refused = |c: &str| {
        let s = command_secret(c, CommandShell::Posix).expect("a secret");
        Detected::from_command(&s, c, None, occurrence("i"))
    };
    // The rule says where the value is.
    let t = one();
    let d = refused(&format!("deploy {t} --to prod"));
    let e = d.evidence.unwrap();
    assert!(e.expose() == format!("deploy {t} --to prod") && t.ends_with(&valued(&e)));
    let x = d.incident.excerpt.expect("an excerpt");
    assert_eq!((x.text.as_str(), marked(&x).as_str()), ("deploy ghp_[REDACTED:github-token:1] --to prod", "[REDACTED:github-token:1]"));
    // A driver's rule, whose value this crate finds again.
    let d = refused("sshpass -p Fk9Q-EXAMPLE-ST ssh u@h.example");
    assert!(d.incident.rule.starts_with("posix."), "{}", d.incident.rule);
    assert_eq!(valued(d.evidence.as_ref().unwrap()), "Fk9Q-EXAMPLE-ST");
    let x = d.incident.excerpt.expect("an excerpt");
    assert!(x.text.starts_with("sshpass -p [REDACTED:") && x.text.ends_with(" ssh u@h.example"), "{}", x.text);
    // The place is not known: the person sees the command, nothing is stored of it.
    let c = "sshpass $OPTS -p Fk9Q-EXAMPLE-ST ssh u@h.example";
    let d = refused(c);
    assert!(d.incident.rule.starts_with("posix."), "{}", d.incident.rule);
    assert_eq!((d.incident.excerpt, d.incident.excerpt_missing), (None, Some(Missing::NoRange)));
    let e = d.evidence.unwrap();
    assert_eq!((e.expose(), e.value()), (c, None));
    // The same kind of rule, but a text rule knows the value: without it nothing is refused any more, so it was the secret.
    let c = format!("export TOKEN={t}; deploy");
    let d = refused(&c);
    assert!(d.incident.rule.starts_with("posix."), "{}", d.incident.rule);
    assert_eq!((d.incident.excerpt.unwrap().text.as_str(), d.incident.excerpt_missing), ("export TOKEN=[REDACTED:github-token:1]; deploy", None));
    assert!(t.ends_with(&valued(&d.evidence.unwrap())));
    // A second secret is replaced too; where its place is not known, the rest is not safe.
    let d = refused(&format!("export TOKEN={t}; sshpass -p Fk9Q-EXAMPLE-ST ssh u@h.example"));
    assert!(!d.incident.excerpt.expect("an excerpt").text.contains("Fk9Q"));
    let d = refused(&format!("export TOKEN={t}; sshpass $OPTS -p Fk9Q-EXAMPLE-ST ssh u@h.example"));
    assert_eq!((d.incident.excerpt, d.incident.excerpt_missing), (None, Some(Missing::NoRange)));
    // An encoded command is one value: the whole argument is replaced. (It says `$p = ConvertTo-SecureString 'Fk9Q-EXAMPLE-ST' -AsPlainText -Force`.)
    let encoded = "JABwACAAPQAgAEMAbwBuAHYAZQByAHQAVABvAC0AUwBlAGMAdQByAGUAUwB0AHIAaQBuAGcAIAAnAEYAawA5AFEALQBFAFgAQQBNAFAATABFAC0AUwBUACcAIAAtAEEAcwBQAGwAYQBpAG4AVABlAHgAdAAgAC0ARgBvAHIAYwBlAA==";
    let c = format!("powershell -EncodedCommand {encoded}");
    let s = command_secret(&c, CommandShell::PowerShell).expect("a secret");
    let x = Detected::from_command(&s, &c, None, occurrence("i")).incident.excerpt.expect("an excerpt");
    // A marker from an earlier result is no secret, although `-token:` can be a parameter.
    assert_eq!(command_secret("echo ghp_[REDACTED:github-token:1]; Get-Service x", CommandShell::PowerShell), None);
    assert!(x.text.starts_with("powershell -EncodedCommand [REDACTED:") && x.text.ends_with(']'), "{}", x.text);
}

#[test]
fn a_subject_is_redacted_bounded_and_left_out_where_it_is_not_safe() {
    let t = one();
    let s = Subject::new(SubjectKind::Command, &format!("curl -d @{t} https://h.example")).unwrap();
    assert!(!s.text.contains(&t[4..]) && s.text.contains("[REDACTED:github-token:1]"));
    assert!(!Subject::new(SubjectKind::Command, "sshpass -p Fk9Q-EXAMPLE-ST ssh u@h.example").unwrap().text.contains("Fk9Q"));
    assert_eq!(Subject::new(SubjectKind::Command, "sshpass $OPTS -p Fk9Q-EXAMPLE-ST ssh u@h.example"), None, "the rule does not say where the value is");
    assert_eq!(Subject::new(SubjectKind::File, "  "), None);
    let long = Subject::new(SubjectKind::File, &"ż/".repeat(MAX_SUBJECT_CHARS)).unwrap();
    assert!(long.text.chars().count() == MAX_SUBJECT_CHARS && long.text.ends_with('…'));
    // The command names the value in a way no rule knows.
    let d = first("password=Fk9Q-EXAMPLE-ST2x\n");
    assert_eq!(d.clone().about(Subject::new(SubjectKind::Command, "grep Fk9Q-EXAMPLE-ST2x notes")).incident.subject, None);
    assert_eq!(d.about(Subject::new(SubjectKind::File, "/w/notes.txt")).incident.subject.unwrap().text, "/w/notes.txt");
}

#[test]
fn nothing_prints_the_original() {
    let d = first(&format!("T={}\n", one()));
    let r = redact(&format!("T={}\n", one()));
    for text in [format!("{d:?}"), format!("{d:#?}"), format!("{:?}", d.evidence), format!("{r:?}"), serde_json::to_string(&d.incident).unwrap()] {
        assert!(!text.contains(&one()[4..]), "{text}");
    }
    assert!(RedactionContext::new().without_excerpts().redact(&one()).hits[0].shown.is_none());
}

#[test]
fn records_of_earlier_and_later_versions_load() {
    let mut v = serde_json::to_value(first(&one()).incident).unwrap();
    v["excerpt_missing"] = "a_reason_of_the_future".into();
    assert_eq!(serde_json::from_value::<Incident>(v.clone()).unwrap().excerpt_missing, Some(Missing::Other));
    for k in ["excerpt", "excerpt_missing", "subject", "agent_tool", "command"] {
        v.as_object_mut().unwrap().remove(k);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("incidents.json");
    std::fs::write(&path, serde_json::json!({"v": 1, "incidents": [v.clone()]}).to_string()).unwrap();
    let i = IncidentStore::open(&path, None).unwrap().get("inc-1").unwrap();
    assert_eq!((&i.excerpt, i.excerpt_missing, &i.subject, &i.agent_tool), (&None, None, &None, &None));
    assert_eq!(serde_json::to_value(&i).unwrap(), v, "and are written as they were");
}

#[test]
fn the_store_holds_the_original_until_the_decision_the_end_of_the_login_or_the_restart() {
    use partnerit_secrets::Decision::Dismiss;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("incidents.json");
    let store = IncidentStore::open(&path, None).unwrap();
    let t = one();
    let put = |id: &str| store.record_detected(Detected::from_hit(&redact(&format!("T={t}\n")).hits[0], occurrence(id)));
    put("a");
    put("b");
    store.record(first(&t).incident);
    assert!(store.evidence("a").unwrap().expose().contains(&t));
    assert_eq!(store.evidence("inc-1"), Err(Gone::NotKept));
    assert_eq!((store.note_look("a", true), store.note_look("a", true)), (false, true));
    // Decided: gone, also when the decision is taken back; the redacted excerpt stays.
    let at = store.decide("a", Dismiss, "alice", OffsetDateTime::now_utc()).unwrap().state.decided_at().unwrap().to_string();
    assert_eq!(store.evidence("a"), Err(Gone::Decided));
    store.reopen("a", &at).unwrap();
    assert_eq!(store.evidence("a"), Err(Gone::Decided));
    assert!(store.get("a").unwrap().excerpt.is_some());
    // The login ended; a session that still closes reports another one.
    store.drop_evidence();
    put("c");
    assert_eq!((store.evidence("b"), store.evidence("c")), (Err(Gone::SignedOut), Err(Gone::SignedOut)));
    store.hold_evidence();
    for i in 0..=MAX_HELD {
        put(&format!("n{i}"));
    }
    assert_eq!(store.evidence("n0"), Err(Gone::Limit));
    assert!(store.evidence("n1").is_ok());
    let file = std::fs::read_to_string(&path).unwrap();
    assert!(!file.contains(&t[4..]) && file.contains("T=ghp_[REDACTED:github-token:1]"));
    drop(store);
    let store = IncidentStore::open(&path, None).unwrap();
    assert_eq!(store.evidence("n1"), Err(Gone::EarlierRun));
    assert_eq!(marked(&store.get("n1").unwrap().excerpt.unwrap()), "[REDACTED:github-token:1]");
}

/// A shorter value inside a longer one does not leave the rest of the longer one in an excerpt.
#[test]
fn a_value_inside_a_longer_one() {
    let r = redact("password=Fk9Q-EXAMPLE\nadmin_password=Fk9Q-EXAMPLE-ST2x\nlogin alice Fk9Q-EXAMPLE-ST2x now\n");
    for h in &r.hits {
        let shown = serde_json::to_string(&Incident::from_hit(h, occurrence("a"))).unwrap();
        assert!(!shown.contains("ST2x"), "{shown}");
    }
}

/// The edge of an excerpt, or of a long subject, that cuts through the value another field showed.
#[test]
fn a_value_cut_at_an_edge() {
    let pw = "Fk9Q-EXAMPLE-ST2x-Fk9Q-EXAMPLE-ST2x";
    let t = one();
    // Every position of the bare value around the edge of the excerpt.
    for gap in 900..2100 {
        let mut ctx = RedactionContext::with_key([7; 32]);
        let mut groups = HitGroups::new();
        for text in [format!("password={pw}"), format!("T={t} {}{pw}{}", ". ".repeat(gap / 2), " .".repeat(1200))] {
            for h in ctx.redact(&text).hits {
                groups.add("f", h);
            }
        }
        let found: Vec<Incident> = groups.into_vec().iter().map(|(_, h, _)| Incident::from_hit(h, occurrence("i"))).collect();
        assert!(!serde_json::to_string(&found).unwrap().contains("Fk9Q"), "{gap}");
    }
    let d = first(&format!("password={pw}\n"));
    let long = format!("grep {} {pw}", "a ".repeat(240));
    assert_eq!(d.about(Subject::new(SubjectKind::Command, &long)).incident.subject, None);
}

/// The incident that sums up the rest says how many different secrets it stands for: not the hits, and no other incident does.
#[test]
fn the_incident_of_the_rest_says_how_many_secrets_it_stands_for() {
    let mut ctx = RedactionContext::with_key([7; 32]);
    let mut groups = HitGroups::new();
    let text = (0..103).map(|i| format!("password=Zk7q-EXAMPLE-ST{i}\n")).collect::<String>();
    for h in ctx.redact(&format!("{text}{text}")).hits {
        groups.add("f", h);
    }
    let found: Vec<Value> = groups.into_vec().iter().map(|(_, h, n)| {
        let mut i = Incident::from_hit(h, occurrence("i"));
        i.occurrences = *n;
        serde_json::to_value(i).unwrap()
    }).collect();
    let (rest, others) = found.split_last().unwrap();
    assert_eq!((&rest["more_secrets"], &rest["excerpt_missing"], &rest["occurrences"]), (&json!(3), &json!("too_many"), &json!(6)));
    assert!(others.iter().all(|i| i.get("more_secrets").is_none() && i["excerpt_missing"] == json!("too_many")));
    // The record is read back as it was written; one of an earlier version has only the reason, or neither.
    let back: Incident = serde_json::from_value(rest.clone()).unwrap();
    assert_eq!((back.excerpt_missing, &serde_json::to_value(&back).unwrap()), (Some(Missing::Rest(3)), rest));
    for (without, read) in [(&["more_secrets"][..], Some(Missing::TooMany)), (&["more_secrets", "excerpt_missing"], None)] {
        let mut old = rest.clone();
        without.iter().for_each(|k| drop(old.as_object_mut().unwrap().remove(*k)));
        assert_eq!(serde_json::from_value::<Incident>(old).unwrap().excerpt_missing, read);
    }
}
