//! The incident record never carries the secret; the command check reuses the driver rules; the audit adapter.

mod common;

use partnerit_audit::{ConversationId, Reach, Reached, Redactor as _, SecretRoute};
use partnerit_secrets::{
    command_secret, AuditRedactor, CommandShell, Incident, Occurrence, Origin, RedactionContext, Route, State, Where, Who,
    REACH_UNKNOWN,
};
use time::OffsetDateTime;

fn occurrence(at: OffsetDateTime) -> Occurrence {
    Occurrence {
        id: "inc-q".into(),
        who: Who { user: Some("u-q".into()), conversation: Some(ConversationId::native("c-q").unwrap()) },
        where_: Where { system: Some("sys-q".into()), host: Some("h-q".into()), session: Some("s-q".into()) },
        at,
        route: Route::ToolResult,
        origin: Origin::ToolCall { tool: "tmux_ssh_run".into(), call_id: "k-q".into() },
        field: Some("output".into()),
        reached: REACH_UNKNOWN,
    }
}

fn at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap()
}

#[test]
fn serialized_incident_never_contains_the_secret_or_a_part_of_it() {
    let (mut checked, mut excerpts, mut without) = (0, 0, Vec::new());
    for p in common::positives() {
        // A fixed key keeps the correlation keys stable, so this test cannot pass or fail by chance.
        let r = RedactionContext::with_key([3; 32]).redact(&p.text);
        assert!(!r.hits.is_empty(), "entry {}", p.name);
        for h in &r.hits {
            let secret = &p.text[h.original.clone()];
            let incident = Incident::from_hit(h, occurrence(at()));
            // The excerpt has what stands around the secret, which can share words with it (the fixtures repeat the same fake
            // text in a public key and the private one): no line of the secret may be there.
            match &incident.excerpt {
                Some(e) => {
                    assert!(!secret.lines().any(|l| !l.is_empty() && e.text.contains(l)), "entry {}: the excerpt contains the secret\n{}", p.name, e.text);
                    excerpts += 1;
                }
                None => without.push(format!("{}: {:?}", p.name, incident.excerpt_missing)),
            }
            let json = serde_json::to_string(&Incident { excerpt: None, ..incident.clone() }).unwrap();
            let chars: Vec<char> = secret.chars().collect();
            for w in chars.windows(4) {
                let part: String = w.iter().collect();
                assert!(!json.contains(&part), "entry {}: the incident contains {part:?} of the secret\n{json}", p.name);
            }
            // And it round-trips.
            let back: Incident = serde_json::from_str(&serde_json::to_string(&incident).unwrap()).unwrap();
            assert_eq!(back, incident);
            checked += 1;
        }
    }
    // Leaving the excerpt out is for the unusual text, not the rule.
    assert!(excerpts * 10 >= checked * 9, "{excerpts} of {checked}: {without:#?}");
    assert!(checked > 60, "only {checked} hits checked");
}

#[test]
fn incident_fields_and_state_changes() {
    let r = RedactionContext::with_key([4; 32]).redact("line one\npassword=Fk9Q-EXAMPLE-ST\n");
    let mut i = Incident::from_hit(&r.hits[0], occurrence(at()));
    assert_eq!(i.rule, "text.secret.config.password");
    assert_eq!(i.secret_type, "password");
    assert_eq!(i.marker.as_deref(), Some("[REDACTED:password:1]"));
    assert_eq!(i.location.line, Some(2));
    assert_eq!(i.location.offset, Some(18));
    assert_eq!(i.detected_at, "2026-01-01T00:00:00.000Z");
    assert_eq!(i.state, State::Open);
    i.confirm("u-q", at()).unwrap();
    assert!(matches!(i.state, State::Confirmed { .. }));
    assert!(i.dismiss("u-q", at()).is_err(), "a decided incident stays decided");

    let json = serde_json::to_value(&i).unwrap();
    for field in ["id", "who", "where", "detected_at", "route", "rule", "secret_type", "marker", "location", "reached", "state", "correlation"] {
        assert!(json.get(field).is_some(), "field {field} missing: {json}");
    }
    assert_eq!(json["reached"], serde_json::json!({"model": "unknown", "host": "unknown", "disk": "unknown"}));
    assert_eq!(json["route"], "tool_result");
}

#[test]
fn routes_convert_to_the_audit_type() {
    assert_eq!(SecretRoute::from(Route::ToolResult), SecretRoute::ToolResult);
    assert_eq!(SecretRoute::from(Route::Command), SecretRoute::Command);
    assert_eq!(SecretRoute::from(Route::ClaudeCodeTool), SecretRoute::ClaudeCodeTool);
    assert_eq!(SecretRoute::from(Route::CopilotTool), SecretRoute::CopilotTool);
    assert_eq!(SecretRoute::from(Route::PiTool), SecretRoute::PiTool);
    assert_eq!(SecretRoute::from(Route::GrokTool), SecretRoute::GrokTool);
    assert_eq!(serde_json::to_value(SecretRoute::from(Route::AntigravityTool)).unwrap(), "antigravity_tool");
    assert_eq!(SecretRoute::from(Route::OpenCodeTool), SecretRoute::OpenCodeTool);
    assert_eq!(SecretRoute::from(Route::UserPrompt), SecretRoute::UserPrompt);
}

#[test]
fn same_secret_twice_in_one_context_shares_the_correlation_key() {
    let mut ctx = RedactionContext::with_key([5; 32]);
    let a = ctx.redact("token: Fk9Q-EXAMPLE-SAME\n");
    let b = ctx.redact("API_KEY=Fk9Q-EXAMPLE-SAME\n");
    let ia = Incident::from_hit(&a.hits[0], occurrence(at()));
    let ib = Incident::from_hit(&b.hits[0], occurrence(at()));
    assert_eq!(ia.correlation, ib.correlation);
    assert_eq!(a.hits[0].number, b.hits[0].number);
    let other = RedactionContext::with_key([6; 32]).redact("token: Fk9Q-EXAMPLE-SAME\n");
    assert_ne!(Some(other.hits[0].correlation.clone()), ia.correlation, "keys of different contexts do not compare");
}

#[test]
fn command_check_reuses_the_driver_rules_and_adds_text_rules() {
    let c = command_secret("sshpass -p Fk9Q ssh admin@host", CommandShell::Posix).unwrap();
    assert_eq!(c.rule, "posix.secret.sshpass");
    assert_eq!(c.range, Some(11..15), "the value, which the driver's rule does not tell");
    let c = command_secret("$p = ConvertTo-SecureString 'Fk9Q' -AsPlainText -Force", CommandShell::PowerShell).unwrap();
    assert!(c.rule.starts_with("ps.secret."), "{}", c.rule);
    let jwt = common::expand("curl -H 'X-Session: {{JWT}}' https://example.test/");
    let c = command_secret(&jwt, CommandShell::Posix).unwrap();
    assert_eq!(c.rule, "text.secret.jwt.token");
    assert!(c.range.is_some());
    let ctx = RedactionContext::with_key([2; 32]);
    let i = Incident::from_command(&c, ctx.correlation_of(&jwt, c.range.clone().unwrap()), Occurrence { route: Route::Command, ..occurrence(at()) });
    assert_eq!(i.marker, None);
    assert!(i.correlation.is_some());
    // The masking exception of tmux.sh: a sed pattern that hides passwords is not a secret.
    assert_eq!(command_secret("sed 's/password=[^ ]*/password=<HIDDEN>/' /etc/app.conf", CommandShell::Posix), None);
    assert_eq!(command_secret("systemctl status nginx", CommandShell::Posix), None);
}

#[test]
fn audit_redactor_reports_rules_and_original_positions() {
    let text = "connect with password=Fk9Q-EXAMPLE-AUD now";
    let r = AuditRedactor.redact(text);
    assert_eq!(r.text, "connect with password=[REDACTED:password:1] now");
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].rule, "text.secret.config.password");
    assert_eq!(&text[r.hits[0].position..r.hits[0].position + r.hits[0].length], "Fk9Q-EXAMPLE-AUD");
}

#[test]
fn audit_event_carries_rule_and_route_only() {
    let r = RedactionContext::with_key([4; 32]).redact("password=Fk9Q-EXAMPLE-EV\n");
    let i = Incident::from_hit(&r.hits[0], Occurrence { reached: Reached { model: Reach::No, host: Reach::Yes, disk: Reach::Unknown }, ..occurrence(at()) });
    let json = serde_json::to_string(&serde_json::json!({ "event": format!("{:?}", i.audit_event()) })).unwrap();
    assert!(json.contains("text.secret.config.password"));
    assert!(!json.contains("Fk9Q"));
}

/// What a command became is a field an older record lacks, and a word an older program may not know.
#[test]
fn a_command_outcome_is_optional_and_open() {
    use partnerit_secrets::CommandOutcome;
    let c = command_secret("sshpass -p Fk9Q ssh admin@host", CommandShell::Posix).unwrap();
    let i = Incident::from_command(&c, None, Occurrence { route: Route::Command, ..occurrence(at()) });
    let mut v = serde_json::to_value(&i).unwrap();
    assert!(v.get("command").is_none());
    assert_eq!(serde_json::from_value::<Incident>(v.clone()).unwrap().command, None);
    for (word, outcome) in [("ran", CommandOutcome::Ran), ("held", CommandOutcome::Held), ("refused", CommandOutcome::Refused), ("from-the-future", CommandOutcome::Other)] {
        v["command"] = serde_json::json!(word);
        assert_eq!(serde_json::from_value::<Incident>(v.clone()).unwrap().command, Some(outcome));
    }
}

/// The text rules reach commands through [`command_secret`], in both shells: what the driver rules do not know (SQL in
/// `mysql -e`, Redis, `cmdkey` typed into a POSIX-checked terminal) is refused, and a command that only names the
/// setting, or takes the password from a variable, is not.
#[test]
fn command_check_refuses_administrator_literals() {
    let both = [CommandShell::Posix, CommandShell::PowerShell];
    for (cmd, rule) in [
        ("cmdkey /add:srv01 /user:fake /pass:Fk9Q-EXAMPLE", "text.secret.windows.cmdkey"),
        ("net user fakeadmin Fk9Q-EXAMPLE /add", "text.secret.windows.net-user"),
        ("$p = ConvertTo-SecureString Fk9Q-EXAMPLE -AsPlainText -Force", "text.secret.windows.secure-string"),
        (r#"mysql -e "CREATE USER 'app'@'%' IDENTIFIED BY 'Fk9Q-EXAMPLE'""#, "text.secret.sql.identified-by"),
        (r#"psql -c "ALTER ROLE app PASSWORD 'Fk9Q-EXAMPLE'""#, "text.secret.sql.role-password"),
        (r#"mysql -e "SET PASSWORD FOR app = 'Fk9Q-EXAMPLE'""#, "text.secret.sql.set-password"),
        ("redis-cli CONFIG SET requirepass Fk9Q-EXAMPLE", "text.secret.redis.password"),
        ("snmp-server community Fk9Q-EXAMPLE RO", "text.secret.cisco.snmp-community"),
        ("enable secret Fk9Q-EXAMPLE", "text.secret.cisco.account-password"),
    ] {
        assert_eq!(command_secret(cmd, CommandShell::Posix).map(|c| c.rule).as_deref(), Some(rule), "{rule}");
        for shell in both {
            assert!(command_secret(cmd, shell).is_some(), "{rule} in {shell:?}");
        }
    }
    for cmd in [
        "grep requirepass /etc/redis/redis-6379.conf",
        "redis-cli CONFIG GET requirepass",
        r#"mysql -e "CREATE USER 'app'@'%' IDENTIFIED BY '$DB_PASS'""#,
        r#"psql -c "ALTER ROLE app PASSWORD '$PW'""#,
        "show running-config | include snmp-server community",
        "show running-config | include enable secret",
        "cmdkey /list",
        "net user fakeadmin",
    ] {
        for shell in both {
            assert_eq!(command_secret(cmd, shell), None, "{cmd} in {shell:?}");
        }
    }
}
