//! The Entra sign-in in the tools: what is refused before a connection, how a server's refusal is named, and what the
//! responder is asked and the audit log keeps. The sign-in itself is tested in `partnerit-rdp` (`entra/tests.rs`).

use super::*;
use partnerit_audit::{SystemClock, WriterConfig};
use std::io::{Read as _, Write as _};

const ACCOUNT: &str = "tester@example.test";

/// Answers the sign-in with what the test gives, and keeps what was asked.
struct Person {
    answer: Mutex<Option<EntraAnswer>>,
    asked: Mutex<Vec<EntraSignInRequest>>,
    attached: bool,
}

impl RdpResponder for Person {
    fn certificate(&self, _: CertificateRequest) -> TrustFuture {
        Box::pin(async { TrustAnswer::Accept })
    }
    fn password(&self, _: PasswordRequest) -> PasswordFuture {
        panic!("a password was asked for")
    }
    fn entra(&self, req: EntraSignInRequest) -> EntraFuture {
        self.asked.lock().unwrap().push(req);
        let a = self.answer.lock().unwrap().take().unwrap_or(EntraAnswer::Cancel);
        Box::pin(async move { a })
    }
    fn operator_attached(&self) -> bool {
        self.attached
    }
}

fn audit(dir: &std::path::Path) -> Arc<Writer> {
    Arc::new(Writer::open(dir.join("audit.jsonl"), WriterConfig { device_id: "device-test".into() }, Arc::new(partnerit_secrets::AuditRedactor), Arc::new(SystemClock)).unwrap())
}

fn person(answer: Option<EntraAnswer>, attached: bool) -> Arc<Person> {
    Arc::new(Person { answer: Mutex::new(answer), asked: Mutex::default(), attached })
}

/// A server that answers every negotiation with this failure code.
fn refusing(code: u8) -> i64 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = l.accept() {
            let _ = s.read(&mut [0; 512]);
            let _ = s.write_all(&[3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, code, 0, 0, 0]);
        }
    });
    i64::from(port)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_refusals_have_their_own_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let p = person(None, true);
    let m = RdpManager::new(audit(dir.path()), p.clone(), RdpSettings::new(dir.path().join("drives"), dir.path().join("known")));
    let who = ConversationId::external("conversation-entra-test").unwrap();
    let kind = |r: Result<Value, Fail>| r.unwrap_err().kind;
    // Before a connection: port 1 would refuse one.
    assert_eq!(kind(m.connect_entra(&who, "127.0.0.1", Some(1), ACCOUNT, None, None).await), "entra_device_name_needed");
    assert_eq!(kind(m.connect_entra(&who, "127.0.0.1", Some(1), "tester", Some("srv01"), None).await), "entra_account_needed");
    let open = |port, domain: Option<&str>| PersonOpen { host: "127.0.0.1".into(), port: Some(port), account: ACCOUNT.into(), domain: domain.map(str::to_string), entra: true, device_name: Some("srv01".into()), by: "user-test".into(), ..Default::default() };
    assert_eq!(m.open_person(open(1, Some("LAB"))).await.unwrap_err().kind, "entra_account_needed");
    // HYBRID_REQUIRED_BY_SERVER to a connection that offers Entra; ENTRA_AUTH_REQUIRED_BY_SERVER to one with a password.
    assert_eq!(kind(m.connect_entra(&who, "127.0.0.1", Some(refusing(5)), ACCOUNT, Some("srv01"), None).await), "entra_not_offered");
    assert_eq!(m.open_person(open(refusing(5), None)).await.unwrap_err().kind, "entra_not_offered");
    let f = m.connect(&who, "127.0.0.1", Some(refusing(7)), ACCOUNT, None, None).await.unwrap_err();
    assert_eq!(f.kind, "entra_required");
    assert!(f.message.contains("sign_in \"entra\""), "{}", f.message);
    assert!(p.asked.lock().unwrap().is_empty());
    let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    assert!(log.contains(r#""sign_in":"entra""#) && log.contains(r#""device_name":"srv01""#), "{log}");
}

#[tokio::test]
async fn the_person_is_asked_and_the_audit_keeps_only_the_outcome() {
    let token = "FAKE-ACCESS-TOKEN-of-the-tests";
    let signed = || EntraAnswer::from_value(&Secret::new(format!(r#"{{"access_token":"{token}","aad_nonce":"FAKE-AAD-NONCE","expires_in":60}}"#)));
    let refused = || Some(EntraAnswer::Failed(EntraError::ConditionalAccess { aadsts: Some(53_003) }));
    for (answer, attached, outcome) in [(signed(), true, "signed_in"), (refused(), true, "failed"), (None, true, "cancelled"), (None, false, NO_OPERATOR_WINDOW)] {
        let dir = tempfile::tempdir().unwrap();
        let p = person(answer, attached);
        let no_operator = Arc::new(AtomicBool::new(false));
        let source = EntraSource {
            no_operator: no_operator.clone(),
            responder: p.clone(),
            audit: audit(dir.path()),
            ctx: Arc::new(RdpCtx::new(Transport::Rdp, 1, "ai-srv01", None, "127.0.0.1")),
            purpose: format!("RDP {ACCOUNT}@127.0.0.1:3389"),
        };
        let request = EntraRequest {
            target: Target::new("127.0.0.1", 3389).unwrap(),
            device: Device::parse("srv01").unwrap(),
            account: ACCOUNT.into(),
            key_id: "FAKE-KEY-ID".into(),
            fingerprint: Fingerprint::of_der(b"fake certificate"),
            server_name: None,
        };
        source.credentials(request.clone()).await;
        assert_eq!(no_operator.load(Ordering::SeqCst), !attached);
        let asked = p.asked.lock().unwrap()[0].clone();
        assert_eq!((asked.session.as_str(), asked.request), ("ai-srv01", request));
        let log = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(log.contains("rdp_entra_prompt") && log.contains(&format!(r#""outcome":"{outcome}""#)), "{log}");
        assert_eq!(log.contains("entra_conditional_access"), outcome == "failed", "{log}");
        assert!(!log.contains(token) && !log.contains("FAKE-AAD-NONCE"));
    }
}
