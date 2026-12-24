//! What the rules find and what they leave, by the shape of the value and of the text around it. One test for each question that
//! the rules answer in one place. The values are made up; tokens of a vendor's shape are put together here (`common::expand`).

mod common;

use partnerit_secrets::scan;

/// Exactly the parts between `⟦` and `⟧` are found.
#[track_caller]
fn finds(marked: &str) {
    let text = common::expand(marked);
    let (mut plain, mut expected, mut rest) = (String::new(), Vec::new(), text.as_str());
    while let Some((before, after)) = rest.split_once('⟦') {
        let (value, behind) = after.split_once('⟧').expect("unclosed ⟦");
        plain.push_str(before);
        expected.push(plain.len()..plain.len() + value.len());
        plain.push_str(value);
        rest = behind;
    }
    plain.push_str(rest);
    let hits = scan(&plain);
    let got: Vec<_> = hits.iter().map(|h| h.range()).collect();
    let shown: Vec<_> = hits.iter().map(|h| (h.rule().id(), &plain[h.range()])).collect();
    assert_eq!(got, expected, "{plain}\n{shown:?}");
}

/// Nothing is found.
#[track_caller]
fn leaves(text: &str) {
    assert!(!text.contains('⟦'));
    finds(text);
}

/// A value is a placeholder as a whole or not at all, whatever its first character is.
#[test]
fn a_password_may_start_with_any_character() {
    for t in [
        r#""password": "⟦[Fk9Q!x⟧""#,
        r#"password: ⟦(Fk9Q!x⟧"#,
        r#"password='⟦)Fk9Q7z⟧'"#,
        r#"password = "⟦<Fk9Q7z⟧""#,
        r#"password=⟦*Fk9Q7z⟧"#,
        r#"password="⟦=Fk9Q7z⟧""#,
        r#"password="⟦.*Fk9Q7z⟧""#,
        r#"mysql -p'⟦[Fk9Q!x⟧' shop"#,
        r#"requirepass ⟦(Fk9Q!x⟧"#,
        r#"password=<b>⟦Fk9Q7z⟧</b>"#,
    ] {
        // The value in a tag is hidden with the tag.
        if t.contains("<b>") {
            assert_eq!(partnerit_secrets::redact("password=<b>Fk9Q7z</b>").hits.len(), 1);
            continue;
        }
        finds(t);
    }
    for t in [
        "password=<password>", "password: <your password>", "sed 's/password=[^ ]*/password=<HIDDEN>/g' x", "password = ****", "password: [hidden]",
        "password: ****************AB12", "password: (none)", r#"grep -E "password=(\S+)" x"#, r#"grep "password=[^\"]*" x"#, "password=.*|token=.+", "if [ $password == x ]",
        "Password: <strong>****</strong>",
    ] {
        leaves(t);
    }
}

/// Only a value without quotes can be code, and only when all of it reads as code.
#[test]
fn code_has_no_quotes_and_its_own_syntax() {
    for t in [
        r#""password": "⟦Zima2026(!x⟧""#,
        r#"password: ⟦Zima2026(!x⟧"#,
        r#"password = ⟦Admin[2026]⟧"#,
        r#"password: "⟦correct.horse.battery⟧""#,
        "DB_PASSWORD=⟦correct.horse.battery⟧",
        "curl -u admin:⟦correct.horse.battery⟧ https://db.example.test",
        "*Password: ⟦Summer⟧",
        "*password=⟦Summer2024⟧",
        "Static password: ⟦Summer2024⟧",
        "static password: ⟦Summer2024⟧",
        "let password: ⟦Fk9Q!x7⟧",
        "this.password = ⟦Fk9Q!x7⟧",
    ] {
        finds(t);
    }
    for t in [
        "password = getenv(\"DB_PASS\")", "password = os.environ[\"DB_PASS\"]", "password = settings.db_password", "password = config.database.pw", "token = input()",
        "    *token = value;", "    *password = 12345;", "    *password = other->password;", "    password = (char*)malloc(20);", "    token = *other;", "password = passwd[:-1]",
        "let token = parser.next()?;", "this.token = token;", "password=(self.password)", "token = CreateToken(user, 5)", "if token==other:", "pub token: Token,",
    ] {
        leaves(t);
    }
}

/// A word that stands for another thing under one key only is a value under every other key.
#[test]
fn names_are_excused_under_their_own_key_only() {
    for t in [
        "db_password: ⟦files⟧",
        "password=⟦ldap⟧",
        "passwd=⟦systemd⟧",
        "asset_credential=⟦Fk9Q7zX3⟧",
        "asset_credential: ⟦Fk9Q-7zX3⟧",
        "myloadcredential=⟦Fk9Q7zX3⟧",
        "existing_token=⟦Fk9Q7zX3⟧",
        "existingSecret: ⟦Fk9Q!7zX3⟧",
    ] {
        finds(t);
    }
    for t in [
        "passwd: files", "LoadCredential=db:/etc/credstore/db", "LoadCredentialEncrypted=db", "ImportCredential=db.key", "--load-credential=db:web", "SetCredential=db",
        "existingSecret: shop-db", "existingSecret: shop-db-7k2m9f5h", "redis.auth.existingSecret=redis-auth", "existingSecretPasswordKey: REDIS_PASS",
    ] {
        leaves(t);
    }
}

/// `$name.member` and `$name[…]` are expressions in a command of Windows; elsewhere a password may look like that.
#[test]
fn an_expression_of_powershell_counts_in_powershell() {
    for t in [
        "requirepass ⟦$ecret.9x!⟧",
        "requirepass ⟦$ecret[9x⟧",
        "snmp-server community ⟦$ecret:w0rd⟧ RO",
        "ALTER USER app IDENTIFIED BY '⟦$ecret.w0rd9⟧';",
    ] {
        finds(t);
    }
    leaves("net user app $args[0] /add");
    leaves("net user app $cred.Password /add");
    leaves("requirepass $env:REDIS_PW");
}

/// The entropy of a value of hexadecimal digits is at most 4 bits: random keys of every length pass, and so does a long value.
#[test]
fn random_keys_pass_the_check_for_randomness_at_every_length() {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as usize
    };
    let mut missed = 0;
    for n in 0..4000 {
        let mut key: String = (0..[24, 32, 40, 48, 64][n % 5]).map(|_| char::from(b"0123456789abcdef"[next() % 16])).collect();
        key.replace_range(..2, "a7");
        missed += usize::from(partnerit_secrets::scan_own_rules(format!("the secret {key}\n").as_bytes()).len() != 1);
    }
    assert!(missed <= 1, "{missed} of 4000 random keys are not found");
    finds("the token ⟦{{FILL:3000}}⟧");
    for t in ["the secret aaaaaaaaaaaaaaaaaaaaaaa1", "the token 00000000000000000000000000000000a", "token 123e4567-e89b-12d3-a456-426614174000"] {
        leaves(t);
    }
}

/// The credentials of an HTTP header are found however the header is written.
#[test]
fn an_authorization_header_is_read_in_every_notation() {
    for t in [
        r#"{"Authorization": "Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧"}"#,
        r#"headers = {'Authorization': 'Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧'}"#,
        r#"headers["Authorization"] = "Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧""#,
        r#"req.setRequestHeader("Authorization", "Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧");"#,
        "HTTP_AUTHORIZATION=Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧",
        "'Authorization' => 'Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧',",
        "Proxy-Authorization: Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧",
        "Authorization: Bearer ⟦QWfakeRTYfakeUIOPas⟧",
        r#""authorization": "Bearer ⟦QWfakeRTYfakeUIOPas⟧""#,
        "curl -H 'Authorization: ⟦fake0example0Q7w9z⟧' https://api.example.test",
        "Authorization: ⟦fake0example0Q7w9z⟧",
        "Authorization: ⟦123e4567-e89b-12d3-a456-426614174000⟧",
        "Authorization: SSWS ⟦00fake0example0Q7w9z⟧",
        "Authorization: Token ⟦fakeexamplefakeexample⟧",
        "< authorization: ⟦Fk9Q-EXAMPLE⟧",
        "authorization=⟦fake0example0Q7w9z1kTb⟧",
    ] {
        finds(t);
    }
    for t in [
        "Authorization: Bearer <token>", "Authorization: Bearer $TOKEN", "Authorization: Bearer ACCESS_TOKEN", "authorization: required", "Access-Control-Allow-Headers: Authorization, X-Request-Id2",
        "Authorization: Bearer ${token}", "authorization: user admin1 logged in", "Vary: Authorization, Accept-Encoding", "authorization = client.header(x1)",
        "The bearer of characteristics", "authorization: /etc/polkit-1/rules.d",
    ] {
        leaves(t);
    }
}

/// Keys, names in front and options in the forms that programs accept.
#[test]
fn a_password_is_found_under_every_form_of_its_name() {
    for t in [
        "REDIS_URL=redis://:⟦Fk9Q-EXAMPLE⟧@db:6379/0",
        "MYSQL_PWD=⟦Fk9Q-EXAMPLE⟧",
        "DB_PWD: ⟦Fk9Q-EXAMPLE⟧",
        r#""db.pwd": "⟦Fk9Q-EXAMPLE⟧""#,
        r#""dbPwd": "⟦Fk9Q-EXAMPLE⟧""#,
        "/etc/shadow:root:⟦$6$FAKESALT$FAKEEXAMPLEHASHQ7w9z0⟧:19700:0:99999:7:::",
        "1:root:⟦$6$FAKESALT$FAKEEXAMPLEHASHQ7w9z0⟧:19700:0:99999:7:::",
        "/etc/shadow:1:root:⟦$y$j9T$FAKESALT$FAKEEXAMPLEHASHQ7w9z0⟧:19700:0:99999:7:::",
        "curl -uadmin:⟦Fk9Q-EXAMPLE⟧ https://db.example.test",
        "curl -sku admin:⟦Fk9Q-EXAMPLE⟧ https://db.example.test",
        "curl -u 'admin:⟦Fk9Q EXAMPLE⟧' https://db.example.test",
        "curl --proxy-user admin:⟦Fk9Q-EXAMPLE⟧ https://db.example.test",
    ] {
        finds(t);
    }
    for t in [
        "PWD=/srv/shop", "OLDPWD=/tmp", "PWD=shop", "echo $PWD", "LAST_PWD=/work/shop", r#"INIT_PWD="C:\work\shop""#, "curl --url http://db.example.test:8080/x",
        "http://localhost:8080/@user", "curl -o update:x https://db.example.test", "/etc/shadow:1:daemon:*:19700:0:99999:7:::",
    ] {
        leaves(t);
    }
}
