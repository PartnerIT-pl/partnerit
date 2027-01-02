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
        // A word in brackets in front says nothing about the rest.
        r#"password="⟦<Admin>/Fk9Q7zX3⟧""#,
        "password=⟦[Shop].Fk9Q7zX3⟧",
        "password=⟦(Shop):Fk9Q7zX3⟧",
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

/// What stands behind a pattern in a substitution of `sed` is the new value, and the pattern may hold the old one.
#[test]
fn both_sides_of_a_substitution_are_read() {
    for t in [
        "sed -i 's/password=.*/password=⟦Fk9Q7zX3⟧/' app.conf",
        "sed -i 's/^password=.*/password=⟦Fk9Q7zX3⟧/g' app.conf",
        r"sed -i 's|^\s*db_password: .*|db_password: ⟦Fk9Q/7zX3⟧|' app.yml",
        "sed -i 's#password=[^#]*#password=⟦Fk9Q7zX3⟧#' app.conf",
        "sed -i 's/password=[^/]*/password=⟦Fk9Q7zX3⟧/' app.conf",
        "sed -i 's/api_key=.*/api_key=⟦Fk9Q7zX3⟧/; s/token=.*/token=⟦Zk4Q7zX9⟧/' app.conf",
        "sed -i 's/password=⟦Zk4Q⟧/password=⟦Fk9Q⟧/' app.conf",
        r#"sed -i 's/"password": ".*"/"password": "⟦Fk9Q7zX3⟧"/' app.json"#,
        r"sed -E 's/^(\s*password:\s*).*/\1⟦Fk9Q7zX3⟧/' app.yml",
        r"sed 's/^\(.*secret=\).*/\1⟦Fk9Q7zX3⟧/' app.conf",
        r"sed -E 's/^(DB_PASSWORD)=.*/\1=⟦Fk9Q7zX3⟧/' .env",
        r"perl -pi -e 's/password=\K.*/⟦Fk9Q7zX3⟧/' app.conf",
        "sed '/^password=/s/password=.*/password=⟦Fk9Q7zX3⟧/' app.conf",
        "sed '3s/password=.*/password=⟦Fk9Q7zX3⟧/' app.conf",
        "sed 's/password=.*/password=⟦${X}Fk9Q7zX3⟧/' app.conf",
        "sed 's, password=.*, password=⟦Fk9Q7zX3⟧,' app.conf",
        r"sed -E 's/^(DB_PASSWORD=).*/# \1⟦Fk9Q7zX3⟧/' .env",
    ] {
        finds(t);
    }
    // The value of the rule starts at the pattern here.
    for t in [r"sed -E 's/(password=).*/\1Fk9Q7zX3/' app.conf", r"sed 's/\(password=\).*/\1Fk9Q7zX3/' app.conf", r#"password=".*/Fk9Q7zX3""#, r"perl -pi -e 's/(?<=password=)\S+/Fk9Q7zX3/' app.conf", r"sed -E 's/(password=.*)/#\1Fk9Q7zX3/' x", "sed 's,password=.*,password=Fk9Q7zX3,' x", "sed -e s,password=.*,password=Fk9Q7zX3, x", r#"x "password=.*/password=Fk9Q7zX3/""#] {
        let shown = partnerit_secrets::redact(t);
        assert!(!shown.text.contains("Fk9Q"), "{t}: {}", shown.text);
    }
    for t in [
        "sed 's/password=.*/password=/' x", "sed 's/password=.*/password=<HIDDEN>/g' x", r"sed -E 's/(password=).*/\1****/' x", r"sed 's/\(password=\)[^ ]*/\1[hidden]/g' x",
        r"sed -E 's/(password: ).*/\1REDACTED/' x", "sed 's/password=.*/password=${DB_PASS}/' x", r#"sed "s|password=.*|password=$DB_PASS|" x"#, r#"sed -E "s/(token=).*/\1$TOKEN/" x"#,
        r"sed -E 's/(password=)[^&]*(&.*)/\1xxx\2/' x", r"sed 's/(password).*/\1 is set/' x", "sed 's/password=//' x", "sed '/password=/d' x", "sed -n 's/^password=//p' x",
        r"perl -pe 's/token=\K\S+/hidden/' x", r"grep -oP 'password=\K\S+' x", r"sed -E 's/password=\S+/password=/' x", r"sed 's/password=\([^ ]*\)/\1/' x", "grep -E 'password=.*/var/lib' x", r#"grep "token=[^ ]*/api/v1" x"#, "ls /etc/apps/x/password/s/y",
        // The line is commented out.
        r"sed -E -i 's/^(password=.*)/#\1/' app.conf", r"sed -i 's/^\(password=.*\)/#\1/' app.conf", r"sed -E 's/^(password=.*)/# \1/' x", "sed 's/^password=.*/#&/' x", "sed 's/^password=.*/# &/' x", r"sed -E 's/^(token=.*)/;\1/' x",
        // A duration is no `s` command.
        "login took 2s, token: valid, user: bob", "retry after 30s, token: expired, retrying", "took 2s: token: valid: ok", "waited 5s! token: valid! ok", "units: h, m, s, token: valid, user: bob",
    ] {
        leaves(t);
    }
}

/// An expression of a shell or a template excuses a value only when no literal stands beside it.
#[test]
fn an_expression_in_front_does_not_excuse_a_literal() {
    for t in [
        "DB_PASSWORD=⟦${PREFIX}Fk9Q7zX3⟧",
        "DB_PASSWORD=⟦$(cat /run/x)Fk9Q7zX3⟧ next",
        "password: ⟦{{ .Values.x }}Fk9Q7zX3⟧",
        "password: ⟦${{ secrets.x }}Fk9Q7zX3⟧ # note",
        "password: ⟦$(cat /run/x)Fk9Q7zX3⟧",
        r#"password: "⟦{{ vault_pw }}Fk9Q7zX3⟧""#,
        "password=⟦{%x%}Fk9Q7zX3⟧",
        "password=⟦#{x}Fk9Q7zX3⟧",
        "password=⟦ENC[AES256_GCM,data:x]Fk9Q7zX3⟧",
        "password=⟦${HOME}/Fk9Q7zX3⟧",
        r#""password": "⟦${A}-${B}-Summer2024⟧""#,
        "mysql -p⟦${X}Fk9Q7zX3⟧ shop",
        "curl -u admin:⟦${X}Fk9Q7zX3⟧ https://db.example.test",
        "password=⟦${A},Fk9Q7zX3⟧",
        "password=⟦${A},Fk9Q7zX3=⟧",
        "password=⟦${A}Fk9Q7zX3,uid=1000⟧",
        "password=⟦${A},uid=1000,db_password=Fk9Q7zX3⟧",
        "password=⟦${A},host={{ .x }},password2=Fk9Q7zX3⟧",
        r#"{"password":"⟦${Fk9Q7zX3⟧","b":{"c":1}}"#,
    ] {
        finds(t);
    }
    for t in [
        "password=${DB_PASS}", "password=$(cat /run/secrets/db)", "password: {{ .Values.db.password }}", "password: \"{{ .Values.db.password | quote }}\"", "password={%if a%}{{ b }}{%endif%}",
        "password=#{x}", "password: ENC[AES256_GCM,data:Fk9Q7zX3,iv:Zm9v,tag:YmFy,type:str]", "password=${HOME}/x", "password=${USER}-${ENV}", "password: ${{ secrets.DB_PASSWORD }}",
        "password=$(openssl rand -base64 32)", "password=${DB_PASS:-}", r#"password="$(kubectl get secret db -o jsonpath='{.data.password}' | base64 -d)""#, "password: ${file(config.yml):db.password}",
        "DB_URL=postgres://app:${DB_PASS}@db.example.test/shop", "secret=${ssm:/shop/db}", "password: '{{ lookup(\"env\", \"DB_PASS\") }}'", "token: $(System.AccessToken)",
        "password=${dir}/ca.key", "password: %(db_password)s", "password=\"${1}\"; echo done",
        // Options behind the value.
        "mount -t cifs //srv/x /mnt -o username=app,password=${PW},uid=1000,gid=1000", "helm upgrade shop ./chart --set auth.password=${DB_PASS},service.port=8080",
        "helm upgrade shop ./chart --set auth.password=${DB_PASS},image.tag=v2.10.15,image.digest=sha256:0f3a9c71", "body: password=${PW}&expires=86400",
        // Names with a digit in the command or the variable.
        "K3S_TOKEN=$(k3s token create)", "TOKEN=$(k3s kubectl -n kube-system get secret x -o jsonpath='{.data.token}' | base64 -d)", "TOKEN=$(k8s-token db)", "TOKEN=${K3S_TOKEN:-\"\"}", "TOKEN=$(k3s \\",
        "TOKEN=$(Get-X9q2Zk7 db)", "token: {{ k3s_token | trim }}",
    ] {
        leaves(t);
    }
}

/// `''` in a YAML text is one quote of the text.
#[test]
fn a_doubled_quote_does_not_end_a_value() {
    for t in [
        "password: '⟦Fk9Q''7zX3⟧'",
        "password: '⟦''Fk9Q7zX3⟧'",
        "password: '⟦Fk9Q7zX3''⟧' # note",
        "{user: app, password: '⟦Fk9Q''7zX3⟧', host: 'db'}",
        "$password = '⟦Fk9Q''7zX3⟧'",
        "client_secret: '⟦Fk9Q''7zX3⟧'",
    ] {
        finds(t);
    }
    for t in ["password: ''", "{password: '', user: 'app'}", "password='' user='app' host=''", "password: '' # it's empty"] {
        leaves(t);
    }
}

/// `grep -A1` puts the file and the number of the line in front of a line of context, with `-` behind them.
#[test]
fn a_line_of_context_of_grep_is_read_as_the_line_itself() {
    for front in ["", "sw1.cfg:", "sw1.cfg-", "12:", "12-", "/etc/a-b/sw1.cfg:12:", "/etc/a-b/sw1.cfg-12-"] {
        for t in [
            "enable secret ⟦Fk9Q7zX3⟧",
            " key 7 ⟦0822455D0A16⟧",
            "rocommunity ⟦Fk9Q7zX3⟧ 192.0.2.7",
            "com2sec local 192.0.2.7 ⟦Fk9Q7zX3⟧",
            "    auth_pass ⟦Fk9Q7zX3⟧",
            "requirepass ⟦Fk9Q7zX3⟧",
            "sentinel auth-pass shop ⟦Fk9Q7zX3⟧",
            "password=⟦Fk9Q7zX3⟧",
            "db_password: ⟦Fk9Q7zX3⟧",
            "client_secret=⟦Fk9Q7zX3⟧",
        ] {
            finds(&format!("{front}{t}"));
        }
    }
    for t in ["/etc/nsswitch.conf-passwd: files", "/etc/nsswitch.conf-12-passwd: files", "nsswitch.conf:passwd: files", "passwd: files", "user/pass => external user & password", "sw1.cfg-enable secret is set", "- enable password login", "- enable password auth", "re-enable password login", "- re-enable password caching"] {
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
        // Lists, as Go keeps and prints headers, and objects with a name and a value.
        r#"{"Authorization":["Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧"],"Accept":["*/*"]}"#,
        "map[Accept:[*/*] Authorization:[Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧]]",
        "map[Authorization:[Token ⟦fakeexample12345678⟧] Host:[db]]",
        r#"{\"Authorization\":[\"Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧\"]}"#,
        "('Authorization', 'Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧')",
        r#"{"name":"Authorization","value":"Basic ⟦{{B64:FAKE-USER:FAKE-PW}}⟧"}"#,
        r#"{"name": "Authorization", "value": "Token ⟦fakeexample12345678⟧"}"#,
    ] {
        finds(t);
    }
    for t in [
        "Authorization: Bearer <token>", "Authorization: Bearer $TOKEN", "Authorization: Bearer ACCESS_TOKEN", "authorization: required", "Access-Control-Allow-Headers: Authorization, X-Request-Id2",
        "Authorization: Bearer ${token}", "authorization: user admin1 logged in", "Vary: Authorization, Accept-Encoding", "authorization = client.header(x1)",
        "map[Authorization:[Bearer <token>]]", "authorization = [client1234]", r#"{"name":"Authorization","value":"required"}"#,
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
        // `grep -A1`, with the file, the number of the line, and both.
        "/etc/shadow-bob:⟦$6$FAKESALT$FAKEEXAMPLEHASHQ7w9z0⟧:19700:0:99999:7:::",
        "2-bob:⟦$6$FAKESALT$FAKEEXAMPLEHASHQ7w9z0⟧:19700:0:99999:7:::",
        "/etc/shadow--2-bob:⟦$6$FAKESALT$FAKEEXAMPLEHASHQ7w9z0⟧:19700:0:99999:7:::",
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

fn alnum(n: usize) -> String {
    "FaKe0ExAmPlE1q7W9z2X".chars().cycle().take(n).collect()
}

/// A key that names its vendor needs no account name or address beside it.
#[test]
fn a_key_with_its_vendors_prefix_is_found_alone() {
    let hex = |n: usize| "f4ce0e1a9b3d7c25".chars().cycle().take(n).collect::<String>();
    for (prefix, rest) in [
        (["AK", "Cp"], alnum(69)),
        (["cm", "Vmd"], alnum(59)),
        (["ab~8", "Q~"], alnum(32)),
        (["sk", "-lf-"], format!("{}-{}-{}-{}-{}", hex(8), hex(4), hex(4), hex(4), hex(12))),
        (["mdb", "_sa_sk_"], alnum(40)),
        (["pscale", "_tkn_"], alnum(43)),
        (["ramp", "_sec_"], alnum(48)),
        (["sb", "_secret_"], alnum(31)),
    ] {
        finds(&format!("  value: \"⟦{}{rest}⟧\"\n", prefix.concat()));
    }
}

/// One character between two tokens belongs to both.
#[test]
fn tokens_beside_each_other_are_all_found() {
    // Not `alnum`: the rule excuses a value that says "example".
    let token = |c: char| format!("⟦{}_{}{c}⟧", ["rl", "wy_acct"].concat(), "FaKe0Q7w9z2XkT4b".repeat(3));
    for between in [" ", "\n", ",", "\""] {
        finds(&["a", "b", "c", "d"].map(|c| token(c.chars().next().unwrap())).join(between));
    }
}

/// A finding of the catalog that reaches past ours is hidden whole.
#[test]
fn the_longer_of_two_findings_counts() {
    finds("uri ⟦mongodb://app:Zk7/q9Lm@db1.example.test/admin?tls=true&tlsCertificateKeyFilePassword=Q7w9Xk2Lp4Rt8Vb1Nm3Z⟧\n");
    // Not the address around a password that is found.
    finds("uri mongodb://app:⟦Zk7q9Lm⟧@db1.example.test/admin\n");
}

/// A text with the form of our marker hides nothing but itself.
#[test]
fn a_marker_covers_no_value_beside_it() {
    for t in [
        "password=⟦Fk9Q-EXAMPLE⟧[REDACTED:a:1]",
        "password=[REDACTED:a:1]⟦Fk9Q-EXAMPLE⟧",
        "password=⟦Fk9Q⟧[REDACTED:a:1]⟦EXAMPLE⟧",
        "password=[REDACTED:a:1]⟦/Fk9Q7zX3⟧",
        "{{PEM-BEGIN:PRIVATE KEY}}\nQUJDREVG[REDACTED:a:1]\nQUJDREVGR0hJ\n{{PEM-END:PRIVATE KEY}}\n",
    ] {
        if t.contains("PEM") {
            let r = partnerit_secrets::redact(&common::expand(t));
            assert!(!r.text.contains("QUJD"), "{}", r.text);
            continue;
        }
        finds(t);
    }
    for t in ["password=[REDACTED:password:1]", "password=[REDACTED:password:1],", "token: [REDACTED:token:2]", "[REDACTED:token:1] is used"] {
        leaves(t);
    }
}

/// The values of a Kubernetes `Secret` are found in every notation of the object.
#[test]
fn a_kubernetes_secret_is_read_in_every_notation() {
    for t in [
        // A brace, a comma and an escaped quote inside a value.
        r#"{"apiVersion":"v1","kind":"Secret","stringData":{"a":"⟦x}y⟧","b":"⟦Fk9Q⟧","c":"⟦q\"},{r⟧"},"type":"Opaque"}"#,
        // Cut off.
        r#"{"kind":"Secret","data":{"a":"⟦Zm9v⟧","b":"⟦Zm9vYmFy⟧"#,
        // `jq --tab`
        "{\n\t\"apiVersion\": \"v1\",\n\t\"data\": {\n\t\t\"a\": \"⟦Zm9v⟧\",\n\t\t\"b\": \"⟦YmFy⟧\"\n\t},\n\t\"kind\": \"Secret\",\n\t\"metadata\": {\n\t\t\"name\": \"db\"\n\t}\n}\n",
        // Whatever is nested is hidden as a whole, and a brace in its quotes does not end it.
        "kind: Secret\ndata: {a: ⟦{x: '}', y: Zm9v}⟧, b: ⟦YmFy⟧}\nmetadata: {}\n",
        "kind: Secret\ndata: {a: ⟦['}]', Zm9v]⟧, b: ⟦YmFy⟧}\nmetadata: {}\n",
        "kind: Secret\ndata: {a: ⟦{'}': 'it''s}', y: Zm9v}⟧, b: ⟦YmFy⟧}\nmetadata: {}\n",
        "kind: Secret\ndata: {a: ⟦{x: it's, y: Zm9v}⟧, b: ⟦YmFy⟧}\nmetadata: {}\n",
        "apiVersion: v1\nkind: Secret # of the shop\ndata: {a: ⟦Zm9v⟧, \"b\": \"⟦YmFy⟧\"}\nmetadata: {name: db}\n",
        // A doubled quote is a quote of the text.
        "kind: Secret\nstringData: {password: '⟦abc''defgh⟧', user: ⟦x⟧, 'it''s': '⟦''y''⟧', empty: '', z: ⟦w⟧}\n",
        "kind: Secret\nstringData: # plain\n  a: ⟦one⟧\n  b: \"⟦one two⟧\"\n",
        "kind: Secret\ndata: {a: ⟦Zm9v⟧,\n  b: ⟦YmFy⟧\n}\nmetadata: {}\n",
        "{apiVersion: v1, kind: Secret, data: {a: ⟦Zm9v⟧}, metadata: {name: db}}\n",
        "kind: Secret\nstringData:\n  a: ⟦'one⟧\n    ⟦two'⟧\n  b: |\n    ⟦# three⟧\n    ⟦four⟧\nmetadata:\n  name: db\n",
    ] {
        finds(t);
    }
    for t in [
        "kind: ConfigMap # not a Secret\ndata: {a: b}\n",
        r#"{"kind":"ConfigMap","data":{"a":"{Secret}"}}"#,
        "kind: Secret # empty\ndata: {}\nmetadata: {name: db}\n",
        "apiVersion: v1\nkind: ServiceAccount\nsecrets: [{name: db}]\n",
    ] {
        leaves(t);
    }
}

/// A value that starts within the part of a command that is read is hidden to its end.
#[test]
fn a_value_that_leaves_the_window_is_hidden_whole() {
    for (front, back) in [("redis-cli -a ", " ping"), ("redis-cli -a '", "' ping")] {
        for padding in [0, 1990, 2020] {
            let command = format!("{}{front}", "redis-cli -h db ".repeat(padding / 16));
            finds(&format!("{command}⟦Fk9Q{}żółć⟧{back}\n", "x9".repeat(1500)));
        }
    }
    let options = "-h db.example.test ".repeat(107);
    finds(&format!("redis-cli {options}-a ⟦Fk9Q7zX3Fk9Q7zX3Fk9Q7zX3⟧ ping\n"));
    finds(&format!("sudo -S id <<< ⟦Fk9Q{}⟧\n", "x9".repeat(1500)));
}

/// The literal alone, with which PowerShell writes, in front of every kind of reader.
#[test]
fn a_literal_piped_into_a_program_that_reads_a_password() {
    for reader in ["chpasswd", "sudo chpasswd -e"] {
        finds(&format!("'root:⟦Fk9Q-EXAMPLE-I3⟧' | {reader}\n"));
    }
    for reader in ["passwd root", "kinit admin", "cryptsetup open /dev/sdb1 x", "gh secret set NAME", "gh auth login --with-token", "gpg --batch --passphrase-fd 0 -d x.gpg", "sudo -S id", "docker login --password-stdin"] {
        finds(&format!("'⟦Fk9Q7zX3⟧' | {reader}\n"));
    }
}

/// A long command in front of the word that says that it reads a password.
#[test]
fn many_options_do_not_hide_what_a_command_reads() {
    let options = "-e A=1 ".repeat(60);
    finds(&format!("echo ⟦Fk9Q7zX3⟧ | docker run {options} -i image chpasswd --root /x --password-stdin\n"));
    finds(&format!("docker run {options} -i image sudo -S id <<< ⟦Fk9Q7zX3⟧\n"));
}

/// A word of settings goes on behind a `;` or a quote, and a quote behind a backslash ends no literal.
#[test]
fn separators_inside_a_value() {
    for t in [
        "DB_PASSWORD=⟦ab1;cdef99⟧",
        "DB_PASSWORD=⟦Fk9Q'7zX⟧ # old",
        "export DB_PASSWORD=⟦Fk9Q7z;X3⟧",
        "password: ⟦ab;cd12⟧",
        r#"password: ⟦Fk9"Q7z⟧  # comment"#,
        r#"db_password = "⟦Fk9\"Q7z⟧""#,
        r#"db_password = "⟦Fk9Q7z\⟧""#,
        // Another assignment, or the next command, is none of the value.
        "Password=⟦Fk9Q7z⟧;Server=db01",
        "echo \"DB_PASSWORD=⟦Fk9Q7z⟧\";exit",
    ] {
        finds(t);
    }
    leaves("  password: string;");
    leaves("ExporterMasterSecret => b\"exp master\",");
}

/// A marker says nothing about the text behind it, and hiding a hidden text again changes nothing.
#[test]
fn behind_a_marker() {
    finds("[REDACTED:password:1],DB_PASSWORD=⟦Hunter2xyz⟧");
    leaves("password=[REDACTED:password:1] # changed on Monday");
    leaves("password: [REDACTED:password:1], user: shop");
}

/// The text of a header is the exporter's to choose.
#[test]
fn keys_with_dashes_in_a_header() {
    let body = "lQOYBFakeFakeFakeFakeFakeFake000";
    for header in ["Comment: Alice -- backup", "Comment: made by hand -", "Version: x --- y ----"] {
        for end in ["{{PEM-END:PGP PRIVATE KEY BLOCK}}\n", ""] {
            let text = common::expand(&format!("{{{{PEM-BEGIN:PGP PRIVATE KEY BLOCK}}}}\n{header}\n\n{body}\n{body}\n=Fa0e\n{end}"));
            let r = partnerit_secrets::redact(&text);
            assert!(!r.text.contains(body), "{header}: {}", r.text);
        }
    }
}

/// The lines of a key behind what `git diff`, `grep` and an indentation put in front of them.
#[test]
fn keys_with_something_in_front_of_each_line() {
    let body = "MIIEvFakeFakeFakeFakeFakeFake0000";
    for prefix in ["-", "+", "    ", "deploy/key.pem-", "40-", "    12\t", "12. ", "  12→"] {
        for (end, tail) in [(format!("\n{prefix}{{{{PEM-END:PRIVATE KEY}}}}"), "FakeTail"), (String::new(), "FakeTailFa==")] {
            let text = common::expand(&format!("{prefix}{{{{PEM-BEGIN:PRIVATE KEY}}}}\n{prefix}{body}\n{prefix}{tail}{end}\nafter the key\n"));
            let r = partnerit_secrets::redact(&text);
            assert!(!r.text.contains("MIIE") && !r.text.contains("FakeTail") && r.text.ends_with("after the key\n"), "{prefix:?}: {}", r.text);
        }
    }
}

/// Names that hold a password without the whole word, and pairs of a name and a value.
#[test]
fn names_of_passwords() {
    for t in [
        "export SSHPASS=⟦Fk9Q7zX3⟧",
        "smtpPass: \"⟦Fk9Q7zX3⟧\"",
        "ldap_default_authtok = ⟦Fk9Q7zX3⟧",
        "bindpw ⟦Fk9Q7zX3⟧",
        "- name: DB_PASSWORD\n  value: ⟦Fk9Q7zX3⟧\n- name: USER\n  value: shop",
        "+        - name: DB_PASSWORD\n+          value: \"⟦Fk9Q7zX3⟧\"",
        "\"name\": \"DB_PASSWORD\",\n      \"value\": \"⟦Fk9Q7zX3⟧\"",
    ] {
        finds(t);
    }
    for t in [
        "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:",
        "- name: SECRET_NAME\n  value: shop-db",
        "- name: DB_PASSWORD\n  value: $(DB_PASSWORD)",
        "- name: DB_PASSWORD_FILE\n  value: /run/secrets/db",
        "name: password\nvalue: true",
        "rootpw --lock",
    ] {
        leaves(t);
    }
}

#[test]
fn command_lines_of_windows_and_over_several_lines() {
    for t in [
        "curl.exe -u shop:⟦Fk9Q7zX3⟧ https://api.example.test",
        "mysql.exe -u root -p⟦Fk9Q7zX3⟧ shop",
        "mysqlcheck -p⟦Fk9Q7zX3⟧ shop",
        "mariadb-admin -p⟦Fk9Q7zX3⟧ status",
        "curl -s \\\n  -u shop:⟦Fk9Q7zX3⟧ \\\n  https://api.example.test",
    ] {
        finds(t);
    }
}

/// A password that looks like a placeholder, a sentence or a call at its start only.
#[test]
fn values_that_only_begin_like_something_else() {
    for t in [
        "requirepass ⟦$ecretw0rd⟧",
        "password: ⟦!Vault2026Prod⟧",
        "password: \"⟦(Winter24)⟧\"",
        "static password: ⟦Summer.2024⟧",
        "static password: ⟦Welcome!⟧",
        "password: ⟦Kx7w(Tq9mLz⟧",
        "password: ⟦Zx8(Fk9)⟧",
    ] {
        finds(t);
    }
    for t in ["requirepass $REDIS_PASSWORD", "password: !vault |", "password: (none)", "password: getenv(name)", "token: Sha256(input)", "static password: String"] {
        leaves(t);
    }
    // A random key of hexadecimal digits at the end of a sentence.
    finds("the token ⟦0f1e0d0f1c0b0f1a0e0f1d0c0f1b0e0a⟧.".replace("⟧.", ".⟧").as_str());
}

/// A `Secret` object whose lines have something in front, and one in braces over several lines.
#[test]
fn kubernetes_objects_as_other_programs_print_them() {
    let value = "RmFrZTlRN3pYMw";
    for t in [
        "+apiVersion: v1\n+kind: Secret\n+data:\n+  cert: VALUE\n",
        "@@ -1,4 +1,4 @@\n apiVersion: v1\n kind: Secret\n data:\n-  cert: VALUE\n+  cert: VALUE\n",
        "     1\tapiVersion: v1\n     2\tkind: Secret\n     3\tdata:\n     4\t  cert: VALUE\n",
        "1. apiVersion: v1\n2. kind: Secret\n3.\n4. data:\n5.   cert: VALUE\n",
        "  1→kind: Secret\n  2→data:\n  3→  cert: VALUE\n",
        "db.yaml:1:kind: Secret\ndb.yaml-2-data:\ndb.yaml-3-  cert: VALUE\n",
        "{\"apiVersion\": \"v1\", \"kind\": \"Secret\",\n \"data\": {\"cert\": \"VALUE\"}}\n",
        "{apiVersion: v1,\n  kind: Secret, metadata: {name: db},\n  data: {cert: VALUE,\n    more: VALUE}}\n",
        "kind: Secret\ndata: &d {cert: VALUE}\n",
    ] {
        let r = partnerit_secrets::redact(&t.replace("VALUE", value));
        assert!(!r.text.contains(value) && r.text.contains("ecret") && r.text.contains("cert"), "{}", r.text);
    }
    leaves("+apiVersion: v1\n+kind: ConfigMap\n+data:\n+  cert: RmFrZTlRN3pYMw\n");
}
