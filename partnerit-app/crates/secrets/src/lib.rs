//! Detection of secrets in text, redaction with numbered markers, and the incident record.
//!
//! The library behind the plan's "Secret leak control": [`scan`] finds secrets in free text and command output,
//! [`redact`] / [`RedactionContext::redact`] replace them with `[REDACTED:<type>:<n>]`, [`StreamRedactor`] does the
//! same for terminal output arriving in chunks, and [`Incident`] is the record a person confirms or dismisses.
//! [`command_secret`] checks a command before it is sent, reusing the ported driver rules of `partnerit-patterns`.
//! [`AuditRedactor`] is the `partnerit_audit::Redactor` for the audit writer. [`IncidentSink`] receives the incidents of
//! every route ([`AuditSink`] by default; [`IncidentStore`] keeps them with their state for the window's inbox), and [`credential_file`] names the files the agents' own tools must not read.
//! Wired to the routes in work package 6.2 (`partnerit-ssh` tool results and commands, `partnerit-mcp` hooks).
//!
//! A hit carries a rule and a byte range, never the matched text; the text is read only inside this crate, to
//! compute the keyed hash that numbers secrets ([`context`](crate::RedactionContext)).
//!
//! # Marker
//!
//! `[REDACTED:<type>:<n>]` ([`MARKER_WORD`]): `<type>` is the rule's [`Rule::kind`], `<n>` numbers the distinct
//! secrets of one [`RedactionContext`] from 1, so the same value gets the same number and two values can be told
//! apart. The marker reveals nothing about the value: no length, prefix or hash. A marker is itself a placeholder,
//! so redacting a redacted text changes nothing.
//!
//! # Placeholders
//!
//! Values that are not secrets are listed in `placeholder.rs` (module documentation there), each as a whole value:
//! `<password>`-style names in brackets, patterns of a `sed` or `grep` that masks (`[^ ]*`, `.*`), variable references
//! (`${VAR}`, `$(cmd)`, `$VAR`, `%s`, `%VAR%`, `{{ x }}`), masks (`xxxxx`, `****`), words such as `null`, `true`,
//! `redacted`, a value without quotes that reads as code (`getenv(`, `validate.rs`), and the example credentials providers print in their
//! documentation ([`documented_example`]: AWS `…EXAMPLE`, the keys of the Azure emulators). Default and weak passwords (`changeme`, `password`)
//! are reported.
//!
//! # Two sets of rules
//!
//! - **Our own** ([`Rule::all`], the table below): what administrators' files, output and commands hold.
//! - **The Kingfisher catalog** ([`Rule::catalog`], `text.secret.catalog.…`): about 500 rules for the token and key formats of
//!   single providers, from a pinned release of Kingfisher (<https://github.com/mongodb/kingfisher>, with rules of Betterleaks
//!   and Veles/OSV-SCALIBR), evaluated here without the network and without Kingfisher's code; see `src/catalog/mod.rs`.
//!   `catalog-exclusions.tsv` names the rules that do not run, with the reasons. `scripts/kingfisher-rules.sh` updates the
//!   data.
//!
//! Four more rules ([`Rule::output`], `text.secret.output.…`) have no expression: they name the values that only the command
//! tells, found by [`RedactionContext::redact_output`] and [`RedactionContext::redact_screen`] (`src/output.rs`).
//!
//! Every function that takes a whole text uses both: [`scan`], [`scan_bytes`], [`redact`], [`RedactionContext::redact`],
//! [`command_secret`] and [`AuditRedactor`]. Where they overlap, our rule wins. [`StreamRedactor`] uses **only our own rules**:
//! it promises that a stream gives the same result as our rules on the whole text, for which it has to know at every point
//! whether a match may still begin or grow. The catalog's rules span lines, look at neighbours up to the whole text away
//! and depend on keywords that may follow the value, so no amount of held output would keep that promise.
//!
//! # Escaped text, UTF-16 and base64
//!
//! The same functions also look at what a text holds in another form (`decode.rs`), with the same rules:
//! - escapes: `\uXXXX`, `\/`, HTML entities, and the other JSON escapes between double quotes, so a password in a JSON
//!   document inside a JSON string is found;
//! - stretches of UTF-16LE (files written by Windows PowerShell), also after `from_utf8_lossy`;
//! - base64, only where the text says what it is (`| base64 -d`, `FromBase64String`, `-EncodedCommand`, a few field names
//!   of Kubernetes), up to 64 KiB a string.
//!
//! The hit covers the encoded form. Its number follows from those bytes, so a value that also stands unencoded in the
//! context gets a second number. A stream is not decoded, for the reason above: an escape can be cut at every byte.
//!
//! # Our own rules
//!
//! Chosen from what an administrator's sessions show: files read with `cat`/`less` (configuration, keys, `.env`,
//! `wp-config.php`, `.pgpass`, `.netrc`, `/etc/shadow`, unattend files), command output (`kubectl get secret -o
//! yaml`, `aws sts assume-role`, `ps` with arguments, shell history, crontabs, scripts), logs with tokens, and
//! connection strings. Order = priority on overlap (specific first). Entropy is used only right after a keyword.
//!
//! | Identifier (`text.secret.…`) | Type | Catches | Main false-positive risk |
//! |---|---|---|---|
//! | `private-key.pem` | private-key | PEM private key blocks of every kind (`RSA`, `EC`, `DSA`, PKCS#8, `ENCRYPTED`, `OPENSSH`, `PGP … BLOCK`), complete or truncated, also with `\n` escapes in JSON (GCP key files) | none known: certificates and public keys have different headers |
//! | `private-key.putty` | private-key | the `Private-Lines:` of a `.ppk` file | none known |
//! | `kubernetes.secret-data` | kubernetes-secret | values under `data`/`stringData` of `kind: Secret` (YAML, pretty or compact JSON) | a ConfigMap-like object declared `kind: Secret` by mistake |
//! | `aws.key-pair` | aws-secret-key | a 40-character secret on the line of an `AKIA…`/`ASIA…` key id (credentials CSV) | a 40-character mixed-case run near a key id |
//! | `aws.secret-access-key` | aws-secret-key | `aws_secret_access_key = …`, `"SecretAccessKey": "…"` | none known |
//! | `gcp.private-key-id` | gcp-key-id | `"private_key_id"` of a service-account key | none known |
//! | `gcp.api-key` | api-key | `AIza…` Google API keys | none known (browser keys are semi-public but still keys) |
//! | `azure.storage-key` | azure-key | `AccountKey=` / `SharedAccessKey=` of connection strings | none known |
//! | `azure.sas-signature` | azure-sas | `sig=` of SAS URLs | another service's 40+ character `sig=` parameter (also a credential) |
//! | `github.token`, `github.fine-grained-token` | github-token | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, also `ghs_<app id>_<JWT>`; `github_pat_` | none known |
//! | `gitlab.token` | gitlab-token | `glpat-` and the other GitLab prefixes | none known |
//! | `slack.token`, `slack.webhook` | slack-token, slack-webhook | `xox?-` tokens, `hooks.slack.com/services/…` | none known |
//! | `stripe.key` | stripe-key | `sk_live_`, `rk_test_`, `whsec_` … | none known |
//! | `npm.token` | npm-token | `npm_` + 36 characters | none known |
//! | `anthropic.api-key` | api-key | `sk-ant-api03-…`-style keys | none known |
//! | `openai.api-key` | api-key | `sk-…`, `sk-proj-…` with upper case, lower case and digits | an `sk-` identifier with mixed case and digits |
//! | `jwt.token` | jwt | `eyJ….….…` whose first part decodes to a JSON header | none known (the header is decoded) |
//! | `http.basic` | basic-auth | `Authorization: Basic …`, also in JSON and source code | none known |
//! | `http.bearer` | bearer-token | the value of an `Authorization` header with any scheme or none, also in JSON and source code; `Bearer …` with letters and digits anywhere | prose "bearer" followed by a long word with a digit |
//! | `url.password` | password | `scheme://user:password@host`, `redis://:password@host` | documentation examples (`user:password@`) are reported |
//! | `connection-string.password` | password | `Password=`/`Pwd=` in ADO.NET/ODBC/JDBC strings (with `;`), also quoted with braces (`PWD={x}`; a template's `{db_password}` is not reported) | none known |
//! | `url.query-password`, `url.query-token` | password, token | `?password=`, `&token=`, `?api_key=`, `?key=` (8+ characters) | a long harmless `key=` query parameter |
//! | `config.docker-auth` | basic-auth | `"auth": "…"` of Docker `config.json` | another JSON `"auth"` field with base64 |
//! | `config.wp-config` | secret | `DB_PASSWORD` and the keys and salts of `wp-config.php` | none known (the sample's default phrase is a placeholder) |
//! | `config.netrc` | password | `machine … login … password …` (one or several lines) | prose "machine … password …" |
//! | `config.pgpass` | password | `host:port:db:user:password` lines | a five-field line whose second field is a number |
//! | `shadow.hash` | password-hash | `$1$`, `$5$`, `$6$`, `$y$`, `$2b$`, `$apr1$`… hashes in shadow/htpasswd lines, also as `grep` prints them | none known (locked `!`/`*` entries have no hash) |
//! | `cisco.typed-password` | password | `password`/`secret` with an encoding type 4 to 10 and a value of that shape (`password 7 0822…`, `secret 9 $9$…`), `key-string 7`, Arista `secret sha512` | "password 7" followed by an even number of digits (a date) |
//! | `cisco.account-password` | password | plain `enable secret\|password x`, `username x password\|secret y`, also after a prompt or `file:` | a line of prose that starts with `username x password` and ends with one more word |
//! | `cisco.server-key` | password | the key of `tacacs-server`, `radius-server`, `server-private`, `server-key`; `key 6\|7 …` alone on a line (an untyped `key x` in a server block is not reported: ambiguous) | a line `key 7 <digits>` of another format |
//! | `cisco.snmp-community` | snmp-community | `snmp-server community x`, `snmp-server host … version 2c x` | prose "snmp-server community" with an unlisted next word |
//! | `snmp.community` | snmp-community | `rocommunity x`, `rwcommunity x 10.0.0.0/8`, `com2sec name source x` (also `…6`) of net-snmp's `snmpd.conf` | a line of two or three words (four for `com2sec`) that starts with the directive |
//! | `keepalived.auth-pass` | password | `auth_pass x` of `keepalived.conf` | a line of two words that starts with `auth_pass` |
//! | `juniper.encoded-secret`, `juniper.encrypted-password` | password, password-hash | `$9$…`, `encrypted-password "…"` (also XML) | `awk` fields such as `$9$1234567` |
//! | `sql.identified-by` | password | `IDENTIFIED BY '…'`, `WITH … BY\|AS`, Oracle's unquoted form, after an account name or at the start of a line | "create user accounts identified by email" |
//! | `sql.role-password`, `sql.set-password` | password | `CREATE\|ALTER USER\|ROLE\|LOGIN … PASSWORD '…'`; `SET PASSWORD FOR … = '…'` (plain `SET PASSWORD = '…'` is an assignment, see the rules above and below) | prose with "create user" and then "password '…'" |
//! | `redis.password` | password | `requirepass`/`masterauth` as a line of `redis.conf`, in `CONFIG SET`, as `--requirepass` (not behind `#`), `auth-pass` of Sentinel | none known |
//! | `redis.config-get` | password | the line after `requirepass`/`masterauth` in the answer of `CONFIG GET` (numbered or bare) | a list with one word per line in which `requirepass` is followed by another word |
//! | `windows.secure-string` | password | the literal of `ConvertTo-SecureString … -AsPlainText`, before it, after it or piped in | a double-quoted string that only interpolates variables |
//! | `windows.cmdkey` | password | `cmdkey … /pass:x` | none known |
//! | `windows.unattend` | password | `<Password><Value>…` / `<AdministratorPassword>` of unattend.xml | none known |
//! | `windows.net-use`, `windows.net-use-share`, `windows.net-user` | password | `net use … /user:x pass`, `net use \\s\share pass /user:x`, `net user name pass` (options in any place) | none known (`*` and `/options` are not values) |
//! | `windows.set-password` | password | `.SetPassword('x')`, `NetworkCredential('user', 'x')` | an example in documentation |
//! | `cmdline.stdin-password` | password | a literal given to a program on its standard input: `echo x \| sudo -S`, `sudo -S … <<< x`, `chpasswd <<EOF`, `passwd --stdin`, `docker login --password-stdin` (`cmdline.rs`) | another text for `sudo -S` on a host that asks for no password |
//! | `cmdline.program-password` | password | a literal in an option or argument that does not say so: `openssl enc -k x`, `ldapsearch -w x`, `docker login -p x`, `htpasswd -b f u x`, `psexec -p x`, `schtasks /rp x` (`cmdline.rs`) | documentation with an example value |
//! | `cmdline.expect-send` | password | `expect "*assword*" { send "x\r" }` on one line | an answer that is no password right after the prompt for one |
//! | `cmdline.sshpass`, `cmdline.mysql`, `cmdline.curl-user` | password | `sshpass -p`, `mysql -p…`, `curl -u user:pass` seen in `ps`, history, scripts | `mysql … -p<db-name>`-like misuse |
//! | `cmdline.password-option`, `cmdline.token-option` | password, token | `--password x`, `-Password x`, `-pw x`, `-passin pass:x`, `--token x`, `--api-key=x` | an option named like a credential that takes a non-secret value |
//! | `config.password` | password | `password=…`, `DB_PASS: …`, `MYSQL_PWD=…`, `"password": "…"`, `$db_password = '…'`; here and in the next two rules also literals of source code behind a type (`PASSWORD: &str = "…"`, `password string = "…"`, `char password[] = "…"`) or with a prefix (`b"…"`, `r#"…"#`, `` `…` ``; between backticks with white space a command or a template is told from a literal, see `validate::spaced_literal`) | a variable assigned a literal that is not a password (`passwd: files`, sudoers' `NOPASSWD:`, names of variables and about 200 words of documentation and code as whole values are excluded, and so are bare values with the shape of source code: types, paths, calls, members; also for the next two rules. One bare word stays reported) |
//! | `config.secret` | secret | `secret_key=…`, `client_secret: …`, `private_key=…`, `client-key-data: …`, `credentials=…` | a key that names a secret object (`existingSecret`, systemd's `ImportCredential=`, paths, key file names and PKCS#11 URIs are excluded) |
//! | `config.token` | token | `TOKEN=…`, `api_key: …`, `_authToken=…`, `X-Auth-Token: …` | a key ending in `token` with a non-secret value |
//! | `keyword.high-entropy` | token | a 20+ character string with ≥ 3.5 bits/character (≥ 2.6 when it is hexadecimal), letters and digits, right after a credential keyword (`--token abc…`, `secret: …`) | an identifier or digest printed right after such a keyword |
//!
//! # Speed and linear time
//!
//! One Aho-Corasick pass (ASCII case-insensitive) finds every rule trigger; a line rule runs only on the lines with
//! one of its triggers, a block rule only anchored at its trigger. All expressions are finite automata (`regex`), so
//! no input makes a search super-linear; the block rules bound their own extent. The Kubernetes rule processes each
//! object once, however often a mapping repeats `kind: Secret`. The test `pathological` times every adversarial input
//! at two sizes and fails on growth faster than linear. The benchmark test prints the throughput on generated
//! administrator output (2026-12-16, release build, on a workstation with other work running: 46 MB/s for whole texts, which
//! includes the catalog, 77 MB/s for a stream in 4 KiB chunks, which runs our own rules only; peak memory of the test 237 MiB
//! with a 67 MB input held in memory).
//!
//! With the catalog (2026-12-16, release build): 1 MiB of ordinary output takes 21 ms on average, 64 KiB 1.1 ms, 4 KiB
//! 0.06 ms; a text in which every provider's keyword stands 3 to 10 times as long. The first use loads the catalog in about
//! 35 ms and takes 10 MiB. Expressions are compiled when a text needs them: a process that has met every rule holds about
//! 100 MiB, and eight threads at once 160 MiB (`catalog/mod.rs`, `Compiled`).

mod catalog;
mod cmdline;
mod command;
mod context;
mod decode;
mod detect;
mod driver;
mod evidence;
mod files;
mod format;
mod incident;
mod k8s;
mod output;
mod placeholder;
mod rules;
mod sed;
mod sink;
mod store;
mod stream;
mod template;
mod validate;

pub use command::{command_secret, redact_command, secret_note, CommandMark, CommandSecret, CommandShell, CommandText};
pub use context::{marker, redact, AuditRedactor, CorrelationKey, RedactedHit, Redaction, RedactionContext, MARKER_WORD};
pub use detect::{scan, scan_bytes, scan_catalog_raw, scan_own_rules, scan_without_prefilter, Hit};
pub use evidence::{Detected, Evidence, Excerpt, Gone, Missing, Shown, Span, Subject, SubjectKind, MAX_EXCERPT_BYTES, MAX_HELD, MAX_SUBJECT_CHARS};
pub use format::SecretFormat;
pub use files::{credential_file, credential_file_in_command, CredentialFile};
pub use incident::{CommandOutcome, Consent, Incident, Location, Occurrence, Origin, Route, State, StateError, Where, Who, REACH_UNKNOWN};
pub use output::output_rule;
pub use placeholder::documented_example;
pub use rules::Rule;
pub use sink::{incident_id, AuditSink, HitGroups, IncidentSink, MAX_GROUPS};
pub use store::{DecideError, Decision, IncidentStore, StateKind, StoreError, MAX_STORED};
pub use stream::{StreamOutput, StreamRedactor, FORCED_TAIL, MAX_HOLD};
