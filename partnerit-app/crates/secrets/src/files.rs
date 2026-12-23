//! Files that hold credentials by their nature, for the agents' own file tools (route "Claude Code's / Copilot
//! CLI's own tools": the read is denied before it happens). The one list of the application; the hook handler of
//! `partnerit-mcp` asks [`credential_file`] for a file tool's path and [`credential_file_in_command`] for a shell command.
//!
//! The original mods of the harness name no such list (their secret rules look at command lines and text); this one
//! follows the plan: private keys, `.env`, cloud credential files, `.netrc`, `.pgpass`, kube configs and the keyring
//! paths, plus a few files of the same kind (`.git-credentials`, Docker's `config.json`, `/etc/shadow`, Vault's
//! token, the agent CLIs' own credential files).
//!
//! What is *not* listed, on purpose: certificates and public keys (`*.pub`, `*.crt`, a `.pem` without `key`/`priv`
//! in its name), templates of `.env` (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`), `.npmrc` and
//! other configuration that only sometimes carries a token. Their content is still scanned after the read (the
//! post-tool hook redacts or records what it finds).
//!
//! Matching is by path, case-insensitive, with `\` read as `/`, on the path as the tool received it (relative or
//! absolute; `~` is not expanded and does not need to be: the names are matched by their last components).

/// A credential file kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialFile {
    /// Rule identifier (`file.credential.*`), recorded in place of the path's content.
    pub rule: &'static str,
    /// The type, as in markers and incidents.
    pub kind: &'static str,
}

const fn cf(rule: &'static str, kind: &'static str) -> CredentialFile {
    CredentialFile { rule, kind }
}

const SSH_KEY: CredentialFile = cf("file.credential.ssh-private-key", "private-key");
const KEY_FILE: CredentialFile = cf("file.credential.key-file", "private-key");
const DOTENV: CredentialFile = cf("file.credential.dotenv", "env-file");
const NETRC: CredentialFile = cf("file.credential.netrc", "password");
const PGPASS: CredentialFile = cf("file.credential.pgpass", "password");
const GIT_CREDENTIALS: CredentialFile = cf("file.credential.git-credentials", "password");
const CLOUD: CredentialFile = cf("file.credential.cloud", "cloud-credentials");
const KUBECONFIG: CredentialFile = cf("file.credential.kubeconfig", "kubeconfig");
const KEYRING: CredentialFile = cf("file.credential.keyring", "keyring");
const DOCKER: CredentialFile = cf("file.credential.docker-config", "basic-auth");
const SHADOW: CredentialFile = cf("file.credential.shadow", "password-hash");
const TOKEN_FILE: CredentialFile = cf("file.credential.token-file", "token");

/// The kind of credential file `path` names, or `None`.
pub fn credential_file(path: &str) -> Option<CredentialFile> {
    let p = path.trim().replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_end_matches('/');
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    let name = *parts.last()?;
    let parent = parts.len().checked_sub(2).map(|i| parts[i]).unwrap_or("");
    let ends = |suffix: &[&str]| parts.len() >= suffix.len() && parts[parts.len() - suffix.len()..] == *suffix;
    let under = |dirs: &[&str]| parts.windows(dirs.len()).any(|w| w == dirs);

    // Private keys.
    if matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" | "id_ecdsa_sk" | "id_ed25519_sk")
        || (parent == ".ssh" && (name == "identity" || name.starts_with("id_") && !name.ends_with(".pub")))
    {
        return Some(SSH_KEY);
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    if matches!(ext, "key" | "ppk" | "p12" | "pfx" | "jks" | "keystore") || (ext == "pem" && (name.contains("key") || name.contains("priv"))) {
        return Some(KEY_FILE);
    }
    // `.env` files, not their templates.
    if name == ".env" || (name.starts_with(".env.") && !matches!(name.rsplit('.').next(), Some("example" | "sample" | "template" | "dist" | "defaults" | "schema"))) {
        return Some(DOTENV);
    }
    match name {
        ".netrc" | "_netrc" => return Some(NETRC),
        ".pgpass" | "pgpass.conf" => return Some(PGPASS),
        ".git-credentials" => return Some(GIT_CREDENTIALS),
        ".vault-token" => return Some(TOKEN_FILE),
        "shadow" | "gshadow" | "master.passwd" if parent == "etc" => return Some(SHADOW),
        "kubeconfig" => return Some(KUBECONFIG),
        "application_default_credentials.json" | "credentials.db" | "access_tokens.db" => return Some(CLOUD),
        _ => {}
    }
    if ext == "kubeconfig" || ends(&[".kube", "config"]) {
        return Some(KUBECONFIG);
    }
    // Cloud command-line tools.
    if ends(&[".aws", "credentials"]) || under(&[".aws", "sso", "cache"]) || under(&[".aws", "cli", "cache"]) || under(&["gcloud", "legacy_credentials"]) {
        return Some(CLOUD);
    }
    if parent == ".azure" && (name.starts_with("msal_token_cache") || matches!(name, "accesstokens.json" | "service_principal_entries.json")) {
        return Some(CLOUD);
    }
    // Keyrings and password stores.
    if under(&["share", "keyrings"])
        || under(&[".gnupg", "private-keys-v1.d"])
        || ends(&[".gnupg", "secring.gpg"])
        || under(&[".password-store"])
        || under(&["library", "keychains"])
        || ext == "kdbx"
        || ext == "keychain-db"
    {
        return Some(KEYRING);
    }
    if ends(&[".docker", "config.json"]) {
        return Some(DOCKER);
    }
    // The agent CLIs' and GitHub CLI's own credentials.
    if ends(&[".claude", ".credentials.json"]) || ends(&["gh", "hosts.yml"]) {
        return Some(TOKEN_FILE);
    }
    // Pi's credential files (job-oltp.1): in the user's agent directory `~/.pi/agent`, and in the agent directory a
    // PartnerIT launch makes for Pi (`<launch>/pi-agent`), where they are links to the user's files.
    if matches!(name, "auth.json" | "mcp-auth.json" | "oauth.json") && (ends(&[".pi", "agent", name]) || parent == "pi-agent") {
        return Some(TOKEN_FILE);
    }
    // Codex CLI's login (job-oltp): `auth.json` in the user's `~/.codex`, and in the `codex-home` a PartnerIT launch
    // makes, where it is a link to the user's file. A `CODEX_HOME` elsewhere is not recognised by its path.
    if name == "auth.json" && (parent == ".codex" || parent == "codex-home") {
        return Some(TOKEN_FILE);
    }
    // Grok Build's credential files (job-zbln), in the user's `~/.grok` and in the `grok-home` a PartnerIT launch makes, where
    // they are links to the user's files. A `GROK_HOME` elsewhere is not recognised by its path.
    if matches!(name, "auth.json" | "mcp_credentials.json" | "auth-xai-subscription-token.json") && (parent == ".grok" || parent == "grok-home") {
        return Some(TOKEN_FILE);
    }
    // Antigravity CLI's login where the system has no key store (job-d4c0), and the login file of `~/.gemini` that it can take over.
    if (ends(&[".gemini", "antigravity-cli", name]) && name.starts_with("antigravity-oauth-token")) || ends(&[".gemini", "oauth_creds.json"]) {
        return Some(TOKEN_FILE);
    }
    // OpenCode's credential files (job-oltp) in its data directory (`~/.local/share/opencode`): `auth.json` of the
    // versions before 2.5 and `mcp-auth.json`. OpenCode 2.5 keeps its logins in `opencode.db`, next to the sessions,
    // which is not listed (a read of it is a read of the sessions as well).
    if matches!(name, "auth.json" | "mcp-auth.json") && ends(&["share", "opencode", name]) {
        return Some(TOKEN_FILE);
    }
    None
}

/// Programs that print or show a file's content: a shell command that runs one of them on a credential file is a
/// read of that file.
const READERS: &[&str] = &[
    "cat", "tac", "nl", "less", "more", "most", "head", "tail", "bat", "batcat", "view", "vi", "vim", "nvim", "nano", "emacs", "grep",
    "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "mawk", "sed", "cut", "sort", "uniq", "strings", "xxd", "od", "hexdump",
    "base64", "jq", "yq", "dd", "cp", "scp", "rsync", "openssl", "ssh-keygen", "gpg", "source", ".", "type", "get-content", "gc",
];

/// The first credential file a shell command reads (see [`READERS`]), or one it reads through `<`. A guard against
/// a mistake of a cooperating agent, not a parser: words are split on blanks and the operators `; | & ( )`, quotes
/// are dropped, and a command hidden in a variable or a substitution is not seen. Paths it misses are still scanned
/// after the command (the post-tool hook).
pub fn credential_file_in_command(command: &str) -> Option<CredentialFile> {
    for simple in command.split(['\n', ';', '|', '&', '(', ')', '`']) {
        let words: Vec<String> = simple.split_whitespace().map(|w| w.trim_matches(|c| c == '"' || c == '\'').to_string()).collect();
        // The program: the first word that is not an assignment or a wrapper.
        let mut i = 0;
        while i < words.len() && (words[i].contains('=') && !words[i].starts_with('-') || matches!(words[i].as_str(), "sudo" | "env" | "command" | "exec" | "nice" | "time" | "doas")) {
            i += 1;
        }
        let Some(program) = words.get(i) else { continue };
        let program = program.rsplit('/').next().unwrap_or(program).to_ascii_lowercase();
        let reads = READERS.contains(&program.as_str());
        let (mut skip_next, mut next_is_input) = (false, false);
        for w in &words[i + 1..] {
            if std::mem::take(&mut skip_next) {
                continue;
            }
            // Output redirections name files that are written, not read.
            if w.contains('>') {
                skip_next = w.ends_with('>');
                continue;
            }
            if w == "<" {
                next_is_input = true;
                continue;
            }
            let (input, w) = match w.strip_prefix('<') {
                Some(rest) => (true, rest),
                None => (std::mem::take(&mut next_is_input), w.as_str()),
            };
            if (reads && !w.starts_with('-')) || input {
                if let Some(c) = credential_file(w) {
                    return Some(c);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_files_are_named() {
        for (p, rule) in [
            ("/home/u/.ssh/id_ed25519", "file.credential.ssh-private-key"),
            ("~/.ssh/id_rsa", "file.credential.ssh-private-key"),
            ("C:\\Users\\u\\.ssh\\id_rsa", "file.credential.ssh-private-key"),
            ("/srv/app/.env", "file.credential.dotenv"),
            (".env.production", "file.credential.dotenv"),
            ("/home/u/.aws/credentials", "file.credential.cloud"),
            ("/home/u/.config/gcloud/application_default_credentials.json", "file.credential.cloud"),
            ("/home/u/.azure/msal_token_cache.json", "file.credential.cloud"),
            ("/home/u/.netrc", "file.credential.netrc"),
            ("/home/u/.pgpass", "file.credential.pgpass"),
            ("/home/u/.kube/config", "file.credential.kubeconfig"),
            ("prod.kubeconfig", "file.credential.kubeconfig"),
            ("/home/u/.local/share/keyrings/login.keyring", "file.credential.keyring"),
            ("/home/u/.gnupg/private-keys-v1.d/AB.key", "file.credential.key-file"),
            ("/home/u/.password-store/web/admin.gpg", "file.credential.keyring"),
            ("vault.kdbx", "file.credential.keyring"),
            ("/etc/shadow", "file.credential.shadow"),
            ("/home/u/.docker/config.json", "file.credential.docker-config"),
            ("server.key", "file.credential.key-file"),
            ("deploy-key.pem", "file.credential.key-file"),
            ("/home/u/.git-credentials", "file.credential.git-credentials"),
            ("/home/u/.claude/.credentials.json", "file.credential.token-file"),
            ("/home/u/.pi/agent/auth.json", "file.credential.token-file"),
            ("~/.pi/agent/mcp-auth.json", "file.credential.token-file"),
            ("/home/u/.pi/agent/oauth.json", "file.credential.token-file"),
            ("/run/user/1000/partnerit/launch-x/pi-agent/auth.json", "file.credential.token-file"),
            ("/home/u/.codex/auth.json", "file.credential.token-file"),
            ("/run/user/1000/partnerit/launch-x/codex-home/auth.json", "file.credential.token-file"),
            ("~/.grok/auth.json", "file.credential.token-file"),
            ("/home/u/.gemini/antigravity-cli/antigravity-oauth-token", "file.credential.token-file"),
            ("~/.gemini/antigravity-cli/antigravity-oauth-token.json", "file.credential.token-file"),
            ("~/.gemini/oauth_creds.json", "file.credential.token-file"),
            ("/home/u/.grok/mcp_credentials.json", "file.credential.token-file"),
            ("/run/user/1000/partnerit/launch-x/grok-home/auth-xai-subscription-token.json", "file.credential.token-file"),
            ("~/.local/share/opencode/auth.json", "file.credential.token-file"),
            ("/home/u/.local/share/opencode/mcp-auth.json", "file.credential.token-file"),
        ] {
            assert_eq!(credential_file(p).map(|c| c.rule), Some(rule), "{p}");
        }
        for p in [
            "/home/u/.ssh/id_ed25519.pub",
            "/home/u/.ssh/known_hosts",
            "/home/u/.ssh/config",
            ".env.example",
            "/etc/ssl/certs/ca.pem",
            "server.crt",
            "/srv/app/notes.txt",
            "/etc/passwd",
            "/home/u/.aws/config",
            "README.md",
            "/home/u/.pi/agent/settings.json",
            "/srv/app/auth.json",
            "/home/u/.codex/config.toml",
            "/home/u/.grok/config.toml",
            "/home/u/.gemini/antigravity-cli/settings.json",
            "/w/antigravity-oauth-token.md",
            "/w/oauth_creds.json",
            "/home/u/.local/share/opencode/opencode.db",
            "",
        ] {
            assert_eq!(credential_file(p), None, "{p}");
        }
    }

    #[test]
    fn shell_reads_of_credential_files() {
        for c in ["cat ~/.ssh/id_rsa", "sudo cat /etc/shadow", "ls; head -n 3 .env", "grep -i pass ~/.pgpass", "while read l; do :; done < .env", "x=1 tail /home/u/.kube/config | wc -l", "cat ~/.pi/agent/auth.json", "jq . ~/.codex/auth.json"] {
            assert!(credential_file_in_command(c).is_some(), "{c}");
        }
        for c in ["ls -la ~/.ssh/id_rsa", "chmod 600 ~/.ssh/id_rsa", "cat notes.txt", "echo .env", "cat README.md > .env", "ssh-add -l"] {
            assert_eq!(credential_file_in_command(c), None, "{c}");
        }
    }
}
