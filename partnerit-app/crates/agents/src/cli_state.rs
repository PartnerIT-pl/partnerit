//! Whether each agent CLI is installed on the core's computer and whether it is logged in under the core's account.
//!
//! Agent CLIs run next to the core and log in there themselves (plan, "Remote cores and the jumphost", agent CLIs). A
//! launch of a CLI that is not logged in is refused with that reason instead of starting a CLI that would stop at its
//! own login prompt. Every state is read without a model call, and no token or key is reported, logged or kept. The files that hold
//! only a login (`auth.json`, `.credentials.json`) are never read; two configuration files that may hold one are, as said below: Copilot
//! CLI's `config.json` and Grok Build's `config.toml`:
//!
//! - **Installed**: the first executable called like the CLI ([`command_name`]) in the `PATH` the launch gets (the core's own
//!   search path: the account's `~/.local/bin` first, then the system's directories). When it is not there, the usual
//!   install places outside that path are looked at only to say where the CLI was found ([`CliState::outside_path`]):
//!   a launch never uses a program outside the search path, because its interpreter and helpers are looked up on the
//!   same path.
//! - **Claude Code**: its own status command, `claude auth status --json` (Claude Code 2.1.341: local, about 0.1 s,
//!   exit code 1 when logged out). Only `loggedIn` and `authMethod` are taken from its answer; the account's e-mail
//!   and organisation in the same answer are dropped. It covers every way the CLI logs in (the stored login,
//!   `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, a cloud provider, a key helper in the settings). The presence of
//!   `~/.claude/.credentials.json` is not used: a logged-out CLI may keep the file with no login in it, and its content
//!   is a credential.
//! - **Codex CLI**: `CODEX_API_KEY` or `CODEX_ACCESS_TOKEN` set (only whether the variable is set is read; `codex
//!   login status` does not report them, but `codex exec` accepts them), else its own `codex login status`
//!   (Codex 0.177.4: local, about 0.05 s, works offline, reads `$CODEX_HOME`, default `~/.codex`; exit 0 and
//!   `Logged in using ChatGPT` or `API key configured - <masked key>`, exit 1 and `Not logged in`). Only the first
//!   words of the answer lines pick the method; the line itself is never kept, because the API-key answer carries a masked
//!   fragment of the key. Whether an interactive launch accepts `CODEX_API_KEY` is unverified (design E18).
//! - **Pi** (1.8.0): `pi auth check --provider <defaultProvider> --json --no-refresh` when its `settings.json` names a
//!   default provider (only that field is read), else `pi --list-models` offline in a scratch agent directory (see
//!   `pi_login`). The method is the auth type (`api_key`, `oauth`) or the first provider. Credential files are never
//!   read.
//! - **Copilot CLI** has no status command. It is logged in when one of its token variables is set
//!   (`COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN`; only whether the variable is set is read), or when its
//!   `config.json` (`$COPILOT_HOME`, else `~/.copilot`) names a logged-in account (`loggedInUsers` or
//!   `lastLoggedInUser`: host and login; the token itself is in the system's credential store). Only whether those
//!   entries exist is read; the launch already copies the same file into its own Copilot home.
//! - **OpenCode**: its own status command, `opencode auth list --standalone --format json` ([`opencode_auth_answer`]):
//!   only the connection types are kept, never a label or an id. OpenCode also runs without any connection (free
//!   models), which is reported as not logged in with the detail [`OPENCODE_FREE_ONLY`].
//! - **Grok Build** (2.0.25): a key variable ([`GROK_KEY_VARS`]), else the first line of `grok models`, then `grok whoami` (see `grok_login`).
//!   Its `config.toml`, which may hold the `api_key` of a model, is copied for these commands into a private scratch directory that is
//!   removed afterwards; [`remove_stale_scratch_dirs`] removes what a core that ended meanwhile left.
//!   Without a network the first takes about 6 s.
//! - **Antigravity CLI** (1.6.3): its own `agy login --status` ([`antigravity_status_answer`]; about 0.15 s, no model call, writes nothing). A key
//!   variable alone is no login there: agy uses it only with `modelProvider` in its settings.

use partnerit_mcp::jsonc::strip_jsonc;
use partnerit_mcp::CliKind;
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Longest wait for `claude auth status` and `codex login status`.
pub const STATUS_WAIT: Duration = Duration::from_secs(10);

/// The token variables of Copilot CLI, in its order of precedence (`copilot help environment`, 1.0.124).
pub const COPILOT_TOKEN_VARS: &[&str] = &["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"];

/// The environment variables with which `codex exec` is logged in although `codex login status` says nothing of them
/// (Codex 0.177.4).
pub const CODEX_TOKEN_VARS: &[&str] = &["CODEX_API_KEY", "CODEX_ACCESS_TOKEN"];

/// The provider credential variables with which Pi is logged in without `auth.json`: the table of Pi 1.8.0's
/// `docs/providers.md` ("Environment variables"), its Anthropic token variables, and the credentials of its Azure
/// OpenAI, Amazon Bedrock, Cloudflare and Google Vertex sections. Only the presence of one is read; its name is the
/// login method, its value is never kept.
pub const PI_KEY_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_OAUTH_TOKEN",
    "ANTHROPIC_AUTH_TOKEN",
    "ANT_LING_API_KEY",
    "OPENAI_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "NVIDIA_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_CLOUD_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "COPILOT_GITHUB_TOKEN",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "CEREBRAS_API_KEY",
    "XAI_API_KEY",
    "OPENROUTER_API_KEY",
    "AI_GATEWAY_API_KEY",
    "ZAI_API_KEY",
    "ZAI_CODING_CN_API_KEY",
    "OPENCODE_API_KEY",
    "RADIUS_API_KEY",
    "TYPESAFE_API_KEY",
    "HF_TOKEN",
    "FIREWORKS_API_KEY",
    "TOGETHER_API_KEY",
    "BASETEN_API_KEY",
    "KIMI_API_KEY",
    "META_API_KEY",
    "MINIMAX_API_KEY",
    "MINIMAX_CN_API_KEY",
    "MOONSHOT_API_KEY",
    "QWEN_TOKEN_PLAN_TEAM_API_KEY",
    "QWEN_TOKEN_PLAN_TEAM_CN_API_KEY",
    "QWEN_TOKEN_PLAN_INDIVIDUAL_API_KEY",
    "QWEN_TOKEN_PLAN_INDIVIDUAL_CN_API_KEY",
    "XIAOMI_API_KEY",
    "XIAOMI_TOKEN_PLAN_CN_API_KEY",
    "XIAOMI_TOKEN_PLAN_AMS_API_KEY",
    "XIAOMI_TOKEN_PLAN_SGP_API_KEY",
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_ACCESS_KEY_ID",
    "CLOUDFLARE_API_KEY",
];

/// The provider credential variables with which OpenCode is logged in without its database. OpenCode 2.5.1 takes a
/// provider's variables from the models.dev catalogue it loads at run time (330 providers on 2026-12-15); this list
/// keeps the providers whose variable names are also built into the OpenCode binary, that is the ones it ships
/// support for. A provider's non-secret settings (region, project, account) are not counted, only its credential.
/// Only the presence of one is read; its name is the login method, its value is never kept.
pub const OPENCODE_KEY_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENCODE_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_GENERATIVE_AI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_ACCESS_KEY_ID",
    "AZURE_API_KEY",
    "AZURE_COGNITIVE_SERVICES_API_KEY",
    "COPILOT_GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "OPENROUTER_API_KEY",
    "GROQ_API_KEY",
    "MISTRAL_API_KEY",
    "XAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "CEREBRAS_API_KEY",
    "COHERE_API_KEY",
    "DEEPINFRA_API_KEY",
    "FIREWORKS_API_KEY",
    "TOGETHER_API_KEY",
    "BASETEN_API_KEY",
    "MINIMAX_API_KEY",
    "MOONSHOT_API_KEY",
    "VENICE_API_KEY",
    "AI_GATEWAY_API_KEY",
    "DASHSCOPE_API_KEY",
    "BYTEPLUS_API_KEY",
    "ARK_API_KEY",
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_API_KEY",
    "DATABRICKS_TOKEN",
    "DIGITALOCEAN_ACCESS_TOKEN",
    "MODAL_PROXY_TOKEN",
    "AICORE_SERVICE_KEY",
    "SNOWFLAKE_CORTEX_PAT",
];

/// The provider settings that go with those credentials and that the providers need to work (Pi's
/// `docs/providers.md`, the models.dev entries of OpenCode's built-in providers): regions, projects, accounts,
/// resource names and the AWS session parts. They are not secrets and are not counted as a login; the agent's
/// terminal gets them with [`PI_KEY_VARS`] and [`OPENCODE_KEY_VARS`] (see [`provider_env`]).
pub const PROVIDER_SETTINGS: &[&str] = &[
    // Claude Code against a gateway or a model of the person's own (its token variable is in [`PI_KEY_VARS`]).
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    // Copilot CLI's own-provider variables (`copilot help providers-env`, `providers-local`, 1.0.129), its key and token among them: they
    // are no login of another CLI, so they are not in a list of keys above. `COPILOT_OFFLINE` keeps it off the network with a local model.
    "COPILOT_OFFLINE",
    "COPILOT_MODEL",
    "COPILOT_PROVIDERS_CONFIG",
    "COPILOT_PROVIDER_BASE_URL",
    "COPILOT_PROVIDER_TYPE",
    "COPILOT_PROVIDER_API_KEY",
    "COPILOT_PROVIDER_BEARER_TOKEN",
    "COPILOT_PROVIDER_WIRE_API",
    "COPILOT_PROVIDER_MODEL_ID",
    "COPILOT_PROVIDER_WIRE_MODEL",
    "COPILOT_PROVIDER_MAX_PROMPT_TOKENS",
    "COPILOT_PROVIDER_MAX_OUTPUT_TOKENS",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AZURE_OPENAI_BASE_URL",
    "AZURE_OPENAI_RESOURCE_NAME",
    "AZURE_OPENAI_DEPLOYMENT_NAME_MAP",
    "AZURE_OPENAI_API_VERSION",
    "AZURE_RESOURCE_NAME",
    "AZURE_COGNITIVE_SERVICES_RESOURCE_NAME",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_VERTEX_PROJECT",
    "GOOGLE_VERTEX_LOCATION",
    "CLOUDFLARE_ACCOUNT_ID",
    "CLOUDFLARE_GATEWAY_ID",
    "DATABRICKS_HOST",
    "SNOWFLAKE_ACCOUNT",
];

/// Every provider variable the agent's terminal gets from the core's environment: Pi's, OpenCode's and Grok Build's
/// credentials, then their settings and those of Antigravity CLI. Passed to the process only, never written to a file, the audit or a log.
pub fn provider_env() -> impl Iterator<Item = &'static str> {
    let mut seen = std::collections::BTreeSet::new();
    PI_KEY_VARS.iter().chain(OPENCODE_KEY_VARS).chain(GROK_KEY_VARS).chain(GROK_LOGIN_SETTINGS).chain(ANTIGRAVITY_LOGIN_SETTINGS).chain(PROVIDER_SETTINGS).copied().filter(move |k| seen.insert(*k))
}

/// The first of `vars` that is set and not blank in `env`, as a login: its name is the method.
fn key_var_login(vars: &[&str], env: &BTreeMap<String, String>) -> Option<LoginRead> {
    vars.iter().find(|k| env.get(**k).is_some_and(|v| !v.trim().is_empty())).map(|k| (Login::LoggedIn, Some((*k).to_string()), None))
}

/// Whether a CLI is logged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    LoggedIn,
    NotLoggedIn,
    /// The state could not be read (the status command failed, timed out or gave an answer of another shape). A
    /// launch is not refused for it.
    Unknown,
}

impl Login {
    /// `logged_in`, `not_logged_in` or `unknown`.
    pub fn as_str(self) -> &'static str {
        match self {
            Login::LoggedIn => "logged_in",
            Login::NotLoggedIn => "not_logged_in",
            Login::Unknown => "unknown",
        }
    }
}

/// The state of one CLI under the core's account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliState {
    pub cli: CliKind,
    /// The program a launch starts; `None` when the CLI is not on the search path.
    pub program: Option<PathBuf>,
    /// When the CLI is not on the search path: where it was found outside it.
    pub outside_path: Option<PathBuf>,
    /// `None` when the CLI is not installed (its login is not read then).
    pub login: Option<Login>,
    /// How the CLI is logged in: Claude Code's `authMethod` (`claude.ai`, `api_key`, …), or for Copilot CLI the
    /// name of the token variable or `stored_login`. Never a credential.
    pub method: Option<String>,
    /// Why the state is [`Login::Unknown`], for an OpenCode without a connection [`OPENCODE_FREE_ONLY`], or for a missing
    /// Grok Build [`CURSOR_AGENT_ONLY`] (English, no secret).
    pub detail: Option<String>,
}

impl CliState {
    pub fn installed(&self) -> bool {
        self.program.is_some()
    }

    /// The command that logs the CLI in, run on the core's computer under its account.
    pub fn login_command(&self) -> &'static str {
        login_command(self.cli)
    }
}

/// The command that logs `cli` in.
pub fn login_command(cli: CliKind) -> &'static str {
    match cli {
        CliKind::Claude => "claude auth login",
        CliKind::Copilot => "copilot login",
        // The device-code login needs no browser on the core's computer (a jumphost; design agent-clis-codex.md).
        CliKind::Codex => "codex login --device-auth",
        CliKind::OpenCode => "opencode auth login",
        CliKind::Pi => "pi auth login",
        // As for Codex CLI: needs no browser on the core's computer.
        CliKind::Grok => "grok login --device-auth",
        CliKind::Antigravity => "agy login",
    }
}

/// The executable name of a CLI.
pub fn command_name(cli: CliKind) -> &'static str {
    match cli {
        CliKind::Antigravity => "agy",
        _ => cli.as_str(),
    }
}

/// The first executable file called `name` in the directories of `path`. The application does not bundle the agent
/// CLIs.
#[cfg(unix)]
pub fn find_program(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    let path = path?;
    std::env::split_paths(path).filter(|d| d.is_absolute()).map(|d| d.join(name)).find(|c| is_executable(c))
}

/// Windows has no execute bit: in each directory of `path`, in order, `<name>.exe`, then `<name>.cmd` and `<name>.bat`
/// (the order of the default `PATHEXT` among the kinds a CLI comes as). An npm-installed CLI is a `.cmd` launcher,
/// which a launch replaces by what it starts ([`crate::launcher`], job-213).
#[cfg(not(unix))]
pub fn find_program(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    let path = path?;
    std::env::split_paths(path)
        .filter(|d| d.is_absolute())
        .flat_map(|d| WINDOWS_EXTENSIONS.iter().map(move |x| d.join(format!("{name}.{x}"))))
        .find(|c| c.is_file())
}

/// The file kinds [`find_program`] looks for on Windows, in order.
#[cfg(not(unix))]
const WINDOWS_EXTENSIONS: &[&str] = &["exe", "cmd", "bat"];

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

/// The usual install places of the CLIs that the core's search path does not contain: npm with a prefix in the home
/// directory, pnpm, bun, Volta, nvm (every installed Node version), Claude Code's older per-user installation and the
/// native installer's versions, `~/bin`, Homebrew and snap.
#[cfg(not(windows))]
pub fn places_outside_path(home: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [".npm-global/bin", ".local/share/pnpm", ".bun/bin", ".volta/bin", ".claude/local", ".grok/bin", "bin"]
        .iter()
        .map(|d| home.join(d))
        .collect();
    if let Ok(versions) = std::fs::read_dir(home.join(".nvm/versions/node")) {
        let mut nvm: Vec<PathBuf> = versions.flatten().map(|v| v.path().join("bin")).collect();
        nvm.sort();
        nvm.reverse();
        dirs.extend(nvm);
    }
    dirs.extend(["/home/linuxbrew/.linuxbrew/bin", "/opt/homebrew/bin", "/snap/bin"].iter().map(PathBuf::from));
    dirs
}

/// Windows (job-213): the places the official installers and the usual package managers put a CLI for one account,
/// when the core's search path does not contain them ([`windows_places`]).
#[cfg(windows)]
pub fn places_outside_path(home: &Path) -> Vec<PathBuf> {
    let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    windows_places(home, var("APPDATA"), var("LOCALAPPDATA"), var("ProgramData"))
}

/// The Windows install places for an account with home `home` and its `%APPDATA%`, `%LOCALAPPDATA%` and
/// `%ProgramData%` (each defaulting to its usual place): npm's global prefix (`%APPDATA%\npm`, the `.cmd` launchers of
/// `npm install -g`), Claude Code's native installer (`%USERPROFILE%\.local\bin\claude.exe`, its setup page), the links
/// of WinGet's portable packages (`%LOCALAPPDATA%\Microsoft\WinGet\Links`), Codex's installer
/// (`%LOCALAPPDATA%\Programs\OpenAI\Codex\bin`, `chatgpt.com/codex/install.ps1`), Pi's installer
/// (`%USERPROFILE%\.pi\agent\bin\pi.cmd`, `pi.dev/install.ps1`), Scoop's shims, pnpm, bun, Volta, OpenCode's own
/// installer directory, Antigravity CLI's installer (`%LOCALAPPDATA%\agy\bin`, `antigravity.google/cli/install.ps1`) and Chocolatey's shims.
pub fn windows_places(home: &Path, appdata: Option<PathBuf>, localappdata: Option<PathBuf>, programdata: Option<PathBuf>) -> Vec<PathBuf> {
    let appdata = appdata.unwrap_or_else(|| home.join("AppData").join("Roaming"));
    let local = localappdata.unwrap_or_else(|| home.join("AppData").join("Local"));
    let programdata = programdata.unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    vec![
        appdata.join("npm"),
        home.join(".local").join("bin"),
        local.join("Microsoft").join("WinGet").join("Links"),
        local.join("Programs").join("OpenAI").join("Codex").join("bin"),
        home.join(".pi").join("agent").join("bin"),
        // Grok Build's installer (`x.ai/cli/unified/install.ps1`).
        home.join(".grok").join("bin"),
        home.join("scoop").join("shims"),
        local.join("pnpm"),
        home.join(".bun").join("bin"),
        local.join("Volta").join("bin"),
        home.join(".opencode").join("bin"),
        local.join("agy").join("bin"),
        programdata.join("chocolatey").join("bin"),
    ]
}

/// The newest file of Claude Code's native installer (`~/.local/share/claude/versions/<version>`), used when
/// `~/.local/bin/claude` is missing.
fn claude_native_version(home: &Path) -> Option<PathBuf> {
    let mut v: Vec<PathBuf> =
        std::fs::read_dir(home.join(".local/share/claude/versions")).ok()?.flatten().map(|e| e.path()).filter(|p| is_executable(p)).collect();
    v.sort();
    v.pop()
}

/// Where `cli` is installed outside the search path, if anywhere.
pub fn find_outside_path(cli: CliKind, home: &Path) -> Option<PathBuf> {
    let name = command_name(cli);
    let joined = std::env::join_paths(places_outside_path(home)).ok()?;
    find_program(name, Some(&joined)).or_else(|| match cli {
        CliKind::Claude => claude_native_version(home),
        CliKind::Copilot | CliKind::Codex | CliKind::Pi | CliKind::Grok | CliKind::Antigravity => None,
        // OpenCode's curl installer puts it in `~/.opencode/bin`; mise's shims are another usual place.
        CliKind::OpenCode => {
            let joined = std::env::join_paths([home.join(".opencode/bin"), home.join(".local/share/mise/shims")]).ok()?;
            find_program(name, Some(&joined))
        }
    })
}

/// The state of `cli` for a launch with the environment `env` (the variables the launch's terminal gets: `HOME` and
/// `PATH` among them, and `COPILOT_HOME` when the core has it). Runs `claude auth status` for Claude Code (bounded by
/// [`STATUS_WAIT`]); call it off the async runtime.
pub fn cli_state(cli: CliKind, env: &BTreeMap<String, String>) -> CliState {
    let home = home_of(env);
    let program = find_program(command_name(cli), env.get("PATH").map(OsStr::new));
    let Some(program) = program else {
        return CliState {
            cli,
            program: None,
            outside_path: home.as_deref().and_then(|h| find_outside_path(cli, h)),
            login: None,
            method: None,
            detail: (cli == CliKind::Grok && old_cursor_cli(env, home.as_deref())).then(|| CURSOR_AGENT_ONLY.to_string()),
        };
    };
    let (login, method, detail) = match cli {
        CliKind::Claude => claude_login(&program, env, home.as_deref()),
        CliKind::Copilot => copilot_login(env, home.as_deref()),
        CliKind::Codex => codex_login(&program, env, home.as_deref()),
        CliKind::OpenCode => opencode_login(&program, env, home.as_deref()),
        CliKind::Pi => pi_login(&program, env, home.as_deref()),
        CliKind::Grok => grok_login(&program, env, home.as_deref()),
        CliKind::Antigravity => antigravity_login(&program, env, home.as_deref()),
    };
    CliState { cli, program: Some(program), outside_path: None, login: Some(login), method, detail }
}

type LoginRead = (Login, Option<String>, Option<String>);

/// The account's home directory in `env`: `HOME`; on Windows, where `HOME` is usually not set, `USERPROFILE`
/// (job-213).
pub fn home_of(env: &BTreeMap<String, String>) -> Option<PathBuf> {
    let get = |k: &str| env.get(k).filter(|h| !h.is_empty()).map(PathBuf::from);
    get("HOME").or_else(|| if cfg!(windows) { get("USERPROFILE") } else { None })
}

/// Claude Code's own `auth status --json`, run with exactly the launch's environment.
fn claude_login(program: &Path, env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    let unknown = |d: String| (Login::Unknown, None, Some(d));
    let mut cmd = crate::launcher::command(program);
    cmd.args(["auth", "status", "--json"]).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    if let Some(h) = home.filter(|h| h.is_dir()) {
        cmd.current_dir(h);
    }
    let out = match run_bounded(cmd, STATUS_WAIT, ANSWER_MAX) {
        Ok(o) => o.stdout,
        Err(e) => return unknown(format!("`claude auth status` could not be run: {e}")),
    };
    // The answer is JSON whatever the exit code (1 when logged out).
    claude_status_answer(&out)
}

/// Codex CLI: a token variable, else `codex login status` run with exactly the launch's environment.
fn codex_login(program: &Path, env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    if let Some(var) = CODEX_TOKEN_VARS.iter().find(|k| env.get(**k).is_some_and(|v| !v.trim().is_empty())) {
        return (Login::LoggedIn, Some((*var).to_string()), None);
    }
    let unknown = |d: String| (Login::Unknown, None, Some(d));
    let mut cmd = crate::launcher::command(program);
    cmd.args(["login", "status"]).env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(h) = home.filter(|h| h.is_dir()) {
        cmd.current_dir(h);
    }
    let out = match run_bounded(cmd, STATUS_WAIT, ANSWER_MAX) {
        Ok(o) => o,
        Err(e) => return unknown(format!("`codex login status` could not be run: {e}")),
    };
    match codex_status_answer(out.code, &out.stdout, &out.stderr) {
        (Login::NotLoggedIn, ..) if codex_own_model(env, home) => (Login::LoggedIn, Some(OWN_MODEL.into()), None),
        read => read,
    }
}

/// The method of a CLI that needs no login, because its user configured a model of their own (a local one, or a gateway).
const OWN_MODEL: &str = "custom_model";

/// Whether the `model_provider` in the user's Codex `config.toml` works without an OpenAI login: a built-in local provider, or an entry of
/// `model_providers` that does not set `requires_openai_auth` (false by default). Only these two settings are looked at; a file
/// that cannot be read says nothing. The launch refuses an unreadable file by itself.
fn codex_own_model(env: &BTreeMap<String, String>, home: Option<&Path>) -> bool {
    let dir = match env.get("CODEX_HOME").filter(|h| !h.is_empty()) {
        Some(h) => PathBuf::from(h),
        None => match home {
            Some(h) => h.join(".codex"),
            None => return false,
        },
    };
    std::fs::read_to_string(dir.join("config.toml")).is_ok_and(|t| codex_provider_needs_no_login(&t))
}

fn codex_provider_needs_no_login(config: &str) -> bool {
    let Ok(v) = config.parse::<toml::Table>() else { return false };
    let Some(id) = v.get("model_provider").and_then(|p| p.as_str()) else { return false };
    if ["ollama", "lmstudio"].contains(&id) {
        return true;
    }
    let entry = v.get("model_providers").and_then(|p| p.get(id)).and_then(|p| p.as_table());
    entry.is_some_and(|e| e.get("base_url").is_some_and(|u| u.is_str()) && !e.get("requires_openai_auth").is_some_and(|r| r.as_bool() != Some(false)))
}

/// Reads the answer of `codex login status` (stdout and stderr, exit code). Only the first words of a line pick
/// the method; the line is never returned, because the API-key answer carries a masked fragment of the key, and the
/// detail of an unknown state does not quote the output either.
pub fn codex_status_answer(code: Option<i32>, stdout: &str, stderr: &str) -> LoginRead {
    // Codex may print warnings (for example about its helper binaries) before the answer, on either stream: the answer
    // is the first line that starts like one.
    let lines: Vec<&str> = stdout.lines().chain(stderr.lines()).map(str::trim).collect();
    let starts = |p: &str| lines.iter().any(|l| l.starts_with(p));
    match code {
        Some(0) => {
            let method = if starts("Logged in using ChatGPT") {
                "chatgpt"
            } else if starts("API key configured") {
                "api_key"
            } else if lines.iter().any(|l| l.to_ascii_lowercase().contains("access token")) {
                "access_token"
            } else {
                "other"
            };
            (Login::LoggedIn, Some(method.into()), None)
        }
        Some(1) if starts("Not logged in") => (Login::NotLoggedIn, None, None),
        Some(c) => (Login::Unknown, None, Some(format!("`codex login status` ended with code {c} and an answer of an unknown shape"))),
        None => (Login::Unknown, None, Some("`codex login status` was ended by a signal".into())),
    }
}

/// Reads `loggedIn` and `authMethod` from the answer of `claude auth status --json`; nothing else is kept.
pub fn claude_status_answer(out: &str) -> LoginRead {
    let v: Option<Value> = serde_json::from_str(out.trim()).ok();
    let Some(logged_in) = v.as_ref().and_then(|v| v.get("loggedIn")).and_then(Value::as_bool) else {
        return (Login::Unknown, None, Some("`claude auth status --json` gave no `loggedIn` field".into()));
    };
    let method = v.as_ref().and_then(|v| v.get("authMethod")).and_then(Value::as_str).filter(|m| *m != "none").and_then(sanitised_method);
    if logged_in {
        (Login::LoggedIn, method, None)
    } else {
        (Login::NotLoggedIn, None, None)
    }
}

/// A login method that is safe to show: short, and only letters, numerals, `.`, `_` and `-`.
fn sanitised_method(m: &str) -> Option<String> {
    (!m.is_empty() && m.len() <= 32 && m.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))).then(|| m.to_string())
}

/// Pi: the user's agent directory is `PI_CODING_AGENT_DIR`, else `~/.pi/agent`. Credential files are never read.
///
/// - With `defaultProvider` in its `settings.json` (the only field read): `pi auth check --provider <p> --json
///   --no-refresh` (Pi 1.8.0: local, no model call, exit code 1 when not ready), run with exactly the launch's
///   environment, so a key in the environment counts as the launch would count it.
/// - Without it: `pi --list-models` offline lists only the providers that have credentials. In an agent directory
///   that has no files Pi creates `auth.json` and `models-store.json`, so it runs in a scratch directory (0700) that
///   holds links to the user's `auth.json` and `models.json`; the user's own directory is not touched.
fn pi_login(program: &Path, env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    // A provider variable is a login, as CODEX_TOKEN_VARS are for Codex (owner's decision, 2026-12-15).
    if let Some(l) = key_var_login(PI_KEY_VARS, env) {
        return l;
    }
    let unknown = |d: String| (Login::Unknown, None, Some(d));
    let dir = match env.get("PI_CODING_AGENT_DIR").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => match home {
            Some(h) => h.join(".pi").join("agent"),
            None => return unknown("the core's account has no home directory".into()),
        },
    };
    let provider = match pi_default_provider(&dir.join("settings.json")) {
        Ok(p) => p,
        Err(d) => return unknown(d),
    };
    let mut cmd = crate::launcher::command(program);
    cmd.env_clear().envs(env).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    if let Some(h) = home.filter(|h| h.is_dir()) {
        cmd.current_dir(h);
    }
    let Some(provider) = provider else {
        return pi_list_models_login(cmd, &dir);
    };
    cmd.args(["auth", "check", "--provider", &provider, "--json", "--no-refresh"]);
    match run_bounded(cmd, STATUS_WAIT, ANSWER_MAX) {
        Ok(out) => pi_check_answer(&out.stdout),
        Err(e) => unknown(format!("`pi auth check` could not be run: {e}")),
    }
}

/// `defaultProvider` of Pi's `settings.json`; `Ok(None)` when the file or the field is absent. A value that is not a
/// plain name is an error: it goes on the command line.
fn pi_default_provider(settings: &Path) -> Result<Option<String>, String> {
    let bytes = match std::fs::read(settings) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{} could not be read: {e}", settings.display())),
    };
    let v: Value = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|t| serde_json::from_str(&strip_jsonc(t)).ok())
        .ok_or_else(|| format!("{} is not JSON", settings.display()))?;
    match v.get("defaultProvider").and_then(Value::as_str).filter(|p| !p.is_empty()) {
        None => Ok(None),
        Some(p) if p.len() <= 64 && !p.starts_with('-') && p.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c)) => {
            Ok(Some(p.to_string()))
        }
        Some(_) => Err("`defaultProvider` in Pi's settings is not a plain provider name".into()),
    }
}

/// Reads `status` and `authType` from the answer of `pi auth check --json`; nothing else is kept.
pub fn pi_check_answer(out: &str) -> LoginRead {
    let v: Option<Value> = serde_json::from_str(out.trim()).ok();
    match v.as_ref().and_then(|v| v.get("status")).and_then(Value::as_str) {
        Some("ready") => {
            (Login::LoggedIn, v.as_ref().and_then(|v| v.get("authType")).and_then(Value::as_str).and_then(sanitised_method), None)
        }
        Some("not_ready") => (Login::NotLoggedIn, None, None),
        _ => (Login::Unknown, None, Some("`pi auth check --json` gave no known `status`".into())),
    }
}

/// `pi --list-models` offline in a scratch agent directory with links to the user's `auth.json` and `models.json`.
fn pi_list_models_login(mut cmd: Command, user_dir: &Path) -> LoginRead {
    let unknown = |d: String| (Login::Unknown, None, Some(d));
    let scratch = match scratch_dir() {
        Ok(s) => s,
        Err(e) => return unknown(format!("a scratch directory for `pi --list-models` could not be made: {e}")),
    };
    // Links as in a launch's agent directory: symbolic links on Unix, hard links on Windows (job-213).
    for name in ["auth.json", "models.json"] {
        let real = user_dir.join(name);
        if real.exists() {
            let _ = crate::symlink(&real, &scratch.join(name));
        }
    }
    cmd.env("PI_OFFLINE", "1").env_remove("PI_CODING_AGENT_DIR").arg("--list-models").arg("--agent-dir").arg(&scratch);
    let out = run_bounded(cmd, STATUS_WAIT, ANSWER_MAX);
    // Removes the links, not what they point to.
    let _ = std::fs::remove_dir_all(&scratch);
    match out {
        Ok(out) => pi_models_answer(&out.stdout),
        Err(e) => unknown(format!("`pi --list-models` could not be run: {e}")),
    }
}

const SCRATCH_PREFIX: &str = "partnerit-cli-state-";

/// A new directory (0700) in the system's temporary directory.
fn scratch_dir() -> std::io::Result<PathBuf> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let p = std::env::temp_dir().join(format!("{SCRATCH_PREFIX}{}-{nanos:x}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    crate::create_private(&p)?;
    Ok(p)
}

/// Removes the scratch directories (see [`scratch_dir`]) that a process of this account which no longer runs left in `parent`, the
/// system's temporary directory: one may hold a copy of Grok Build's `config.toml`. Returns the directories removed.
pub fn remove_stale_scratch_dirs(parent: &Path) -> Vec<PathBuf> {
    crate::remove_stale_dirs(parent, scratch_dir_pid)
}

fn scratch_dir_pid(name: &str) -> Option<u32> {
    let parts: Vec<&str> = name.strip_prefix(SCRATCH_PREFIX)?.split('-').collect();
    let [pid, nanos, n] = parts[..] else { return None };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(pid) && digits(n) && !nanos.is_empty() && nanos.bytes().all(|b| b.is_ascii_hexdigit())).then(|| pid.parse().ok())?.filter(|p| *p > 0)
}

/// Logged in when `pi --list-models` lists at least one model; the method is the first provider (the first column of
/// the first row after the header line).
pub fn pi_models_answer(out: &str) -> LoginRead {
    // Pi (1.8 and 1.10, Linux and Windows) answers with no provider by "No models available. Use /login …" on stdout
    // and the paths of its documentation on the next lines, which are not model rows.
    if out.trim_start().starts_with("No models available") {
        return (Login::NotLoggedIn, None, None);
    }
    match out.lines().skip(1).find_map(|l| l.split_whitespace().next()) {
        Some(p) => (Login::LoggedIn, sanitised_method(p), None),
        None => (Login::NotLoggedIn, None, None),
    }
}

/// Copilot CLI: a token variable, else an account named in its `config.json`, else a model provider of the user's own, which needs no GitHub
/// login (`copilot help providers-env`): the provider variables, or a `providers.json` (only whether it exists: it may hold keys).
fn copilot_login(env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    match copilot_account(env, home) {
        (Login::NotLoggedIn, ..) if copilot_own_model(env, home) => (Login::LoggedIn, Some(OWN_MODEL.into()), None),
        read => read,
    }
}

/// Whether Copilot CLI is set up with a model provider of the user's own.
pub(crate) fn copilot_own_model(env: &BTreeMap<String, String>, home: Option<&Path>) -> bool {
    let set = |k: &str| env.get(k).filter(|v| !v.trim().is_empty());
    // Offline, Copilot works only with a local provider, also one it finds by itself (Ollama on this computer), and never signs in.
    if set("COPILOT_PROVIDER_BASE_URL").is_some() || set("COPILOT_OFFLINE").is_some_and(|v| v == "true") {
        return true;
    }
    match set("COPILOT_PROVIDERS_CONFIG") {
        Some(f) => Path::new(f).is_file(),
        None => match set("COPILOT_HOME") {
            Some(h) => Path::new(h).join("providers.json").is_file(),
            None => home.is_some_and(|h| h.join(".copilot/providers.json").is_file()),
        },
    }
}

fn copilot_account(env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    if let Some(var) = COPILOT_TOKEN_VARS.iter().find(|k| env.get(**k).is_some_and(|v| !v.trim().is_empty())) {
        return (Login::LoggedIn, Some((*var).to_string()), None);
    }
    let config = match env.get("COPILOT_HOME").filter(|h| !h.is_empty()) {
        Some(h) => PathBuf::from(h).join("config.json"),
        None => match home {
            Some(h) => h.join(".copilot").join("config.json"),
            None => return (Login::Unknown, None, Some("the core's account has no home directory".into())),
        },
    };
    let bytes = match std::fs::read(&config) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Login::NotLoggedIn, None, None),
        Err(e) => return (Login::Unknown, None, Some(format!("{} could not be read: {e}", config.display()))),
    };
    match copilot_config_has_login(&bytes) {
        Some(true) => (Login::LoggedIn, Some("stored_login".into()), None),
        Some(false) => (Login::NotLoggedIn, None, None),
        None => (Login::Unknown, None, Some(format!("{} is not a JSON object", config.display()))),
    }
}

/// Whether Copilot's `config.json` names a logged-in account: a non-empty `loggedInUsers` or a `lastLoggedInUser`
/// object (Copilot CLI 1.0.124). `None` when the file is not a JSON object. Only the presence of the entries is
/// read.
pub fn copilot_config_has_login(config: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(config).ok()?;
    let v: Value = serde_json::from_str(&strip_jsonc(text)).ok()?;
    let o = v.as_object()?;
    let users = o.get("loggedInUsers").and_then(Value::as_array).is_some_and(|u| !u.is_empty());
    let last = o.get("lastLoggedInUser").and_then(Value::as_object).is_some_and(|u| !u.is_empty());
    Some(users || last)
}

/// The variables with which Grok Build is logged in without its `auth.json` (grok 2.0.25).
pub const GROK_KEY_VARS: &[&str] = &["XAI_API_KEY", "GROK_CODE_XAI_API_KEY", "CURSOR_API_KEY"];

/// What decides where Grok Build sends its credential and how it logs in: a company's gateway, a login command, an identity provider
/// (names from the user guide of grok 2.0.25). They go wherever the key variables go; without them a key meant for the
/// gateway would be sent to the default host. A name that a model's own `env_key` gives is not known here and does not reach a launch.
pub const GROK_LOGIN_SETTINGS: &[&str] = &[
    "GROK_MODELS_BASE_URL",
    "GROK_MODELS_LIST_URL",
    "GROK_XAI_API_BASE_URL",
    "GROK_AUTH_PROVIDER_COMMAND",
    "GROK_AUTH_PROVIDER_LABEL",
    "GROK_OIDC_ISSUER",
    "GROK_OIDC_CLIENT_ID",
    "GROK_OIDC_AUDIENCE",
    "GROK_OIDC_SCOPES",
];

/// The detail of a missing Grok Build when the older Cursor CLI (`cursor-agent`) is installed: that program is not supported,
/// and this is how it becomes `grok`.
pub const CURSOR_AGENT_ONLY: &str = "only the older Cursor CLI (cursor-agent) is installed; `cursor-agent update --channel grok` replaces it with grok";

fn old_cursor_cli(env: &BTreeMap<String, String>, home: Option<&Path>) -> bool {
    let local = home.and_then(|h| std::env::join_paths([h.join(".local/bin")]).ok());
    find_program("cursor-agent", env.get("PATH").map(OsStr::new)).or_else(|| find_program("cursor-agent", local.as_deref())).is_some()
}

/// Grok Build: a key variable, else the first line of its own `models` command, which says how the next model call would
/// be paid for and makes none. It runs in a scratch home with a copy of the user's `config.toml` (a model with its own key is
/// a login too) and `GROK_AUTH_PATH` naming the user's `auth.json` (or the file they set there themselves), so nothing is written to the user's home but a login grok
/// renews. Where that says "not authenticated", `grok whoami` is asked as well: it knows a Cursor account.
/// Both commands together get the time of one.
fn grok_login(program: &Path, env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    if let Some(l) = key_var_login(GROK_KEY_VARS, env) {
        return l;
    }
    let unknown = |d: String| (Login::Unknown, None, Some(d));
    let user_home = match (env.get("GROK_HOME").filter(|h| !h.is_empty()), home) {
        (Some(h), _) => PathBuf::from(h),
        (None, Some(h)) => h.join(".grok"),
        (None, None) => return unknown("the core's account has no home directory".into()),
    };
    let scratch = match scratch_dir() {
        Ok(s) => s,
        Err(e) => return unknown(format!("a scratch directory for `grok models` could not be made: {e}")),
    };
    if let Ok(config) = std::fs::read(user_home.join("config.toml")) {
        let _ = crate::write_private(&scratch.join("config.toml"), &config);
    }
    let auth = crate::grok::auth_path(env.get("GROK_AUTH_PATH").map(Into::into), &user_home);
    let deadline = std::time::Instant::now() + STATUS_WAIT;
    let run = |args: &[&str]| {
        let mut cmd = crate::launcher::command(program);
        cmd.args(args)
            .env_clear()
            .envs(env)
            .env("GROK_HOME", &scratch)
            .env("GROK_AUTH_PATH", &auth)
            .env("GROK_DISABLE_AUTOUPDATER", "1")
            .env("GROK_SHARED_DAEMON", "0")
            .current_dir(&scratch)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        run_bounded(cmd, deadline.saturating_duration_since(std::time::Instant::now()), ANSWER_MAX)
    };
    let read = match run(&["models"]) {
        Ok(o) => grok_models_answer(&o.stdout),
        Err(e) => unknown(format!("`grok models` could not be run: {e}")),
    };
    let read = if read.0 == Login::NotLoggedIn {
        match run(&["whoami", "--format", "json"]) {
            Ok(o) => match serde_json::from_str::<Value>(o.stdout.trim()).ok().and_then(|v| v.get("isAuthenticated").and_then(Value::as_bool)) {
                Some(true) => (Login::LoggedIn, Some("account".into()), None),
                _ => read,
            },
            // Out of time: not known, so a launch is not refused for it.
            Err(e) => unknown(format!("`grok whoami` could not be run: {e}")),
        }
    } else {
        read
    };
    let _ = std::fs::remove_dir_all(&scratch);
    read
}

/// Reads the first lines of `grok models` (grok 2.0.25). Only the method is kept: `grok.com`, the key variable's name, or
/// `custom_model` for a model with a key of its own.
pub fn grok_models_answer(out: &str) -> LoginRead {
    for l in out.lines().map(str::trim) {
        if let Some(by) = l.strip_prefix("You are logged in with ") {
            return (Login::LoggedIn, sanitised_method(by.trim_end_matches('.')), None);
        }
        if let Some(var) = l.strip_prefix("You are using ") {
            return (Login::LoggedIn, sanitised_method(var.trim_end_matches('.')), None);
        }
        if l.starts_with("Model ") && l.ends_with("is using its own API key.") {
            return (Login::LoggedIn, Some("custom_model".into()), None);
        }
        if l.starts_with("You are not authenticated") {
            return (Login::NotLoggedIn, None, None);
        }
    }
    (Login::Unknown, None, Some("`grok models` gave an answer of an unknown shape".into()))
}

/// What decides where Antigravity CLI sends its credential and how it logs in, the credential of a company's gateway included (names from the
/// program file of agy 1.6.3); its `GEMINI_API_KEY` is already passed for Pi and OpenCode. `AGY_ADC_AUTH` is not here: such a login is refused
/// ([`crate::antigravity::check_system`]).
pub const ANTIGRAVITY_LOGIN_SETTINGS: &[&str] = &[
    "GOOGLE_GEMINI_BASE_URL",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
    "AGY_CA_CERT",
    "AGY_PROXY_STRICT_SSL",
    "AGY_LLM_GATEWAY_URL",
    "AGY_LLM_GATEWAY_API_KEY",
    "AGY_LLM_GATEWAY_HEADERS",
    "AGY_LLM_GATEWAY_CA_CERT",
    "AGY_LLM_GATEWAY_CLIENT_CERT",
    "AGY_LLM_GATEWAY_CLIENT_KEY",
    "AGY_LLM_GATEWAY_PROXY_URL",
    "AGY_LLM_GATEWAY_MODELS",
    "AGY_LLM_GATEWAY_EXTRA_MODELS",
    "AGY_LLM_GATEWAY_TIER_PRO",
    "AGY_LLM_GATEWAY_TIER_FLASH",
    "AGY_LLM_GATEWAY_TIER_FLASH_LITE",
    "AGY_LLM_GATEWAY_WIRE_PROTOCOL",
];

/// Antigravity CLI's own `login --status`, run with exactly the launch's environment.
fn antigravity_login(program: &Path, env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    let mut cmd = crate::launcher::command(program);
    cmd.args(["login", "--status"]).env_clear().envs(env).env("AGY_CLI_DISABLE_AUTO_UPDATE", "true");
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(h) = home.filter(|h| h.is_dir()) {
        cmd.current_dir(h);
    }
    match run_bounded(cmd, STATUS_WAIT, ANSWER_MAX) {
        Ok(o) => antigravity_status_answer(o.code, &o.stdout, &o.stderr),
        Err(e) => (Login::Unknown, None, Some(format!("`agy login --status` could not be run: {e}"))),
    }
}

/// Reads the answer of `agy login --status` (agy 1.6.3): exit code 0 and `Signed in via …` on standard output, or 1 and `Error: not signed in; …` on
/// standard error. The text is never kept: it names the address of a gateway and may name the account.
pub fn antigravity_status_answer(code: Option<i32>, stdout: &str, stderr: &str) -> LoginRead {
    let starts = |p: &str| stdout.lines().any(|l| l.trim().starts_with(p));
    match code {
        Some(0) => {
            let method = if starts("Signed in via Gemini API key") {
                "GEMINI_API_KEY"
            } else if starts("Signed in via Enterprise LLM Gateway") {
                "gateway"
            } else {
                "account"
            };
            (Login::LoggedIn, Some(method.into()), None)
        }
        Some(1) if stdout.contains("not signed in") || stderr.contains("not signed in") => (Login::NotLoggedIn, None, None),
        Some(c) => (Login::Unknown, None, Some(format!("`agy login --status` ended with code {c} and an answer of an unknown shape"))),
        None => (Login::Unknown, None, Some("`agy login --status` was ended by a signal".into())),
    }
}

/// The detail of an OpenCode that has no connection: it still runs on OpenCode's free models (spike job-oltp.1,
/// finding 6), so "not logged in" does not stop it at a login prompt the way it stops the other CLIs.
pub const OPENCODE_FREE_ONLY: &str = "free models only";

/// OpenCode's own `auth list --standalone --format json` (OpenCode 2.5.1: local, no model call, about 1.5 s; no
/// secret in the answer). `--standalone`, because without it the command talks to the user's shared background
/// service. Run with the launch's environment (`HOME`, `PATH`, `XDG_*` unchanged, so a version manager's shim finds
/// its install and the user's database is the one read) and a throwaway `TMPDIR`, removed afterwards: OpenCode's
/// default `/tmp/opencode` is shared by every account.
fn opencode_login(program: &Path, env: &BTreeMap<String, String>, home: Option<&Path>) -> LoginRead {
    // A provider variable is a login, as CODEX_TOKEN_VARS are for Codex (owner's decision, 2026-12-15).
    if let Some(l) = key_var_login(OPENCODE_KEY_VARS, env) {
        return l;
    }
    let unknown = |d: String| (Login::Unknown, None, Some(d));
    let parent = env.get("TMPDIR").filter(|t| Path::new(t).is_absolute()).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let tmp = match throwaway_dir(&parent) {
        Ok(t) => t,
        Err(e) => return unknown(format!("no temporary directory for `opencode auth list`: {e}")),
    };
    let mut cmd = crate::launcher::command(program);
    cmd.args(["auth", "list", "--standalone", "--format", "json"])
        .env_clear()
        .envs(env)
        .env("TMPDIR", &tmp)
        .env("OPENCODE_DISABLE_AUTOUPDATE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(h) = home.filter(|h| h.is_dir()) {
        cmd.current_dir(h);
    }
    let out = run_bounded(cmd, STATUS_WAIT, ANSWER_MAX);
    let _ = std::fs::remove_dir_all(&tmp);
    match out {
        Ok(o) => opencode_auth_answer(&o.stdout),
        Err(e) => unknown(format!("`opencode auth list` could not be run: {e}")),
    }
}

/// A new private directory under `parent` (mode 0700).
fn throwaway_dir(parent: &Path) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    for n in 0..100u32 {
        let d = parent.join(format!("partnerit-opencode-status-{}-{:08x}", std::process::id(), nanos.wrapping_add(n)));
        match crate::create_private(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "no free directory name"))
}

/// Reads OpenCode's `auth list --format json` answer: a list of integrations, each with its `connections`. Logged in
/// when any integration has a connection; `method` is the distinct connection `type`s (`credential`, `environment`,
/// …) joined by commas, never a label or an id (those name the account). No connection, or the text OpenCode prints in
/// its other format: [`Login::NotLoggedIn`] with [`OPENCODE_FREE_ONLY`]. Anything else: unknown.
pub fn opencode_auth_answer(out: &str) -> LoginRead {
    let out = out.trim();
    if out.contains("No authenticated integrations") {
        return (Login::NotLoggedIn, None, Some(OPENCODE_FREE_ONLY.into()));
    }
    let Some(list) = serde_json::from_str::<Value>(out).ok().and_then(|v| v.as_array().cloned()) else {
        return (Login::Unknown, None, Some("`opencode auth list --format json` gave no list of integrations".into()));
    };
    let mut types: Vec<String> = Vec::new();
    let mut any = false;
    for integration in &list {
        for c in integration.get("connections").and_then(Value::as_array).into_iter().flatten() {
            any = true;
            let t = c.get("type").and_then(Value::as_str).unwrap_or_default();
            if !t.is_empty() && t.len() <= 32 && t.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) && !types.iter().any(|x| x == t) {
                types.push(t.to_string());
            }
        }
    }
    if any {
        types.sort();
        (Login::LoggedIn, (!types.is_empty()).then(|| types.join(",")), None)
    } else {
        (Login::NotLoggedIn, None, Some(OPENCODE_FREE_ONLY.into()))
    }
}

/// Most of a status command's answer that is read.
const ANSWER_MAX: u64 = 64 * 1024;

/// What a bounded command wrote and how it ended.
pub(crate) struct Bounded {
    code: Option<i32>,
    pub(crate) stdout: String,
    /// Empty unless the command's standard error was piped.
    stderr: String,
}

/// Reads at most `max` bytes of `r` in a thread, so a long answer cannot block the child on a full pipe.
fn read_capped<R: Read + Send + 'static>(r: Option<R>, max: u64) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut out = String::new();
        if let Some(mut o) = r {
            let _ = o.by_ref().take(max).read_to_string(&mut out);
        }
        out
    })
}

/// Runs `cmd` (its standard output and, when piped, standard error captured) and returns at most `max` bytes of each and
/// the exit code, waiting at most `wait`.
pub(crate) fn run_bounded(mut cmd: Command, wait: Duration, max: u64) -> std::io::Result<Bounded> {
    // "Text file busy": a program written a moment ago can still be open for writing in a process another thread is
    // just forking (seen with the fake CLIs of this crate's parallel tests); the moment passes, so try again briefly.
    let mut attempt = 0;
    let mut child = loop {
        match cmd.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 5 => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            r => break r?,
        }
    };
    // Windows (job-213): npm's launcher makes Node.js the child, which starts the CLI's own program; the job ends both,
    // also a program the CLI left behind, before the output is collected.
    #[cfg(windows)]
    let job = crate::win::KillOnDrop::contain(&child).ok();
    let stdout = read_capped(child.stdout.take(), max);
    let stderr = read_capped(child.stderr.take(), max);
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if started.elapsed() >= wait {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no answer in {} s", wait.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    #[cfg(windows)]
    drop(job);
    Ok(Bounded { code: status.code(), stdout: stdout.join().unwrap_or_default(), stderr: stderr.join().unwrap_or_default() })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[cfg(unix)]
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// job-213: the Windows install places, each under the account's folder it belongs to.
    #[test]
    fn the_windows_install_places_follow_the_accounts_folders() {
        let home = Path::new("/u");
        let p = windows_places(home, Some(PathBuf::from("/roaming")), None, None);
        assert_eq!(p[0], Path::new("/roaming/npm"), "npm's global launchers first");
        assert!(p.contains(&home.join(".local").join("bin")), "Claude Code's native installer");
        assert!(p.contains(&home.join("AppData").join("Local").join("Programs").join("OpenAI").join("Codex").join("bin")), "Codex's installer");
        assert!(p.contains(&home.join(".pi").join("agent").join("bin")), "Pi's installer");
        assert!(p.contains(&home.join("AppData").join("Local").join("agy").join("bin")), "Antigravity CLI's installer");
        assert!(p.contains(&PathBuf::from(r"C:\ProgramData").join("chocolatey").join("bin")));
        // HOME first; on Windows USERPROFILE when HOME is not set.
        let mut env = BTreeMap::new();
        env.insert("USERPROFILE".to_string(), "/profile".to_string());
        assert_eq!(home_of(&env), cfg!(windows).then(|| PathBuf::from("/profile")));
        env.insert("HOME".to_string(), "/home/x".to_string());
        assert_eq!(home_of(&env), Some(PathBuf::from("/home/x")));
    }

    #[cfg(unix)]
    fn env_of(home: &Path, bin: &Path) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert("HOME".to_string(), home.display().to_string());
        env.insert("PATH".to_string(), bin.display().to_string());
        env
    }

    /// A fake `claude` that answers `auth status --json` like Claude Code 2.1.341 does, from a file in its home
    /// directory: logged in when `$HOME/logged-in` exists.
    #[cfg(unix)]
    fn fake_claude(bin: &Path) {
        script(
            bin,
            "claude",
            r#"[ "$1 $2 $3" = "auth status --json" ] || exit 9
if [ -e "$HOME/logged-in" ]; then
  echo '{"loggedIn": true, "authMethod": "claude.ai", "email": "someone@example.invalid", "orgName": "Example"}'
else
  echo '{"loggedIn": false, "authMethod": "none"}'; exit 1
fi"#,
        );
    }

    #[test]
    #[cfg(unix)]
    fn claude_code_installed_and_logged_in_installed_and_not_logged_in_and_not_installed() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        fake_claude(&bin);
        let env = env_of(&home, &bin);

        let s = cli_state(CliKind::Claude, &env);
        assert_eq!(s.program, Some(bin.join("claude")));
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::NotLoggedIn), None));

        std::fs::write(home.join("logged-in"), "").unwrap();
        let s = cli_state(CliKind::Claude, &env);
        assert_eq!((s.login, s.method.as_deref(), s.detail.as_deref()), (Some(Login::LoggedIn), Some("claude.ai"), None));
        // The account's details in the same answer are not kept.
        assert!(!format!("{s:?}").contains("example.invalid"));

        std::fs::remove_file(bin.join("claude")).unwrap();
        let s = cli_state(CliKind::Claude, &env);
        assert_eq!((s.installed(), s.login, s.outside_path.clone()), (false, None, None));
    }

    #[test]
    #[cfg(unix)]
    fn a_claude_status_that_cannot_be_read_is_unknown() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        script(&bin, "claude", "echo 'error: unknown command auth'; exit 2");
        let s = cli_state(CliKind::Claude, &env_of(t.path(), &bin));
        assert_eq!(s.login, Some(Login::Unknown));
        assert!(s.detail.unwrap().contains("loggedIn"));
        assert_eq!(claude_status_answer("{\"loggedIn\": true, \"authMethod\": \"none\"}").1, None);
    }

    #[test]
    #[cfg(unix)]
    fn copilot_cli_installed_and_logged_in_installed_and_not_logged_in_and_not_installed() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        script(&bin, "copilot", "exit 0");
        let mut env = env_of(&home, &bin);

        // No configuration at all: not logged in.
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.program.clone(), s.login), (Some(bin.join("copilot")), Some(Login::NotLoggedIn)));

        // A configuration of a CLI that never logged in (comments as Copilot writes them).
        std::fs::create_dir_all(home.join(".copilot")).unwrap();
        std::fs::write(home.join(".copilot/config.json"), "// managed automatically\n{\"firstLaunchAt\": \"x\", \"loggedInUsers\": []}\n").unwrap();
        assert_eq!(cli_state(CliKind::Copilot, &env).login, Some(Login::NotLoggedIn));

        // A stored login names the account (host and login); its token is in the credential store.
        std::fs::write(
            home.join(".copilot/config.json"),
            "// managed automatically\n{\"loggedInUsers\": [{\"host\": \"https://github.com\", \"login\": \"fake-user\"}]}\n",
        )
        .unwrap();
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("stored_login")));

        // A provider of the user's own needs no GitHub login (an air-gapped computer with a local model).
        std::fs::write(home.join(".copilot/config.json"), "{}").unwrap();
        assert_eq!(cli_state(CliKind::Copilot, &env).login, Some(Login::NotLoggedIn));
        std::fs::write(home.join(".copilot/providers.json"), "{}").unwrap();
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("custom_model")));
        std::fs::remove_file(home.join(".copilot/providers.json")).unwrap();
        env.insert("COPILOT_PROVIDER_BASE_URL".into(), "http://127.0.0.1:11434/v1".into());
        assert_eq!(cli_state(CliKind::Copilot, &env).method.as_deref(), Some("custom_model"));
        env.remove("COPILOT_PROVIDER_BASE_URL");
        env.insert("COPILOT_OFFLINE".into(), "true".into());
        assert_eq!(cli_state(CliKind::Copilot, &env).method.as_deref(), Some("custom_model"));
        env.remove("COPILOT_OFFLINE");

        // `COPILOT_HOME` moves the configuration.
        env.insert("COPILOT_HOME".into(), t.path().join("elsewhere").display().to_string());
        assert_eq!(cli_state(CliKind::Copilot, &env).login, Some(Login::NotLoggedIn));
        // A token variable logs in; only its name is reported.
        env.insert("GH_TOKEN".into(), "fake-token-not-real".into());
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("GH_TOKEN")));
        assert!(!format!("{s:?}").contains("fake-token-not-real"));

        std::fs::remove_file(bin.join("copilot")).unwrap();
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.installed(), s.login), (false, None));
    }

    #[test]
    #[cfg(unix)]
    fn a_cli_outside_the_search_path_is_not_installed_but_its_place_is_named() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        let nvm = home.join(".nvm/versions/node/v22.1.0/bin");
        script(&nvm, "copilot", "exit 0");
        let native = home.join(".local/share/claude/versions");
        script(&native, "2.1.341", "exit 0");
        let env = env_of(home, &home.join(".local/bin"));
        let s = cli_state(CliKind::Copilot, &env);
        assert_eq!((s.installed(), s.outside_path), (false, Some(nvm.join("copilot"))));
        let s = cli_state(CliKind::Claude, &env);
        assert_eq!((s.installed(), s.outside_path), (false, Some(native.join("2.1.341"))));
    }

    /// A fake `opencode` that answers `auth list --standalone --format json` like OpenCode 2.5.1, from a file in its
    /// home directory (`$HOME/answer`), and records the `TMPDIR` it got. Shell builtins only: the test's `PATH` has
    /// nothing else.
    #[cfg(unix)]
    fn fake_opencode(bin: &Path) {
        script(
            bin,
            "opencode",
            r#"[ "$*" = "auth list --standalone --format json" ] || exit 9
[ "$OPENCODE_DISABLE_AUTOUPDATE" = 1 ] || exit 8
echo "$TMPDIR" > "$HOME/tmpdir-seen"
[ -d "$TMPDIR" ] || exit 7
while IFS= read -r l || [ -n "$l" ]; do printf '%s\n' "$l"; done < "$HOME/answer""#,
        );
    }

    #[test]
    #[cfg(unix)]
    fn opencode_connections_none_and_garbage() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        fake_opencode(&bin);
        let mut env = env_of(&home, &bin);
        env.insert("TMPDIR".into(), t.path().display().to_string());

        // No connection (2.5.1 prints an empty list): not logged in, but it runs on the free models.
        std::fs::write(home.join("answer"), "[]\n").unwrap();
        let s = cli_state(CliKind::OpenCode, &env);
        assert_eq!(s.program, Some(bin.join("opencode")));
        assert_eq!((s.login, s.method.as_deref(), s.detail.as_deref()), (Some(Login::NotLoggedIn), None, Some(OPENCODE_FREE_ONLY)));
        // The throwaway TMPDIR was a new directory under the given one, and is gone again.
        let seen = PathBuf::from(std::fs::read_to_string(home.join("tmpdir-seen")).unwrap().trim());
        assert!(seen.starts_with(t.path()) && seen != t.path() && !seen.exists(), "{seen:?}");

        // A stored key and an environment provider: only the connection types are kept.
        std::fs::write(
            home.join("answer"),
            r#"[{"id":"anthropic","name":"Anthropic","connections":[{"type":"credential","id":"cred_fake1","label":"fake-label","method":"key"}]},
                {"id":"openai","name":"OpenAI","connections":[{"type":"environment","id":"env_fake2","label":"OPENAI_API_KEY"},{"type":"credential","id":"cred_fake3","label":"x"}]},
                {"id":"none","name":"None","connections":[]}]"#,
        )
        .unwrap();
        let s = cli_state(CliKind::OpenCode, &env);
        assert_eq!((s.login, s.method.as_deref(), s.detail.as_deref()), (Some(Login::LoggedIn), Some("credential,environment"), None));
        let shown = format!("{s:?}");
        assert!(!shown.contains("fake-label") && !shown.contains("cred_fake1") && !shown.contains("OPENAI_API_KEY"), "{shown}");

        // Garbage, and the other output format's text.
        std::fs::write(home.join("answer"), "error: something odd\n").unwrap();
        assert_eq!(cli_state(CliKind::OpenCode, &env).login, Some(Login::Unknown));
        std::fs::write(home.join("answer"), "{\"connections\": []}").unwrap();
        assert_eq!(cli_state(CliKind::OpenCode, &env).login, Some(Login::Unknown));
        assert_eq!(opencode_auth_answer("No authenticated integrations\n").0, Login::NotLoggedIn);

        // Not on the search path, but in the curl installer's place.
        std::fs::remove_file(bin.join("opencode")).unwrap();
        script(&home.join(".opencode/bin"), "opencode", "exit 0");
        let s = cli_state(CliKind::OpenCode, &env);
        assert_eq!((s.installed(), s.login, s.outside_path), (false, None, Some(home.join(".opencode/bin/opencode"))));
    }

    /// A fake `pi` that answers as Pi 1.8.0 does: `auth check` reports `ready` (api_key) when `FAKE_PI_KEY` is set in
    /// its environment and writes its arguments to `$HOME/pi-args`; `--list-models` lists one provider row when the
    /// agent directory it is given holds an `auth.json` link, and creates `auth.json` there when it holds nothing (as
    /// the real one does).
    #[cfg(unix)]
    fn fake_pi(bin: &Path) {
        script(
            bin,
            "pi",
            r#"echo "$*" >> "$HOME/pi-args"
if [ "$1 $2" = "auth check" ]; then
  if [ -n "$FAKE_PI_KEY" ]; then echo '{"status":"ready","provider":"anthropic","authType":"api_key"}'
  else echo '{"status":"not_ready","provider":"anthropic","reason":"credentials_not_configured"}'; exit 1; fi
elif [ "$1" = "--list-models" ]; then
  [ "$PI_OFFLINE" = 1 ] || exit 8
  [ "$2" = "--agent-dir" ] || exit 7
  echo "$2 $3" >> "$HOME/pi-dir-seen"
  echo "provider   model   context"
  if [ -L "$3/auth.json" ]; then echo "anthropic  claude-fake  200K"; echo "anthropic  claude-fake-2  200K"; fi
  [ -e "$3/auth.json" ] || echo '{}' > "$3/auth.json"
else exit 9; fi"#,
        );
    }

    /// The fake user agent directory's entries, to see that nothing was created in it.
    #[cfg(unix)]
    fn names_in(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).map(|r| r.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
        v.sort();
        v
    }

    /// Grok Build (job-zbln): asked in a scratch home with the user's `config.toml` and the path of their login, then the
    /// scratch home is gone and the user's own has nothing new. The answers are those of grok 2.0.25.
    #[test]
    #[cfg(unix)]
    fn grok_is_asked_without_touching_the_users_home() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        script(
            &bin,
            "grok",
            r#"echo "$GROK_HOME" > "$HOME/seen"; [ "$GROK_HOME" != "$HOME/.grok" ] && [ "$GROK_DISABLE_AUTOUPDATER" = 1 ] || exit 9
case "$1" in
models) if [ -e "$GROK_AUTH_PATH" ]; then echo "You are logged in with grok.com."
  elif [ -e "$GROK_HOME/config.toml" ] && read -r _ && read -r l && [ "${l#api_key}" != "$l" ]; then echo "Model 'standin' is using its own API key."
  else echo "You are not authenticated."; fi < "$( [ -e "$GROK_HOME/config.toml" ] && echo "$GROK_HOME/config.toml" || echo /dev/null)";;
whoami) [ -e "$HOME/cursor-account" ] && echo '{"status":"ok","isAuthenticated":true,"email":"fake@example.org"}' || echo '{"isAuthenticated":false}';;
esac"#,
        );
        let user = home.join(".grok");
        std::fs::create_dir_all(&user).unwrap();
        let mut env = env_of(&home, &bin);
        let read = |env: &BTreeMap<String, String>| {
            let s = cli_state(CliKind::Grok, env);
            assert!(!format!("{s:?}").contains("fake"), "{s:?}");
            (s.login.unwrap(), s.method)
        };
        assert_eq!(read(&env), (Login::NotLoggedIn, None));
        std::fs::write(home.join("cursor-account"), "").unwrap();
        assert_eq!(read(&env), (Login::LoggedIn, Some("account".into())));
        std::fs::remove_file(home.join("cursor-account")).unwrap();
        std::fs::write(user.join("config.toml"), "[model.standin]\napi_key = \"fake-key-not-real\"\n").unwrap();
        assert_eq!(read(&env), (Login::LoggedIn, Some("custom_model".into())));
        std::fs::write(user.join("auth.json"), "{}").unwrap();
        assert_eq!(read(&env), (Login::LoggedIn, Some("grok.com".into())));
        assert_eq!(names_in(&user), ["auth.json", "config.toml"]);
        assert!(!Path::new(std::fs::read_to_string(home.join("seen")).unwrap().trim()).exists(), "the scratch home is removed");
        // The login file the person named is asked about, not the one in their Grok home.
        std::fs::write(user.join("config.toml"), "").unwrap();
        env.insert("GROK_AUTH_PATH".into(), home.join("no-such-login.json").to_string_lossy().into_owned());
        assert_eq!(read(&env), (Login::NotLoggedIn, None));
        env.insert("CURSOR_API_KEY".into(), "fake-key-not-real".into());
        assert_eq!(read(&env), (Login::LoggedIn, Some("CURSOR_API_KEY".into())));
        assert_eq!(grok_models_answer("You are using XAI_API_KEY.\n\nmodels").1.as_deref(), Some("XAI_API_KEY"));
        assert_eq!(grok_models_answer("Not a known answer").0, Login::Unknown);
    }

    /// The second command gets what the first left of the time, and a login that could not be asked about is unknown.
    #[test]
    #[cfg(unix)]
    fn both_grok_commands_share_one_deadline() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        script(&bin, "grok", r#"if [ "$1" = models ]; then /bin/sleep 3; echo "You are not authenticated."; else exec /bin/sleep 30; fi"#);
        let started = Instant::now();
        let s = cli_state(CliKind::Grok, &env_of(t.path(), &bin));
        assert_eq!(s.login, Some(Login::Unknown), "{s:?}");
        assert!(started.elapsed() < STATUS_WAIT + Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[test]
    #[cfg(unix)]
    fn scratch_directories_of_ended_processes_are_removed() {
        let mut ended = Command::new("/bin/sh").args(["-c", "exit 0"]).spawn().unwrap();
        let old = ended.id();
        ended.wait().unwrap();
        let t = tempfile::tempdir().unwrap();
        let elsewhere = t.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("keep"), "").unwrap();
        let stale = t.path().join(format!("partnerit-cli-state-{old}-1a2b3c-0"));
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join("config.toml"), "api_key = \"fake-key-not-real\"").unwrap();
        std::os::unix::fs::symlink(&elsewhere, stale.join("link")).unwrap();
        let running = format!("partnerit-cli-state-{}-1a2b3c-0", std::process::id());
        std::fs::create_dir(t.path().join(&running)).unwrap();
        for other in [format!("partnerit-cli-state-{old}"), format!("partnerit-cli-state-{old}-xyz-0"), format!("other-{old}-1a-0")] {
            std::fs::create_dir(t.path().join(other)).unwrap();
        }
        std::os::unix::fs::symlink(&elsewhere, t.path().join(format!("partnerit-cli-state-{old}-1a2b3c-1"))).unwrap();
        assert_eq!(remove_stale_scratch_dirs(t.path()), [stale]);
        assert_eq!(names_in(t.path()).len(), 6);
        assert!(elsewhere.join("keep").exists());
        // The name a running process gives is the one that is recognised.
        let mine = scratch_dir().unwrap();
        assert_eq!(scratch_dir_pid(mine.file_name().unwrap().to_str().unwrap()), Some(std::process::id()));
        std::fs::remove_dir(mine).unwrap();
    }

    /// Only the older Cursor CLI is installed: said with the missing program.
    #[test]
    #[cfg(unix)]
    fn the_older_cursor_cli_alone_is_named() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        script(&bin, "cursor-agent", "exit 0");
        let s = cli_state(CliKind::Grok, &env_of(&home, &bin));
        assert_eq!((s.program, s.detail.as_deref()), (None, Some(CURSOR_AGENT_ONLY)));
        assert_eq!(cli_state(CliKind::Pi, &env_of(&home, &bin)).detail, None);
    }

    #[test]
    #[cfg(unix)]
    fn pi_with_a_default_provider_is_asked_with_auth_check_in_the_launch_environment() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        fake_pi(&bin);
        let agent = home.join(".pi/agent");
        std::fs::create_dir_all(&agent).unwrap();
        std::fs::write(agent.join("settings.json"), "{\"defaultProvider\": \"anthropic\", \"theme\": \"dark\"}").unwrap();
        std::fs::write(agent.join("auth.json"), "{\"anthropic\": {\"key\": \"fake-key-not-real\"}}").unwrap();
        let mut env = env_of(&home, &bin);
        let before = names_in(&agent);

        let s = cli_state(CliKind::Pi, &env);
        assert_eq!((s.program.clone(), s.login, s.method.as_deref()), (Some(bin.join("pi")), Some(Login::NotLoggedIn), None));
        let args = std::fs::read_to_string(home.join("pi-args")).unwrap();
        assert_eq!(args.trim(), "auth check --provider anthropic --json --no-refresh");

        // The variable is in the launch environment, so the check sees it; only the auth type is kept.
        env.insert("FAKE_PI_KEY".into(), "fake-key-not-real".into());
        let s = cli_state(CliKind::Pi, &env);
        assert_eq!((s.login, s.method.as_deref(), s.detail.as_deref()), (Some(Login::LoggedIn), Some("api_key"), None));
        let debug = format!("{s:?}");
        assert!(!debug.contains("fake-key-not-real"), "{debug}");

        // Nothing was created in, or removed from, the user's agent directory, and its files were not changed.
        assert_eq!(names_in(&agent), before);
        assert_eq!(std::fs::read_to_string(agent.join("auth.json")).unwrap(), "{\"anthropic\": {\"key\": \"fake-key-not-real\"}}");
    }

    #[test]
    #[cfg(unix)]
    fn opencode_behind_mise_shims_is_named_outside_the_search_path() {
        let t = tempfile::tempdir().unwrap();
        let shims = t.path().join(".local/share/mise/shims");
        script(&shims, "opencode", "exit 0");
        assert_eq!(find_outside_path(CliKind::OpenCode, t.path()), Some(shims.join("opencode")));
    }

    #[test]
    #[cfg(unix)]
    fn pi_without_a_default_provider_lists_models_in_a_scratch_directory_with_links() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        fake_pi(&bin);
        let agent = t.path().join("elsewhere");
        std::fs::create_dir_all(&agent).unwrap();
        let mut env = env_of(&home, &bin);
        // `PI_CODING_AGENT_DIR` moves the user's directory.
        env.insert("PI_CODING_AGENT_DIR".into(), agent.display().to_string());

        // An empty directory: no rows, not logged in; the user's directory stays empty (the fake creates
        // `auth.json` where it is run, which is the scratch directory).
        let s = cli_state(CliKind::Pi, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::NotLoggedIn), None), "{s:?}");
        assert_eq!(names_in(&agent), Vec::<String>::new());

        // Settings without a default provider, and an `auth.json`: rows, the first provider is the method.
        std::fs::write(agent.join("settings.json"), "{\"theme\": \"dark\"}").unwrap();
        std::fs::write(agent.join("auth.json"), "{\"anthropic\": {\"key\": \"fake-key-not-real\"}}").unwrap();
        let before = names_in(&agent);
        let s = cli_state(CliKind::Pi, &env);
        assert_eq!((s.login, s.method.as_deref(), s.detail.as_deref()), (Some(Login::LoggedIn), Some("anthropic"), None), "{s:?}");
        assert!(!format!("{s:?}").contains("fake-key-not-real"));
        assert_eq!(names_in(&agent), before);
        assert_eq!(std::fs::read_to_string(agent.join("auth.json")).unwrap(), "{\"anthropic\": {\"key\": \"fake-key-not-real\"}}");

        // The scratch directory was a new directory, and it is gone.
        let seen = std::fs::read_to_string(home.join("pi-dir-seen")).unwrap();
        let scratch = Path::new(seen.lines().last().unwrap().strip_prefix("--agent-dir ").unwrap());
        assert!(!scratch.exists(), "{scratch:?}");
        assert!(!scratch.starts_with(&agent));
    }

    #[test]
    #[cfg(unix)]
    fn pi_login_that_cannot_be_read_is_unknown() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        script(&bin, "pi", "echo 'not json'; exit 2");
        let env = env_of(&home, &bin);
        std::fs::create_dir_all(home.join(".pi/agent")).unwrap();
        // A default provider that would pass as an option is refused before anything runs.
        std::fs::write(home.join(".pi/agent/settings.json"), "{\"defaultProvider\": \"--credentials\"}").unwrap();
        let s = cli_state(CliKind::Pi, &env);
        assert_eq!(s.login, Some(Login::Unknown));
        assert!(s.detail.unwrap().contains("plain provider name"));
        // An answer of another shape.
        std::fs::write(home.join(".pi/agent/settings.json"), "{\"defaultProvider\": \"anthropic\"}").unwrap();
        let s = cli_state(CliKind::Pi, &env);
        assert_eq!(s.login, Some(Login::Unknown));
        assert!(s.detail.unwrap().contains("status"));
        // Settings that are not JSON.
        std::fs::write(home.join(".pi/agent/settings.json"), "nonsense").unwrap();
        assert_eq!(cli_state(CliKind::Pi, &env).login, Some(Login::Unknown));
        assert_eq!(login_command(CliKind::Pi), "pi auth login");
    }

    #[test]
    fn the_answers_of_pi_are_read_for_their_status_and_first_provider_only() {
        let (l, m, _) = pi_check_answer(r#"{"status":"ready","provider":"anthropic","authType":"oauth"}"#);
        assert_eq!((l, m.as_deref()), (Login::LoggedIn, Some("oauth")));
        let (l, m, _) = pi_check_answer(r#"{"status":"ready","provider":"anthropic","authType":"bad value!"}"#);
        assert_eq!((l, m), (Login::LoggedIn, None));
        assert_eq!(pi_check_answer(r#"{"status":"not_ready","reason":"x"}"#).0, Login::NotLoggedIn);
        assert_eq!(pi_check_answer("Error: nope").0, Login::Unknown);
        let (l, m, _) = pi_models_answer("provider  model  context\nopenai  gpt-x  1M\nanthropic  c  1M\n");
        assert_eq!((l, m.as_deref()), (Login::LoggedIn, Some("openai")));
        assert_eq!(pi_models_answer("provider  model  context\n").0, Login::NotLoggedIn);
        assert_eq!(pi_models_answer("").0, Login::NotLoggedIn);
        // Pi 1.8 and 1.10 without a provider: the notice and its documentation paths are not model rows.
        let none = "No models available. Use /login to log into a provider via OAuth or API key. See:\n  C:\\Users\\u\\.pi\\docs\\providers.md\n  /usr/lib/pi-coding-agent/docs/models.md\n";
        assert_eq!(pi_models_answer(none), (Login::NotLoggedIn, None, None));
    }

    #[test]
    fn the_copilot_configuration_is_read_only_for_a_named_account() {
        assert_eq!(copilot_config_has_login(b"{\"lastLoggedInUser\": {\"host\": \"h\", \"login\": \"l\"}}"), Some(true));
        assert_eq!(copilot_config_has_login(b"{\"lastLoggedInUser\": {}}"), Some(false));
        assert_eq!(copilot_config_has_login(b"[1]"), None);
        assert_eq!(copilot_config_has_login(b"not json"), None);
    }

    /// The installed Claude Code itself, with an empty fake home: not logged in, and logged in by a fake key (its
    /// status command does not check the key). Skipped where Claude Code is not installed.
    #[test]
    #[cfg(unix)]
    fn the_installed_claude_code_reports_a_fake_home_as_logged_out() {
        let Some(program) = find_program("claude", std::env::var_os("PATH").as_deref()) else { return };
        let t = tempfile::tempdir().unwrap();
        let mut env = env_of(t.path(), program.parent().unwrap());
        // The installed CLI may be a wrapper that runs other programs from the same search path.
        env.insert("PATH".into(), std::env::var("PATH").unwrap_or_default());
        let s = cli_state(CliKind::Claude, &env);
        if s.login == Some(Login::Unknown) {
            // A version without `auth status`.
            return;
        }
        assert_eq!(s.login, Some(Login::NotLoggedIn), "{s:?}");
        env.insert("ANTHROPIC_API_KEY".into(), "fake-key-not-real".into());
        let s = cli_state(CliKind::Claude, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("api_key")), "{s:?}");
    }

    /// A fake `codex` that answers `login status` like Codex 0.177.4 does, by the content of `$HOME/mode`.
    #[cfg(unix)]
    fn fake_codex(bin: &Path) {
        script(
            bin,
            "codex",
            r#"[ "$1 $2" = "login status" ] || exit 9
read -r mode < "$HOME/mode"
case "$mode" in
  chatgpt) echo 'Logged in using ChatGPT';;
  key) echo 'API key configured - sk-fake-***-0000';;
  token) echo 'Using an access token';;
  odd) echo 'Something new';;
  out) echo 'Not logged in'; exit 1;;
  err) echo 'Not logged in' >&2; exit 1;;
  warn) echo 'WARNING: proceeding, even though we could not create PATH aliases' >&2; echo 'Not logged in'; exit 1;;
  broken) echo 'Error loading configuration: CODEX_HOME points to x'; exit 1;;
esac"#,
        );
    }

    #[cfg(unix)]
    fn codex_state(mode: &str) -> CliState {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        fake_codex(&bin);
        std::fs::write(home.join("mode"), mode).unwrap();
        cli_state(CliKind::Codex, &env_of(&home, &bin))
    }

    #[test]
    #[cfg(unix)]
    fn codex_login_status_answers_are_mapped_and_the_line_is_never_kept() {
        let s = codex_state("chatgpt");
        assert_eq!((s.login, s.method.as_deref(), s.detail.as_deref()), (Some(Login::LoggedIn), Some("chatgpt"), None));
        let s = codex_state("key");
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("api_key")));
        // No part of the masked key line is kept.
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("sk-fake") && !dbg.contains("0000") && !dbg.contains("configured"), "{dbg}");
        let s = codex_state("token");
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("access_token")));
        let s = codex_state("odd");
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("other")));
        for mode in ["out", "err", "warn"] {
            let s = codex_state(mode);
            assert_eq!((s.login, s.method.as_deref(), s.detail.as_deref()), (Some(Login::NotLoggedIn), None, None), "{mode}");
        }
        let s = codex_state("broken");
        assert_eq!(s.login, Some(Login::Unknown));
        assert!(!s.detail.unwrap().contains("CODEX_HOME"));
    }

    #[test]
    fn codex_needs_no_login_with_a_provider_of_the_user_s_own() {
        for yes in [
            "model_provider = \"ollama\"",
            "model_provider = \"lmstudio\"",
            "model_provider = \"own\"\n[model_providers.own]\nbase_url = \"http://127.0.0.1:8080/v1\"",
            "model_provider = \"own\"\n[model_providers.own]\nbase_url = \"http://127.0.0.1:8080/v1\"\nrequires_openai_auth = false",
        ] {
            assert!(codex_provider_needs_no_login(yes), "{yes}");
        }
        for no in [
            "",
            "model = \"gpt-5.4\"",
            "model_provider = \"openai\"",
            "model_provider = \"own\"",
            "[model_providers.own]\nbase_url = \"http://127.0.0.1:8080/v1\"",
            "model_provider = \"own\"\n[model_providers.own]\nbase_url = \"http://127.0.0.1:8080/v1\"\nrequires_openai_auth = true",
            "model_provider = ",
        ] {
            assert!(!codex_provider_needs_no_login(no), "{no}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn codex_state_uses_the_user_s_own_provider() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        script(&bin, "codex", "echo 'Not logged in'; exit 1");
        let env = env_of(t.path(), &bin);
        assert_eq!(cli_state(CliKind::Codex, &env).login, Some(Login::NotLoggedIn));
        std::fs::create_dir_all(t.path().join(".codex")).unwrap();
        std::fs::write(t.path().join(".codex/config.toml"), "model_provider = \"ollama\"\n").unwrap();
        let s = cli_state(CliKind::Codex, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("custom_model")));
    }

    #[test]
    #[cfg(unix)]
    fn codex_token_variables_log_in_without_running_the_cli_and_only_the_name_is_kept() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        // Not logged in if it were asked.
        script(&bin, "codex", "echo 'Not logged in'; exit 1");
        let mut env = env_of(t.path(), &bin);
        assert_eq!(cli_state(CliKind::Codex, &env).login, Some(Login::NotLoggedIn));
        env.insert("CODEX_API_KEY".into(), "  ".into());
        assert_eq!(cli_state(CliKind::Codex, &env).login, Some(Login::NotLoggedIn));
        env.insert("CODEX_API_KEY".into(), "fake-key-not-real".into());
        let s = cli_state(CliKind::Codex, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("CODEX_API_KEY")));
        assert!(!format!("{s:?}").contains("fake-key-not-real"));
        env.remove("CODEX_API_KEY");
        env.insert("CODEX_ACCESS_TOKEN".into(), "fake-token-not-real".into());
        let s = cli_state(CliKind::Codex, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("CODEX_ACCESS_TOKEN")));
    }

    #[test]
    #[cfg(unix)]
    fn pi_and_opencode_provider_variables_log_in_without_running_the_cli_and_only_the_name_is_kept() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        // Neither CLI is logged in if it is asked.
        script(&bin, "pi", "exit 1");
        script(&bin, "opencode", "echo 'No authenticated integrations'");
        let mut env = env_of(t.path(), &bin);
        assert_ne!(cli_state(CliKind::Pi, &env).login, Some(Login::LoggedIn));
        assert_eq!(cli_state(CliKind::OpenCode, &env).login, Some(Login::NotLoggedIn));
        env.insert("OPENROUTER_API_KEY".into(), " ".into());
        assert_ne!(cli_state(CliKind::Pi, &env).login, Some(Login::LoggedIn), "a blank variable is no login");
        assert_eq!(cli_state(CliKind::OpenCode, &env).login, Some(Login::NotLoggedIn));
        env.insert("OPENROUTER_API_KEY".into(), "fake-key-not-real".into());
        for cli in [CliKind::Pi, CliKind::OpenCode] {
            let s = cli_state(cli, &env);
            assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("OPENROUTER_API_KEY")), "{cli:?}");
            assert!(!format!("{s:?}").contains("fake-key-not-real"));
        }
        // Each CLI counts only its own providers' variables.
        env.remove("OPENROUTER_API_KEY");
        env.insert("COHERE_API_KEY".into(), "fake-key-not-real".into());
        assert_ne!(cli_state(CliKind::Pi, &env).login, Some(Login::LoggedIn), "Pi has no Cohere provider");
        assert_eq!(cli_state(CliKind::OpenCode, &env).method.as_deref(), Some("COHERE_API_KEY"));
        env.insert("HF_TOKEN".into(), "fake-token-not-real".into());
        assert_eq!(cli_state(CliKind::Pi, &env).method.as_deref(), Some("HF_TOKEN"));
        // A provider setting is not a credential.
        env.remove("COHERE_API_KEY");
        env.remove("HF_TOKEN");
        env.insert("AWS_REGION".into(), "eu-central-1".into());
        assert_eq!(cli_state(CliKind::OpenCode, &env).login, Some(Login::NotLoggedIn));
    }

    /// job-d4c0: the answers of agy 1.6.3, and what nobody may see of them.
    #[test]
    fn the_answers_of_agy_login_status() {
        let read = |c, out: &str, err: &str| antigravity_status_answer(c, out, err);
        let ok = |m: &str| (Login::LoggedIn, Some(m.to_string()), None);
        assert_eq!(read(Some(0), "Signed in via Gemini API key (GEMINI_API_KEY).\n", ""), ok("GEMINI_API_KEY"));
        assert_eq!(read(Some(0), "Signed in via Enterprise LLM Gateway (https://gateway.example.test).\n", ""), ok("gateway"));
        assert_eq!(read(Some(0), "Signed in as fake.person@example.test\n", ""), ok("account"));
        assert_eq!(read(Some(1), "", "Error: not signed in; run 'agy login' to sign in\n"), (Login::NotLoggedIn, None, None));
        for (c, err) in [(Some(1), "Error: could not verify saved credentials of fake.person@example.test"), (Some(2), "not signed in"), (None, "")] {
            let (login, method, detail) = read(c, "", err);
            assert_eq!((login, method), (Login::Unknown, None), "{err}");
            assert!(!detail.unwrap().contains("fake.person"));
        }
    }

    /// It is asked with the launch's environment, a key alone is no login, and one that does not answer is unknown.
    #[test]
    #[cfg(unix)]
    fn agy_is_asked_about_its_login() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        script(&bin, "agy", r#"[ "$*" = "login --status" ] && [ "$AGY_CLI_DISABLE_AUTO_UPDATE" = true ] || exit 9
if [ -n "$AGY_LLM_GATEWAY_URL" ]; then echo "Signed in via Enterprise LLM Gateway ($AGY_LLM_GATEWAY_URL)."; else echo "Error: not signed in; run 'agy login' to sign in" >&2; exit 1; fi"#);
        let mut env = env_of(t.path(), &bin);
        env.insert("GEMINI_API_KEY".into(), "fake-key-not-real".into());
        let s = cli_state(CliKind::Antigravity, &env);
        assert_eq!((s.login, s.login_command()), (Some(Login::NotLoggedIn), "agy login"));
        env.insert("AGY_LLM_GATEWAY_URL".into(), "https://gateway.example.test".into());
        let s = cli_state(CliKind::Antigravity, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::LoggedIn), Some("gateway")));
        assert!(!format!("{s:?}").contains("example.test"));
    }

    #[test]
    fn the_provider_variables_are_passed_once_each_and_name_no_other_cli() {
        let all: Vec<&str> = provider_env().collect();
        let unique: std::collections::BTreeSet<&str> = all.iter().copied().collect();
        assert_eq!(all.len(), unique.len());
        for k in PI_KEY_VARS.iter().chain(OPENCODE_KEY_VARS).chain(GROK_KEY_VARS).chain(GROK_LOGIN_SETTINGS).chain(ANTIGRAVITY_LOGIN_SETTINGS).chain(PROVIDER_SETTINGS) {
            assert!(unique.contains(k), "{k}");
            assert!(k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'), "{k}");
        }
        // The core's own variables and the CLIs' homes stay out: the launch sets those.
        assert!(!all.iter().any(|k| k.starts_with("PARTNERIT_") || k.starts_with("PI_") || k.ends_with("_HOME")));
    }

    #[test]
    #[cfg(unix)]
    fn a_codex_status_that_hangs_is_cut_off_and_unknown() {
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        let program = script(&bin, "codex", "sleep 30");
        let mut cmd = Command::new(program);
        cmd.args(["login", "status"]).stdout(Stdio::piped()).stderr(Stdio::piped());
        let started = Instant::now();
        let e = run_bounded(cmd, Duration::from_millis(200), ANSWER_MAX).err().expect("timeout");
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        // `cli_state` maps the error to Unknown (the wait there is STATUS_WAIT).
        assert_eq!(codex_status_answer(None, "", "").0, Login::Unknown);
    }

    /// The installed Codex itself with an empty temporary `CODEX_HOME`: not logged in. Skipped where Codex is not
    /// installed (free, local, offline; `~/.codex` is never touched).
    #[test]
    #[cfg(unix)]
    fn the_installed_codex_reports_an_empty_home_as_logged_out() {
        let Some(program) = find_program("codex", std::env::var_os("PATH").as_deref()) else { return };
        let t = tempfile::tempdir().unwrap();
        let codex_home = t.path().join("codex-home");
        std::fs::create_dir_all(&codex_home).unwrap();
        // The installed CLI may be a wrapper (a version manager's shim, node) that needs the real `HOME` and search
        // path; only `CODEX_HOME` is the temporary one, so the user's own Codex home is not read.
        let real_home = std::env::var("HOME").unwrap_or_default();
        let mut env = env_of(Path::new(&real_home), program.parent().unwrap());
        env.insert("PATH".into(), std::env::var("PATH").unwrap_or_default());
        env.insert("CODEX_HOME".into(), codex_home.display().to_string());
        let s = cli_state(CliKind::Codex, &env);
        assert_eq!((s.login, s.method.as_deref()), (Some(Login::NotLoggedIn), None), "{s:?}");
    }
}
