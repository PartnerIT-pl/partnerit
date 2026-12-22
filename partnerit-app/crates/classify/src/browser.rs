//! Does a local shell command start a web browser or browser automation? For the hook that checks the agent's own
//! shell commands (work package 8.5): the application's browser (`tmux_web_*`) has the lease, the approval gate, the
//! secret checks and the audit; a browser the agent starts itself has none of them.
//!
//! No counterpart in the harness: its drivers had no browser. The rule set is the port's own and only ever refuses.
//! [`browser_launch`] is a matcher for [`crate::detect::detect_with`], so wrappers (`env`, `sudo`, `nohup`, `timeout`,
//! ...), `bash -c`/`sh -c`/`bash -lc` strings, command substitutions, `find -exec`, absolute paths and variables
//! assigned in the line are seen through the same way as for `ssh`. What is recognised:
//!
//! - **Browsers** by program name (the last path component, case-insensitive, `.exe` and a macOS bundle's spaces
//!   normalised: `Google Chrome` is `google-chrome`): Chromium, Chrome, Edge, Brave, Firefox, Safari, Vivaldi, Opera
//!   and a few others, each as it is or with a release channel (`-stable`, `-beta`, `-esr`, ...), and the system's
//!   "default browser" commands (`sensible-browser`, `x-www-browser`).
//! - **Browser automation** by exact program name (`playwright`, `puppeteer`, `chromedriver`, `geckodriver`,
//!   `msedgedriver`, `selenium-server`, `webdriver-manager`, `agent-browser`, `browser-use`, ...), through package
//!   runners (`npx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `bunx`, `uvx`, `pipx run`, `uv run`, `poetry run`) with the
//!   packages of those tools (`@playwright/mcp`, `puppeteer-core`, `selenium-webdriver`, ...), and as Python modules
//!   (`python -m playwright`). A name that only resembles one (`firefox-notes`, `selenium-tests.sh`,
//!   `eslint-plugin-playwright`) is not a browser (owner's decision of 2026-12-22, job-wjc).
//! - **A debugging port or pipe** on any command: a word that is exactly `--remote-debugging-port[=N]`,
//!   `--remote-debugging-pipe`, `--remote-debugging-address[=A]`, or Firefox's `--marionette` /
//!   `--start-debugger-server`.
//! - **A DevTools endpoint** as an argument of any command (`curl`, `wget`, `websocat`, ...): a `ws://`/`wss://` URL to
//!   `/devtools/`, a URL whose path is a DevTools HTTP endpoint (`/json/version`, `/json/list`, `/json/new`, ...), or
//!   any URL on a loopback address at port 9222 (the usual debugging port).
//! - **Opening a web address in the user's browser**: `xdg-open`, `open`, `gio open`, `kde-open`, `gnome-open`,
//!   `exo-open`, `wslview`, `start` with an `http://` or `https://` argument, and macOS `open -a <browser>`. Decision of
//!   work package 8.5: this is a bypass too. The agent cannot drive that browser, but the page opens with the user's
//!   own profile (their logins and cookies) outside the session's lease and audit. Opening a local file is not a
//!   browser launch and stays allowed.
//!
//! What stays allowed, deliberately: fetching a URL with `curl`, `wget`, `http` and the like. That is not a browser: no
//! page runs, no script runs, nothing is clicked and there is no session to log in to; the agent could do the same
//! with its own fetch tool. Words in argument position of text tools (`echo`, `printf`, `grep`, `rg`, ...) never count,
//! so the agent can search its own code for `--remote-debugging-port`. Installing a package (`npm install playwright`)
//! starts nothing and is allowed.
//!
//! Not seen (the hook's limits, as for `ssh`): a browser started by a script file, by a program's own code
//! (`node test.js` that requires Puppeteer, `python -c "..."`), or inside a container (`docker run` of a browser
//! image). The guards protect against mistakes, not against an agent set on getting around them.

/// Browsers, by normalised name. A name counts as it is or with a release channel after it ([`CHANNELS`]:
/// `google-chrome-stable`, `firefox-esr`, `brave-browser-nightly`, `firefox-developer-edition`). Owner's decision of
/// 2026-12-22 (job-wjc): only browsers themselves are refused, not every program whose name starts like one
/// (`firefox-notes`, `brave-new-world.sh` stay allowed).
const BROWSERS: &[&str] = &[
    "chrome",
    "chrome-headless-shell",
    "headless_shell",
    "chromium",
    "chromium-browser",
    "chromium-freeworld",
    "google-chrome",
    "msedge",
    "microsoft-edge",
    "brave",
    "brave-browser",
    "firefox",
    "vivaldi",
    "safari",
    "opera",
    "librewolf",
    "qutebrowser",
    "epiphany",
    "sensible-browser",
    "x-www-browser",
    "www-browser",
    "gnome-www-browser",
];

/// Release channels and builds that may follow a browser's name.
const CHANNELS: &[&str] =
    &["stable", "beta", "dev", "unstable", "canary", "nightly", "esr", "snapshot", "developer-edition", "for-testing", "technology-preview", "bin", "gx"];

/// Browser automation programs, by normalised name. A name counts as it is or followed by `-` and a version
/// (`selenium-server-4.20.0` of `java -jar`). Owner's decision of 2026-12-22 (job-wjc): exact tools, not every name
/// that contains `selenium`, `webdriver` or `playwright` (`selenium-tests.sh`, `webdriver-check` stay allowed).
const AUTOMATION: &[&str] = &[
    "playwright",
    "puppeteer",
    "chromedriver",
    "geckodriver",
    "msedgedriver",
    "safaridriver",
    "operadriver",
    "selenium-server",
    "selenium-standalone",
    "selenium-manager",
    "seleniumbase",
    "sbase",
    "webdriver-manager",
    "wdio",
    "agent-browser",
    "browser-use",
    "browser_use",
    "chrome-devtools-mcp",
];

/// Packages a package runner may start that drive a browser, by exact name (without a version), besides the programs
/// of [`AUTOMATION`] and the browsers.
const AUTOMATION_PACKAGES: &[&str] = &[
    "playwright-core",
    "playwright-chromium",
    "playwright-firefox",
    "playwright-webkit",
    "puppeteer-core",
    "selenium-webdriver",
    "webdriverio",
    "chrome-remote-interface",
    "chrome-launcher",
    "@modelcontextprotocol/server-puppeteer",
];

/// Package scopes whose every package is browser automation.
const AUTOMATION_SCOPES: &[&str] = &["@playwright/", "@puppeteer/", "@wdio/", "@browserbasehq/"];

/// Python modules that start a browser or drive one (`python -m <module>`).
const PYTHON_MODULES: &[&str] = &["playwright", "selenium", "browser_use", "pyppeteer", "undetected_chromedriver", "seleniumbase", "helium"];

/// Commands that open a document or address with the user's default application.
const OPENERS: &[&str] = &["xdg-open", "open", "kde-open", "kde-open5", "gnome-open", "exo-open", "wslview", "start"];

/// Text tools: their arguments are data, never a browser flag or an address that is fetched.
const TEXT_TOOLS: &[&str] = &["echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "man", "info", "apropos", "whatis", "which", "type", "whereis"];

/// Wrappers and shells [`crate::detect`] peels or looks into itself: the matcher leaves them to it, so the label names
/// the command they run and a text tool behind a wrapper (`sudo echo --remote-debugging-port`) stays a text tool.
const PEELED: &[&str] = &[
    "sudo", "doas", "env", "command", "exec", "nohup", "setsid", "unbuffer", "time", "stdbuf", "nice", "ionice", "timeout", "chrt", "taskset",
    "flock", "xargs", "watch", "su", "runuser", "find", "eval", "source", ".", "function", "bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish",
];

/// Last path component, lower case, without `.exe`, spaces as `-` (`/Applications/Google Chrome.app/Contents/MacOS/Google
/// Chrome` gives `google-chrome`).
fn normalise(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word).to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    base.trim().replace(' ', "-")
}

fn is_browser(name: &str) -> bool {
    BROWSERS.iter().any(|b| match name.strip_prefix(b) {
        Some("") => true,
        Some(rest) => rest.strip_prefix('-').is_some_and(|c| CHANNELS.contains(&c)),
        None => false,
    })
}

fn is_automation(name: &str) -> bool {
    AUTOMATION.iter().any(|a| match name.strip_prefix(a) {
        Some("") => true,
        Some(rest) => rest.strip_prefix('-').is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit())),
        None => false,
    })
}

/// A package spec of a package runner (`@playwright/mcp@latest`, `playwright@1.50`, `chrome-devtools-mcp`): whether it
/// names browser automation or a browser.
fn automation_package(spec: &str) -> bool {
    let s = spec.to_ascii_lowercase();
    // `npm:` prefix of some runners, and the version after the last `@` that is not the scope's.
    let s = s.strip_prefix("npm:").unwrap_or(&s);
    let name = match s.rfind('@') {
        Some(i) if i > 0 => &s[..i],
        _ => s,
    };
    is_automation(name)
        || AUTOMATION_PACKAGES.contains(&name)
        || AUTOMATION_SCOPES.iter().any(|scope| name.starts_with(scope))
        || name.rsplit('/').next().is_some_and(is_browser)
}

/// Is `word` exactly a debugging option of a browser?
fn debugging_flag(word: &str) -> Option<&'static str> {
    let (name, _value) = word.split_once('=').unwrap_or((word, ""));
    match name {
        "--remote-debugging-port" => Some("--remote-debugging-port"),
        "--remote-debugging-pipe" => Some("--remote-debugging-pipe"),
        "--remote-debugging-address" => Some("--remote-debugging-address"),
        "--marionette" | "-marionette" => Some("--marionette"),
        "--start-debugger-server" | "-start-debugger-server" => Some("--start-debugger-server"),
        _ => None,
    }
}

/// A URL split into scheme (lower case, may be empty), host (lower case, without brackets), port and path. A word
/// without a scheme counts only when it starts with a loopback host and a port (`localhost:9222/json`), the form
/// `curl` and `wget` accept.
fn parse_url(word: &str) -> Option<(String, String, Option<u16>, String)> {
    let w = word.trim_matches(|c| c == '"' || c == '\'');
    let (scheme, rest) = match w.split_once("://") {
        Some((s, r)) if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.') => (s.to_ascii_lowercase(), r),
        _ => (String::new(), w),
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (h, after) = inner.split_once(']')?;
        (h.to_string(), after.strip_prefix(':').and_then(|p| p.parse().ok()))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p.parse().ok()?)),
            None => (authority.to_string(), None),
        }
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if scheme.is_empty() && !(is_loopback(&host) && port.is_some()) {
        return None;
    }
    Some((scheme, host, port, path.to_string()))
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost") || host.starts_with("127.") || host == "::1" || host == "0.0.0.0" || host == "0:0:0:0:0:0:0:1"
}

/// Is `word` an address of a browser's DevTools endpoint?
fn devtools_endpoint(word: &str) -> bool {
    let Some((scheme, host, port, path)) = parse_url(word) else { return false };
    let path = path.to_ascii_lowercase();
    if matches!(scheme.as_str(), "ws" | "wss") && path.starts_with("/devtools/") {
        return true;
    }
    if !matches!(scheme.as_str(), "" | "http" | "https" | "ws" | "wss") {
        return false;
    }
    const PATHS: &[&str] = &["/json/version", "/json/list", "/json/new", "/json/protocol", "/json/activate/", "/json/close/", "/devtools/"];
    if PATHS.iter().any(|p| path.starts_with(p)) {
        return true;
    }
    is_loopback(&host) && port == Some(9222)
}

fn is_web_address(word: &str) -> bool {
    let w = word.trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
    w.starts_with("http://") || w.starts_with("https://")
}

/// The first word that is not an option, skipping the values of the options in `with_value`.
fn first_operand<'a>(args: &[&'a str], with_value: &[&str]) -> Option<(usize, &'a str)> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            return args.get(i + 1).map(|w| (i + 1, *w));
        }
        if a.starts_with('-') && a.len() > 1 {
            i += if with_value.contains(&a) { 2 } else { 1 };
            continue;
        }
        return Some((i, a));
    }
    None
}

/// The matcher for [`crate::detect::detect_with`]: a label when `words` (one simple command from its command word on)
/// start a browser or browser automation, `None` otherwise. Labels are fixed texts or program names, never a URL or
/// another argument, so they are safe for the audit log.
pub fn browser_launch(words: &[&str]) -> Option<String> {
    let first = *words.first()?;
    let name = normalise(first);
    if TEXT_TOOLS.contains(&name.as_str()) || PEELED.contains(&name.as_str()) {
        return None;
    }
    let args = &words[1..];
    if is_browser(&name) {
        return Some(name);
    }
    if is_automation(&name) {
        return Some(name);
    }
    if let Some(flag) = args.iter().find_map(|a| debugging_flag(a)) {
        return Some(flag.to_string());
    }
    if args.iter().any(|a| devtools_endpoint(a)) {
        return Some("a browser DevTools endpoint".to_string());
    }
    match name.as_str() {
        "npx" | "pnpx" | "bunx" => runner(&name, args, 0),
        "pnpm" | "yarn" | "bun" | "npm" => {
            let (i, sub) = first_operand(args, &[])?;
            let sub = sub.to_ascii_lowercase();
            if matches!(sub.as_str(), "dlx" | "exec" | "x") {
                runner(&format!("{name} {sub}"), args, i + 1)
            } else if matches!(name.as_str(), "pnpm" | "yarn" | "bun") && sub != "run" && is_automation(&sub) {
                // `yarn playwright test`, `pnpm playwright`: a package's binary run by name.
                Some(format!("{name} {sub}"))
            } else {
                None
            }
        }
        "uvx" => runner(&name, args, 0),
        "pipx" | "uv" | "poetry" | "pdm" | "hatch" | "rye" => {
            let (i, sub) = first_operand(args, &[])?;
            let start = match (name.as_str(), sub) {
                (_, "run") => i + 1,
                ("uv", "tool") => {
                    let (j, sub2) = first_operand(&args[i + 1..], &[])?;
                    if sub2 != "run" {
                        return None;
                    }
                    i + 1 + j + 1
                }
                _ => return None,
            };
            runner(&format!("{name} run"), args, start)
        }
        n if n == "python" || n == "py" || n == "pypy3" || (n.starts_with("python") && n[6..].chars().all(|c| c.is_ascii_digit() || c == '.')) => {
            let i = args.iter().position(|a| *a == "-m" || (a.starts_with("-m") && a.len() > 2))?;
            let module = if args[i] == "-m" { args.get(i + 1).copied()? } else { &args[i][2..] };
            let top = module.split('.').next().unwrap_or(module).to_ascii_lowercase();
            PYTHON_MODULES.contains(&top.as_str()).then(|| format!("python -m {top}"))
        }
        "java" => {
            // `java -jar selenium-server-4.20.0.jar standalone`: the Selenium server starts browsers.
            let i = args.iter().position(|a| *a == "-jar")?;
            let jar = normalise(args.get(i + 1)?);
            let jar = jar.strip_suffix(".jar").unwrap_or(&jar);
            is_automation(jar).then(|| format!("java -jar {jar}"))
        }
        n if OPENERS.contains(&n) || n == "gio" || n == "cmd" => opener(&name, args),
        "powershell" | "pwsh" => {
            let text = args.join(" ").to_ascii_lowercase();
            ((text.contains("start-process") || text.contains("start ") || text.contains("saps ")) && (text.contains("http://") || text.contains("https://")))
                .then(|| "a web address opened in the user's browser".to_string())
        }
        _ => None,
    }
}

/// A package runner's command from `args[start..]`: its first operand is a package or a program, checked as both; a
/// `--package`/`-p` value is a package. The rest of the command is checked again as a command of its own
/// (`uv run python -m playwright`).
fn runner(label: &str, args: &[&str], start: usize) -> Option<String> {
    let rest = args.get(start..)?;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i];
        // Options with a value: the package ones are checked, the others (`uv run --python 3.12`) skipped.
        if matches!(a, "--python" | "--index" | "--env-file" | "--directory" | "--project" | "--registry" | "--cache") {
            i += 2;
            continue;
        }
        let value = if matches!(a, "-p" | "--package" | "--from" | "--with" | "-c" | "--call") {
            i += 1;
            rest.get(i).copied()
        } else {
            a.strip_prefix("--package=").or_else(|| a.strip_prefix("--from=")).or_else(|| a.strip_prefix("--with=")).or_else(|| a.strip_prefix("--call="))
        };
        if let Some(v) = value {
            // `-c 'playwright test'`: the first word of the command text.
            if automation_package(v) || v.split_whitespace().next().is_some_and(automation_package) {
                return Some(format!("{label} {}", short_package(v)));
            }
            i += 1;
            continue;
        }
        if a == "--" {
            i += 1;
            break;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    let cmd = rest.get(i..).filter(|c| !c.is_empty())?;
    if automation_package(cmd[0]) {
        return Some(format!("{label} {}", short_package(cmd[0])));
    }
    browser_launch(cmd).map(|inner| format!("{label} {inner}"))
}

/// The package name for a label: lower case, without a version, at most 40 characters.
fn short_package(spec: &str) -> String {
    let s = spec.split_whitespace().next().unwrap_or(spec).to_ascii_lowercase();
    let s = match s.rfind('@') {
        Some(i) if i > 0 => s[..i].to_string(),
        _ => s,
    };
    s.chars().take(40).collect()
}

/// `xdg-open https://...`, `open -a Safari`, `gio open https://...`, `cmd /c start https://...`.
fn opener(name: &str, args: &[&str]) -> Option<String> {
    if name == "open" {
        // macOS: `open -a <application>` / `-b <bundle id>` with a browser.
        for (k, a) in args.iter().enumerate() {
            if matches!(*a, "-a" | "-b") {
                if let Some(app) = args.get(k + 1) {
                    let app = normalise(app);
                    if is_browser(&app) {
                        return Some(format!("open -a {app}"));
                    }
                }
            }
        }
    }
    if name == "gio" && args.first() != Some(&"open") {
        return None;
    }
    if name == "cmd" && !args.iter().any(|a| a.eq_ignore_ascii_case("start")) {
        return None;
    }
    args.iter().any(|a| is_web_address(a)).then(|| "a web address opened in the user's browser".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(line: &str) -> Option<String> {
        let words: Vec<&str> = line.split_whitespace().collect();
        browser_launch(&words)
    }

    #[test]
    fn names_are_normalised() {
        assert_eq!(normalise("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"), "google-chrome");
        assert_eq!(normalise(r"C:\Program Files\Mozilla Firefox\firefox.exe"), "firefox");
        assert_eq!(normalise("MSEdge.EXE"), "msedge");
    }

    #[test]
    fn urls() {
        assert!(devtools_endpoint("http://localhost:9222/json/version"));
        assert!(devtools_endpoint("localhost:9222"));
        assert!(devtools_endpoint("127.0.0.1:9222/json"));
        assert!(devtools_endpoint("http://[::1]:9222/"));
        assert!(devtools_endpoint("ws://127.0.0.1:41234/devtools/browser/abc"));
        assert!(devtools_endpoint("http://10.0.0.5:9333/json/list"));
        assert!(!devtools_endpoint("https://example.org/"));
        assert!(!devtools_endpoint("http://localhost:3000/json"));
        assert!(!devtools_endpoint("http://example.org:9222/"));
        assert!(!devtools_endpoint("localhost:3000"));
        assert!(!devtools_endpoint("file.txt"));
    }

    #[test]
    fn package_specs() {
        assert!(automation_package("@playwright/mcp@latest"));
        assert!(automation_package("playwright@1.50.0"));
        assert!(automation_package("chrome-devtools-mcp"));
        assert!(automation_package("@puppeteer/browsers"));
        assert!(!automation_package("eslint"));
        assert!(!automation_package("@scope/tool@2"));
        assert!(!automation_package("chromatic"));
        assert!(automation_package("puppeteer-core@22"));
        assert!(automation_package("@wdio/cli"));
        assert!(!automation_package("eslint-plugin-playwright"));
        assert!(!automation_package("chrome-aws-lambda-layer-docs"));
    }

    #[test]
    fn matcher_basics() {
        assert_eq!(hit("chromium --headless").as_deref(), Some("chromium"));
        assert_eq!(hit("npx -y @playwright/mcp@latest").as_deref(), Some("npx @playwright/mcp"));
        assert_eq!(hit("python3.12 -m playwright codegen").as_deref(), Some("python -m playwright"));
        assert_eq!(hit("node --remote-debugging-port=9222 x.js").as_deref(), Some("--remote-debugging-port"));
        assert_eq!(hit("echo --remote-debugging-port=9222"), None);
        assert_eq!(hit("curl https://example.org"), None);
        assert_eq!(hit("xdg-open report.pdf"), None);
        assert_eq!(hit("npx eslint tests/playwright.config.ts"), None);
        assert_eq!(hit("npm install playwright"), None);
        assert_eq!(hit("python -m pip install playwright"), None);
    }

    /// job-wjc: browsers and automation tools themselves, not names that resemble them.
    #[test]
    fn only_the_tools_themselves() {
        for name in ["firefox-esr", "firefox-developer-edition", "google-chrome-canary", "brave-browser-nightly", "microsoft-edge-beta", "opera-gx"] {
            assert_eq!(hit(name).as_deref(), Some(name));
        }
        assert_eq!(hit("java -jar selenium-server-4.20.0.jar standalone").as_deref(), Some("java -jar selenium-server-4.20.0"));
        for line in ["./firefox-notes", "brave-new-world.sh", "./selenium-tests.sh", "webdriver-check", "chromium-build-helper", "npx eslint-plugin-playwright", "open -a Edgeview x"] {
            assert_eq!(hit(line), None, "{line}");
        }
    }
}
