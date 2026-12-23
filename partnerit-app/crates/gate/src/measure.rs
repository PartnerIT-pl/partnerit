//! Which measurements a hold gets, and running them into a [`Report`]. Port of `measureAll`,
//! `sectionFor`, `measureLocal`, `measureTmux`, `measure`, `measureForced`, `measureRm`,
//! `measureGit`, `measurePush`, `MIGRATION_LISTERS`, `measureMigrations` and `measureRdpExec`
//! of blast-radius (`blast-radius.mjs:1069-1456`, `1745-1786`).
//!
//! A measurement never fails the hold: whatever goes wrong is reported in its section, and the
//! person decides anyway.

use partnerit_classify::cloud::CloudRisk;
use partnerit_classify::indirect::PLACEHOLDER;
use partnerit_classify::posix::{MigrationTool, PosixRisk};
use partnerit_classify::powershell::PsRisk;
use partnerit_classify::shell::is_js_space;

use crate::exec::{ExecError, ExecOutput, PosixCommand, PosixExecutor, PowerShellExecutor};
use crate::format::cut;
use crate::limits::{Limits, GIT_SHORT_TIMEOUT, GIT_TIMEOUT, MIGRATIONS_TIMEOUT, POWERSHELL_TIMEOUT, RM_TIMEOUT};
use crate::powershell::{ps_measure_script, read_ps_measure};
use crate::remote::rm_script;
use crate::report::{Note, Outcome, Report, Section, Unavailable, UnmeasuredAction};

/// One held fragment (the original's `item`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldItem {
    /// A command line of the agent's own shell (the local hook): the risks of
    /// [`partnerit_classify::guard::assess_local_in`], measured by the local executor (cloud, PowerShell and `cmd` commands
    /// are not measured).
    Local { command: String, risks: Vec<PosixRisk> },
    /// A POSIX command for a remote session: the risks of an
    /// [`partnerit_classify::Assessment::Hold`] from [`partnerit_classify::guard::assess_posix`]. `origin` is what
    /// the section titles start with (the original's `tmux run --force`), for example
    /// `ssh run --force`.
    RemotePosix { session: String, origin: String, command: String, forced: bool, risks: Vec<PosixRisk> },
    /// A PowerShell command for a remote desktop's worker: the risks of an
    /// [`partnerit_classify::Assessment::Hold`] from [`partnerit_classify::guard::assess_powershell`].
    RemotePowerShell { session: String, origin: String, command: String, forced: bool, risks: Vec<PsRisk> },
    /// Something no measurement exists for: text typed into a terminal or a desktop, a click, keys,
    /// another forced action. The caller gives the notes (for example [`Note::TypedWithoutGuard`],
    /// [`Note::GuiLabel`], [`Note::LastScreenshot`], [`Note::GuiUnmeasured`]); it uses no budget.
    Unmeasured { session: Option<String>, server: Option<String>, title: String, command: String, action: UnmeasuredAction, labels: Vec<String>, notes: Vec<Note> },
}

/// Where the measurements of a hold run. `None` means the measurement cannot run there; the
/// section says so.
pub trait Executors {
    fn local(&self) -> Option<&dyn PosixExecutor>;
    fn remote_posix(&self, session: &str) -> Option<&dyn PosixExecutor>;
    fn remote_powershell(&self, session: &str) -> Option<&dyn PowerShellExecutor>;
}

/// The body of a section before its title, server and command are attached.
struct Body {
    outcome: Outcome,
    items: Vec<String>,
    more: u64,
    notes: Vec<Note>,
}

impl Body {
    fn new(outcome: Outcome, notes: Vec<Note>) -> Body {
        Body { outcome, items: Vec::new(), more: 0, notes }
    }

    fn listed(outcome: Outcome, all: Vec<String>, list_max: usize, notes: Vec<Note>) -> Body {
        let more = all.len().saturating_sub(list_max) as u64;
        let items = all.into_iter().take(list_max).collect();
        Body { outcome, items, more, notes }
    }

    fn failed(title: &str, reason: &str) -> Body {
        Body::new(Outcome::Failed { title: title.into() }, vec![Note::MeasurementFailed { reason: cut(reason, 300) }])
    }
}

fn section(title: String, server: Option<String>, command: &str, body: Body) -> Section {
    Section { title, server, command: command.into(), outcome: body.outcome, items: body.items, more: body.more, notes: body.notes }
}

/// The `MEASURE_MAX` budget (`budget-- > 0` of the original: every call uses one unit).
struct Budget(usize);

impl Budget {
    fn take(&mut self) -> bool {
        let allowed = self.0 > 0;
        self.0 = self.0.saturating_sub(1);
        allowed
    }
}

/// A cluster or cloud command is not measured: that would take `kubectl` or `aws` with the person's credentials against
/// the cluster or the account, which nobody has allowed the gate to do. The section says what the command line itself
/// names and which context, namespace or profile it acts in, so it uses no budget and no executor.
fn cloud_body(risk: &CloudRisk) -> Body {
    let mut notes: Vec<Note> = risk.warning.iter().map(|w| Note::CloudWarning { about: w.name().into() }).collect();
    notes.extend(risk.scopes.iter().map(|(scope, value)| Note::CloudScope { scope: scope.name().into(), value: value.clone() }));
    notes.push(Note::CloudUnmeasured { preview: risk.preview.clone() });
    Body { outcome: Outcome::Cloud { label: risk.label(), effect: risk.effect.name().into(), place: None }, items: risk.objects.clone(), more: 0, notes }
}

/// A PowerShell or `cmd` command of the agent's own shell. The local executor runs POSIX commands and the measurement script
/// needs the worker of a remote desktop session, so nothing is measured and the section says so. Also a line that could not be
/// read.
fn unmeasured(title: &str) -> Body {
    Body::new(Outcome::Failed { title: title.into() }, vec![Note::NoRule])
}

/// The sections of the cluster and cloud commands among `risks`: they need no measurement, so the local hook can tell the
/// agent about them at once, while the rest of the command is still being measured.
pub fn cloud_report(command: &str, risks: &[PosixRisk]) -> Report {
    let clouds = risks.iter().filter_map(|r| match r {
        PosixRisk::Cloud(c) => Some(section(r.label(), None, command, cloud_body(c))),
        _ => None,
    });
    Report { sections: clouds.collect() }
}

/// What the knowledge base says about the cluster of one held command ([`name_clusters`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClusterName {
    /// `None`: the command acts on a cluster that is not known.
    pub cluster: Option<String>,
    /// The systems whose part of the cluster the command touches, by name.
    pub systems: Vec<String>,
    /// The person's confirmed mark.
    pub production: bool,
    /// Why the name may be wrong, for example that the context points at another server now.
    pub doubt: Option<String>,
    /// The name is of an AWS account behind a profile, not of a cluster.
    pub account: bool,
}

/// Adds to the report of `risks` (one section per risk, in their order) which cluster each command acts on. It only names:
/// what is held was decided before, and a command that is not in `names` (it runs on another machine or brings its own
/// cluster) stays as it is.
pub fn name_clusters(report: &mut Report, risks: &[PosixRisk], names: &[(CloudRisk, ClusterName)]) {
    for (section, risk) in report.sections.iter_mut().zip(risks) {
        let PosixRisk::Cloud(risk) = risk else { continue };
        let Some((_, name)) = names.iter().find(|(r, _)| r == risk) else { continue };
        if let (Some(cluster), Outcome::Cloud { place, .. }) = (&name.cluster, &mut section.outcome) {
            let what = match risk.objects.as_slice() {
                [] => "what it names".to_string(),
                list @ ([_] | [_, _] | [_, _, _]) => list.join(", "),
                [first, rest @ ..] => format!("{first} and {} more", rest.len()),
            };
            let of = if name.systems.is_empty() { String::new() } else { format!(" (system {})", name.systems.join(", ")) };
            *place = Some(format!("{what} on {cluster}{of}"));
        }
        section.notes.insert(0, Note::CloudCluster { cluster: name.cluster.clone(), systems: name.systems.clone(), production: name.production, doubt: name.doubt.clone(), account: name.account });
    }
}

fn too_many(title: &str) -> Body {
    Body::new(Outcome::TooManyFragments { title: title.into() }, vec![Note::TooManyFragments])
}

/// `measureAll(hold)`: one section per risk (per item for a forced command without risks), the
/// first `measure_max` of them measured. A local or remote POSIX risk uses one unit of the budget,
/// a PowerShell item one unit for its whole script, an unmeasured item none.
pub async fn measure_all<E: Executors + ?Sized>(items: &[HoldItem], executors: &E, limits: &Limits) -> Report {
    let mut sections = Vec::new();
    let mut budget = Budget(limits.measure_max);
    for item in items {
        match item {
            HoldItem::Local { command, risks } => {
                for risk in risks {
                    let title = risk.label();
                    let body = if let PosixRisk::Cloud(c) = risk {
                        cloud_body(c)
                    } else if let PosixRisk::PowerShell(_) | PosixRisk::Unread | PosixRisk::FindDelete { .. } = risk {
                        unmeasured(&title)
                    } else if !budget.take() {
                        too_many(&title)
                    } else {
                        match executors.local() {
                            Some(exec) => measure_local(risk, exec, limits).await,
                            None => Body::failed(&risk.label(), "no local executor"),
                        }
                    };
                    sections.push(section(title, None, command, body));
                }
            }
            HoldItem::RemotePosix { session, origin, command, risks, .. } if risks.is_empty() => {
                let (body, server) = if !budget.take() {
                    (too_many(origin), None)
                } else {
                    match executors.remote_posix(session) {
                        Some(exec) => measure_forced(origin, exec).await,
                        None => (Body::failed(origin, "no executor for the session"), None),
                    }
                };
                sections.push(section(origin.clone(), server.or(Some(session.clone())), command, body));
            }
            HoldItem::RemotePosix { session, origin, command, risks, .. } => {
                for risk in risks {
                    let title = format!("{origin} · {}", risk.label());
                    let (body, server) = if let PosixRisk::Cloud(c) = risk {
                        (cloud_body(c), None)
                    } else if let PosixRisk::Unread | PosixRisk::FindDelete { .. } = risk {
                        (unmeasured(&title), None)
                    } else if !budget.take() {
                        (too_many(&title), None)
                    } else {
                        match executors.remote_posix(session) {
                            Some(exec) => measure_remote(risk, exec, limits).await,
                            None => (Body::failed(&risk.label(), "no executor for the session"), None),
                        }
                    };
                    sections.push(section(title, server.or(Some(session.clone())), command, body));
                }
            }
            HoldItem::RemotePowerShell { session, origin, command, risks, .. } => {
                let allowed = budget.take();
                sections.extend(measure_powershell(session, origin, command, risks, executors.remote_powershell(session), allowed, limits).await);
            }
            HoldItem::Unmeasured { session, server, title, command, action, labels, notes } => {
                let body = Body::new(Outcome::Unmeasured { action: *action, labels: labels.clone() }, notes.clone());
                sections.push(section(title.clone(), server.clone().or(session.clone()), command, body));
            }
        }
    }
    Report { sections }
}

/// The measurement context (`ctx` of the original): where the commands run and what came back.
struct Ctx<'a> {
    exec: &'a dyn PosixExecutor,
    dir: Option<String>,
    limits: &'a Limits,
    server: Option<String>,
    /// Sticky: any command of the measurement ended by its time limit (the original kept only the
    /// last command's state).
    timed_out_after: Option<u64>,
}

impl Ctx<'_> {
    /// `execIn(ctx, argv, timeout)`.
    async fn exec(&mut self, argv: &[&str], timeout: std::time::Duration) -> Result<ExecOutput, ExecError> {
        let cmd = PosixCommand { argv: argv.iter().map(|s| s.to_string()).collect(), dir: self.dir.clone(), timeout };
        let out = self.exec.run(&cmd).await?;
        if out.server.is_some() {
            self.server = out.server.clone();
        }
        if out.timed_out_after_secs.is_some() {
            self.timed_out_after = out.timed_out_after_secs;
        }
        Ok(out)
    }
}

/// `measureLocal(risk)`. The original resolved the directory before anything else; here the
/// executor resolves it, and a probe (`true`) checks it first, so a missing directory is reported
/// before the other checks, as in the original.
async fn measure_local(risk: &PosixRisk, exec: &dyn PosixExecutor, limits: &Limits) -> Body {
    // Deliberate difference: the original looked for a directory named `-` and reported it as missing.
    if risk.dir() == Some("-") {
        return Body::new(Outcome::CdDash { label: risk.label() }, vec![Note::CdDash]);
    }
    let mut ctx = Ctx { exec, dir: risk.dir().map(String::from), limits, server: None, timed_out_after: None };
    if let Some(dir) = risk.dir() {
        match ctx.exec(&["true"], GIT_SHORT_TIMEOUT).await {
            Ok(out) if out.no_dir => return dir_not_found(risk, dir),
            Ok(_) => {}
            Err(e) => return Body::failed(&risk.label(), &e.to_string()),
        }
    }
    let mut body = measure(risk, &mut ctx).await;
    if let Some(s) = ctx.timed_out_after {
        body.notes.push(Note::TimedOut { seconds: s });
    }
    body
}

/// `measureTmux(item, risk)`: returns the body and the server the measurement ran on.
async fn measure_remote(risk: &PosixRisk, exec: &dyn PosixExecutor, limits: &Limits) -> (Body, Option<String>) {
    if risk.dir() == Some("-") {
        return (Body::new(Outcome::CdDash { label: risk.label() }, vec![Note::CdDash]), None);
    }
    let mut ctx = Ctx { exec, dir: risk.dir().map(String::from), limits, server: None, timed_out_after: None };
    let mut body = measure(risk, &mut ctx).await;
    if let Some(s) = ctx.timed_out_after {
        body.notes.push(Note::TimedOut { seconds: s });
    }
    (body, ctx.server)
}

/// `measureForced(item)`: no rule, but the session is asked for its host (`true`).
async fn measure_forced(title: &str, exec: &dyn PosixExecutor) -> (Body, Option<String>) {
    let cmd = PosixCommand { argv: vec!["true".into()], dir: None, timeout: GIT_SHORT_TIMEOUT };
    match exec.run(&cmd).await {
        Ok(out) => (Body::new(Outcome::Forced, vec![Note::NoRuleForced]), out.server),
        Err(e) => (Body::failed(title, &e.to_string()), None),
    }
}

fn dir_not_found(risk: &PosixRisk, dir: &str) -> Body {
    Body::new(Outcome::DirectoryNotFound { label: risk.label(), dir: dir.into() }, vec![Note::DirectoryNotFound { dir: dir.into() }])
}

/// `measure(risk, ctx)`: never fails; a failed command is described, not hidden.
async fn measure(risk: &PosixRisk, ctx: &mut Ctx<'_>) -> Body {
    let result = match risk {
        PosixRisk::Remove { targets, .. } => measure_rm(risk, targets, ctx).await,
        PosixRisk::Migrate { tool, .. } => measure_migrations(risk, *tool, ctx).await,
        PosixRisk::GitPushForce { args, .. } => measure_push(risk, args, ctx).await,
        PosixRisk::GitClean { args, .. } => measure_clean(args, ctx).await,
        PosixRisk::GitResetHard { .. } | PosixRisk::GitCheckoutAll { .. } => measure_discard(risk, ctx).await,
        PosixRisk::Cloud(c) => Ok(Some(cloud_body(c))),
        PosixRisk::PowerShell(_) | PosixRisk::Unread | PosixRisk::FindDelete { .. } => Ok(Some(unmeasured(&risk.label()))),
    };
    match result {
        Ok(Some(body)) => body,
        // Deliberate difference: a missing directory on the server is reported as such for every
        // measurement. The original did so for `rm` only; the git measurements showed "not a git
        // repository?" with the runner's message.
        Ok(None) => dir_not_found(risk, risk.dir().unwrap_or("")),
        Err(e) => Body::failed(&risk.label(), &e.to_string()),
    }
}

/// `Ok(None)`: the directory does not exist.
type Measured = Result<Option<Body>, ExecError>;

fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_space)
}

/// `measureRm(risk, ctx)`.
async fn measure_rm(risk: &PosixRisk, targets: &[String], ctx: &mut Ctx<'_>) -> Measured {
    if targets.is_empty() {
        return Ok(Some(Body::new(Outcome::RemoveNoPaths, vec![Note::NoPaths])));
    }
    let dynamic: Vec<String> = targets.iter().filter(|t| t.contains('$') || t.contains('`') || t.contains(PLACEHOLDER)).cloned().collect();
    if !dynamic.is_empty() {
        return Ok(Some(Body::new(Outcome::RemoveDynamicPath { label: risk.label() }, vec![Note::DynamicPath { paths: dynamic }])));
    }
    let script = rm_script(ctx.limits);
    let mut argv = vec!["bash", "-c", script.as_str(), "partnerit-gate"];
    argv.extend(targets.iter().map(String::as_str));
    let run = ctx.exec(&argv, RM_TIMEOUT).await?;
    if run.no_dir {
        return Ok(None);
    }
    let lines: Vec<&str> = run.stdout.split('\n').filter(|l| !l.is_empty()).collect();
    let head = lines.first().copied().unwrap_or("0 0 0 0");
    let f: Vec<u64> = head.split(' ').map(|x| x.trim().parse().unwrap_or(0)).collect();
    let field = |n: usize| f.get(n).copied().unwrap_or(0);
    let (files, bytes, found, capped) = (field(0), field(1), field(2), field(3) != 0);
    if found == 0 {
        return Ok(Some(Body::new(Outcome::RemoveNothing { targets: targets.to_vec() }, vec![Note::PathsMissing])));
    }
    let paths = Note::Paths { targets: targets.to_vec() };
    if files == 0 {
        return Ok(Some(Body::new(Outcome::RemoveEmptyPaths { paths: found }, vec![paths])));
    }
    let rest: Vec<String> = lines.iter().skip(1).map(|l| l.strip_prefix("./").unwrap_or(l).to_string()).collect();
    let more = if capped { 0 } else { files.saturating_sub(rest.len() as u64) };
    let mut notes = vec![paths];
    if capped {
        notes.push(Note::CountCapped { limit: ctx.limits.count_max });
    }
    Ok(Some(Body { outcome: Outcome::RemoveFiles { files, bytes, capped_at: capped.then_some(ctx.limits.count_max) }, items: rest, more, notes }))
}

/// The flags and paths of `git clean` for its dry run: `-f`, `-i`, `-n` and `-q` are dropped from
/// letter groups, long options other than `--exclude` are dropped, `-e`/`--exclude` are kept.
pub fn clean_dry_run_args(args: &[String]) -> Vec<String> {
    let mut flags = Vec::new();
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            paths.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a == "-e" || a == "--exclude" {
            flags.push(a.clone());
            flags.push(args.get(i + 1).cloned().unwrap_or_default());
            i += 1;
        } else if a.starts_with("--exclude=") || (a.starts_with("-e") && a.chars().nth(2).is_some_and(|c| !partnerit_classify::shell::is_js_line_terminator(c))) {
            flags.push(a.clone());
        } else if a.len() > 1 && a.starts_with('-') && a[1..].chars().all(|c| c.is_ascii_alphabetic()) {
            let kept: String = a.chars().filter(|c| !"finq".contains(*c)).collect();
            if kept != "-" {
                flags.push(kept);
            }
        } else if !a.starts_with('-') {
            paths.push(a.clone());
        }
        i += 1;
    }
    let mut out = vec!["git".to_string(), "clean".into(), "-n".into()];
    out.extend(flags);
    out.push("--".into());
    out.extend(paths);
    out
}

/// `measureGit` for `git clean`.
async fn measure_clean(args: &[String], ctx: &mut Ctx<'_>) -> Measured {
    let argv = clean_dry_run_args(args);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let run = ctx.exec(&argv, GIT_TIMEOUT).await?;
    if run.no_dir {
        return Ok(None);
    }
    if run.exit_code != 0 {
        return Ok(Some(Body::new(Outcome::CleanDryRunFailed, vec![Note::CommandError { text: cut(js_trim(&run.stderr), 200) }])));
    }
    let gone: Vec<String> = run.stdout.split('\n').filter_map(|l| l.strip_prefix("Would remove ")).map(String::from).collect();
    let n = gone.len() as u64;
    Ok(Some(Body::listed(Outcome::CleanPaths { paths: n }, gone, ctx.limits.list_max, vec![Note::CleanUnrecoverable])))
}

/// `measureGit` for `git reset --hard` and `git checkout`/`git restore` of the whole tree.
async fn measure_discard(risk: &PosixRisk, ctx: &mut Ctx<'_>) -> Measured {
    let reset = matches!(risk, PosixRisk::GitResetHard { .. });
    let status = ctx.exec(&["git", "status", "--porcelain"], GIT_TIMEOUT).await?;
    if status.no_dir {
        return Ok(None);
    }
    if status.exit_code != 0 {
        return Ok(Some(Body::new(Outcome::NotARepository { label: risk.label() }, vec![Note::CommandError { text: cut(js_trim(&status.stderr), 200) }])));
    }
    let rows: Vec<&str> = status.stdout.split('\n').filter(|l| l.chars().count() > 3 && !l.starts_with("??")).collect();
    // `git checkout -- .` keeps staged changes: only rows with a worktree change count.
    let lost: Vec<&str> = if reset { rows } else { rows.into_iter().filter(|l| l.chars().nth(1) != Some(' ')).collect() };
    let stat = ctx.exec(&["git", "diff", "--shortstat", if reset { "HEAD" } else { "--" }], GIT_TIMEOUT).await?;
    let shortstat = js_trim(&stat.stdout).to_string();
    let listed: Vec<String> = lost.iter().map(|l| format!("{} {}", l.chars().take(2).collect::<String>(), l.chars().skip(3).collect::<String>())).collect();
    let note = if shortstat.is_empty() { Note::FromGitStatus } else { Note::Shortstat { text: shortstat } };
    Ok(Some(Body::listed(Outcome::DiscardChanges { files: lost.len() as u64 }, listed, ctx.limits.list_max, vec![note])))
}

/// `measurePush(risk, ctx)`.
async fn measure_push(risk: &PosixRisk, args: &[String], ctx: &mut Ctx<'_>) -> Measured {
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let remote = positional.first().map(|s| s.as_str()).unwrap_or("origin").to_string();
    let spec = positional.get(1).map(|s| s.as_str()).unwrap_or("");
    let spec = spec.strip_prefix('+').unwrap_or(spec);
    let (mut source, branch) = match spec.split_once(':') {
        // `spec.split(":")` takes the first two fields.
        Some((s, b)) => (s.to_string(), b.split(':').next().unwrap_or("").to_string()),
        None => (spec.to_string(), spec.to_string()),
    };
    let mut branch = branch.strip_prefix("refs/heads/").unwrap_or(&branch).to_string();
    if branch.is_empty() || branch == "HEAD" {
        let head = ctx.exec(&["git", "rev-parse", "--abbrev-ref", "HEAD"], GIT_SHORT_TIMEOUT).await?;
        if head.no_dir {
            return Ok(None);
        }
        branch = js_trim(&head.stdout).to_string();
        source = "HEAD".into();
    }
    if source.is_empty() {
        source = "HEAD".into();
    }
    let reference = format!("{remote}/{branch}");
    // Deliberate difference: a revision that starts with `-` would reach `git log` as an option
    // (`--output=<file>` writes a file), so it is not measured.
    if source.starts_with('-') || reference.starts_with('-') {
        return Ok(Some(Body::failed(&risk.label(), "a revision that starts with '-' is not passed to git")));
    }
    let known = ctx.exec(&["git", "rev-parse", "--verify", "--quiet", &reference], GIT_SHORT_TIMEOUT).await?;
    if known.no_dir {
        return Ok(None);
    }
    if known.exit_code != 0 {
        return Ok(Some(Body::new(Outcome::ForcePushUnknownRef { reference: reference.clone() }, vec![Note::NoLocalCopy { reference }])));
    }
    let range = format!("{source}..{reference}");
    let log = ctx.exec(&["git", "log", "--oneline", "--no-decorate", &range], GIT_TIMEOUT).await?;
    let dropped: Vec<String> = log.stdout.split('\n').filter(|l| !l.is_empty()).map(String::from).collect();
    let n = dropped.len() as u64;
    let note = Note::PushBasis { reference: reference.clone(), source };
    Ok(Some(Body::listed(Outcome::ForcePush { reference, dropped: n }, dropped, ctx.limits.list_max, vec![note])))
}

/// A migration tool's status command and the selector of its pending lines.
pub type MigrationLister = (&'static [&'static str], fn(&str) -> Option<String>);

/// `MIGRATION_LISTERS[tool]`.
pub fn migration_lister(tool: MigrationTool) -> Option<MigrationLister> {
    fn django(l: &str) -> Option<String> {
        l.starts_with("[ ]").then(|| l.chars().skip(4).collect())
    }
    fn alembic(l: &str) -> Option<String> {
        l.contains("->").then(|| l.to_string())
    }
    fn rails(l: &str) -> Option<String> {
        // `/^\s*down\b/`
        let t = l.trim_start_matches(is_js_space);
        let after = t.strip_prefix("down")?;
        (!after.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')).then(|| js_trim(l).to_string())
    }
    fn prisma(l: &str) -> Option<String> {
        // `/^\s{2}\S/`
        let mut c = l.chars();
        let ok = c.next().is_some_and(is_js_space) && c.next().is_some_and(is_js_space) && c.next().is_some_and(|x| !is_js_space(x));
        ok.then(|| js_trim(l).to_string())
    }
    match tool {
        MigrationTool::Django => Some((&["python3", "manage.py", "showmigrations", "--plan"], django)),
        MigrationTool::Alembic => Some((&["alembic", "history", "-r", "current:head"], alembic)),
        MigrationTool::Rails => Some((&["bin/rails", "db:migrate:status"], rails)),
        MigrationTool::Prisma => Some((&["npx", "--no-install", "prisma", "migrate", "status"], prisma)),
        MigrationTool::Unknown => None,
    }
}

/// `measureMigrations(risk, ctx)`.
async fn measure_migrations(risk: &PosixRisk, tool: MigrationTool, ctx: &mut Ctx<'_>) -> Measured {
    let Some((argv, pending)) = migration_lister(tool) else {
        // The original asked a remote session for its host here; the probe also finds a missing
        // directory.
        let probe = ctx.exec(&["true"], GIT_SHORT_TIMEOUT).await?;
        if probe.no_dir {
            return Ok(None);
        }
        return Ok(Some(Body::new(Outcome::MigrationsUnknownTool, vec![Note::UnknownMigrationTool])));
    };
    let command = argv.join(" ");
    let label = risk.label();
    let run = match ctx.exec(argv, MIGRATIONS_TIMEOUT).await {
        Ok(r) => r,
        Err(_) => ExecOutput { exit_code: -1, ..ExecOutput::default() },
    };
    if run.no_dir {
        return Ok(None);
    }
    if run.exit_code != 0 {
        return Ok(Some(Body::new(Outcome::MigrationsListFailed { label }, vec![Note::ListerFailed { command }])));
    }
    let found: Vec<String> = run.stdout.split('\n').filter_map(pending).collect();
    let n = found.len() as u64;
    Ok(Some(Body::listed(Outcome::Migrations { label, pending: n }, found, ctx.limits.list_max, vec![Note::FromLister { command }])))
}

/// `measureRdpExec(item, allowed)`: one section per risk, measured by one script in the worker.
async fn measure_powershell(
    session: &str,
    origin: &str,
    command: &str,
    risks: &[PsRisk],
    exec: Option<&dyn PowerShellExecutor>,
    allowed: bool,
    limits: &Limits,
) -> Vec<Section> {
    let state = match exec {
        Some(e) => e.state().await,
        None => Err(Unavailable::NoSession),
    };
    let server = state.as_ref().ok().and_then(|s| s.server.clone()).or(Some(session.to_string()));
    if risks.is_empty() {
        return vec![section(origin.into(), server, command, Body::new(Outcome::Forced, vec![Note::NoRuleForced]))];
    }
    let plan = ps_measure_script(risks, limits);
    let mut sections: Vec<Section> = plan
        .parts
        .iter()
        .map(|p| {
            let title = format!("{origin} · {}", p.risk.label());
            if let PsRisk::Cloud(c) = &p.risk {
                return section(title, server.clone(), command, cloud_body(c));
            }
            let notes = match (&p.skip, &p.note) {
                (Some(skip), _) => vec![Note::PsSkip { skip: skip.clone() }],
                (None, Some(n)) => vec![n.clone()],
                (None, None) => vec![],
            };
            section(title, server.clone(), command, Body::new(Outcome::PsRisk { label: p.risk.label() }, notes))
        })
        .collect();
    let Some(script) = plan.script else {
        return sections;
    };
    // The original's order: too many fragments, no session state, pause, no worker.
    let blocked = if !allowed {
        Some(Unavailable::TooManyFragments)
    } else {
        match &state {
            Err(u) => Some(u.clone()),
            Ok(s) if s.paused => Some(Unavailable::HumanInControl),
            Ok(s) if !s.worker => Some(Unavailable::WorkerNotRunning),
            Ok(_) => None,
        }
    };
    let measured = |sections: &mut Vec<Section>, f: &dyn Fn(usize, &mut Section)| {
        for (i, s) in sections.iter_mut().enumerate() {
            if plan.parts[i].code.is_some() {
                f(i, s);
            }
        }
    };
    if let Some(why) = blocked {
        measured(&mut sections, &|_, s| s.notes = vec![Note::PsUnavailable { why: why.clone() }]);
        return sections;
    }
    let exec = exec.expect("state is Ok only with an executor");
    let run = exec.run(&script, POWERSHELL_TIMEOUT).await;
    let failure = match &run {
        Err(ExecError::Unavailable(u)) => Some(Note::PsUnavailable { why: u.clone() }),
        Err(ExecError::Failed(reason)) => Some(Note::PsRunFailed { code: -1, reason: cut(reason, 300) }),
        Ok(out) if out.exit_code != 0 && !out.stdout.contains("__BR") => {
            let reason: Vec<&str> = out.stderr.split('\n').filter(|l| !l.trim().is_empty()).take(2).collect();
            let reason = if reason.is_empty() { "no output".to_string() } else { reason.join(" ") };
            Some(Note::PsRunFailed { code: out.exit_code, reason })
        }
        Ok(_) => None,
    };
    if let Some(note) = failure {
        measured(&mut sections, &|_, s| s.notes = vec![note.clone()]);
        return sections;
    }
    let stdout = run.map(|o| o.stdout).unwrap_or_default();
    measured(&mut sections, &|i, s| {
        let read = read_ps_measure(i, &plan.parts[i].risk, &stdout, plan.parts[i].note.clone(), limits);
        s.outcome = read.outcome;
        s.items = read.items;
        s.more = read.more;
        s.notes = read.notes;
    });
    sections
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_keeps_only_the_dry_run() {
        let a = |v: &[&str]| clean_dry_run_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&["-fdx"]), ["git", "clean", "-n", "-dx", "--"]);
        assert_eq!(a(&["-f", "--force", "-e", "*.log", "src"]), ["git", "clean", "-n", "-e", "*.log", "--", "src"]);
        assert_eq!(a(&["-ffq", "--exclude=x", "-ex", "--", "a", "-b"]), ["git", "clean", "-n", "--exclude=x", "-ex", "--", "a", "-b"]);
        assert_eq!(a(&["-i"]), ["git", "clean", "-n", "--"]);
    }

    #[test]
    fn migration_listers() {
        let (_, rails) = migration_lister(MigrationTool::Rails).unwrap();
        assert_eq!(rails("   down    20240101000000  Create users").as_deref(), Some("down    20240101000000  Create users"));
        assert_eq!(rails("  downgrade"), None);
        assert_eq!(rails("   up     20240101000000  x"), None);
        let (_, prisma) = migration_lister(MigrationTool::Prisma).unwrap();
        assert_eq!(prisma("  20240101_init").as_deref(), Some("20240101_init"));
        assert_eq!(prisma("   x"), None);
        let (_, django) = migration_lister(MigrationTool::Django).unwrap();
        assert_eq!(django("[ ]  app.0002_x").as_deref(), Some(" app.0002_x"));
        assert!(migration_lister(MigrationTool::Unknown).is_none());
    }
}
