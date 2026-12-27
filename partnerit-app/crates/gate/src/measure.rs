//! Which measurements a hold gets, and running them into a [`Report`]. Port of `measureAll`,
//! `sectionFor`, `measureLocal`, `measureTmux`, `measure`, `measureForced`, `measureRm`,
//! `measureGit`, `measurePush`, `measureMigrations` and `measureRdpExec`
//! of blast-radius (`blast-radius.mjs:1069-1456`, `1745-1786`).
//!
//! A measurement never fails the hold: whatever goes wrong is reported in its section, and the
//! person decides anyway.

use std::collections::HashSet;

use partnerit_classify::cloud::{CloudRisk, CloudTool};
use partnerit_classify::indirect::PLACEHOLDER;
use partnerit_classify::posix::{push_words, MigrationTool, PosixRisk};
use partnerit_classify::powershell::PsRisk;
use partnerit_classify::shell::is_js_space;

use crate::exec::{ExecError, ExecOutput, PosixCommand, PosixExecutor, PowerShellExecutor, OUTPUT_CAP};
use crate::format::cut;
use crate::git::GIT_REFUSED;
use crate::kube::{measure_kubectl, Place};
use crate::limits::{Limits, GIT_SHORT_TIMEOUT, GIT_TIMEOUT, POWERSHELL_TIMEOUT, RM_TIMEOUT};
use crate::powershell::{ps_measure_command, read_ps_measure};
use crate::remote::{find_dry_run_args, find_script, rm_script};
use crate::report::{CloudSkip, ClusterDoubt, Note, Outcome, Report, Section, Unavailable, UnmeasuredAction};

/// One held fragment (the original's `item`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldItem {
    /// A command line of the agent's own shell (the local hook): the risks of
    /// [`partnerit_classify::guard::assess_local_in`], measured by the local executor (PowerShell and `cmd` commands, and
    /// those of cloud tools other than `kubectl`, are not measured).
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
    /// Whether the person knows this configuration file of `kubectl` on this machine. `kubectl` starts the credential plugin that a
    /// file names, so a held command with another file is not measured.
    fn knows_kubeconfig(&self, _file: &str) -> bool {
        false
    }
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

/// A cluster or cloud command: what the command line itself names and which context, namespace or profile it acts in. This
/// part uses no budget and no executor. Of these commands only `kubectl` is measured ([`measure_cloud`]), as the owner decided on
/// 2026-12-27; `reason` says why this one is not.
fn cloud_body(risk: &CloudRisk, reason: Option<CloudSkip>) -> Body {
    let mut notes: Vec<Note> = risk.warning.iter().map(|w| Note::CloudWarning { about: w.name().into() }).collect();
    notes.extend(risk.scopes.iter().map(|(scope, value)| Note::CloudScope { scope: scope.name().into(), value: value.clone() }));
    notes.push(Note::CloudUnmeasured { preview: risk.preview.clone(), reason });
    Body { outcome: Outcome::Cloud { label: risk.label(), effect: risk.effect.name().into(), place: None, measured: None }, items: risk.objects.clone(), more: 0, notes }
}

/// [`cloud_body`] with the answer of the cluster for a `kubectl` command ([`crate::kube`]). Each command that runs for it uses one unit
/// of the budget.
async fn measure_cloud(line: &str, risk: &CloudRisk, exec: Option<(&dyn PosixExecutor, Place)>, known: &(dyn Fn(&str) -> bool + Sync), budget: &mut Budget, limits: &Limits) -> Body {
    if risk.tool != CloudTool::Kubectl {
        return cloud_body(risk, Some(CloudSkip::OtherTool));
    }
    let Some((exec, place)) = exec else { return cloud_body(risk, Some(CloudSkip::Failed)) };
    match measure_kubectl(line, risk, exec, place, known, &mut || budget.take()).await {
        Err(why) => cloud_body(risk, Some(why)),
        Ok(found) => {
            let mut body = cloud_body(risk, None);
            body.notes.pop();
            body.notes.extend(found.notes);
            if let Outcome::Cloud { measured, .. } = &mut body.outcome {
                *measured = Some(found.count);
            }
            Body::listed(body.outcome, found.names, limits.list_max, body.notes)
        }
    }
}

/// A PowerShell or `cmd` command of the agent's own shell. The local executor runs POSIX commands and the measurement script
/// needs the worker of a remote desktop session, so nothing is measured and the section says so. Also a line that could not be
/// read.
fn unmeasured(title: &str) -> Body {
    Body::new(Outcome::Failed { title: title.into() }, vec![Note::NoRule])
}

/// The sections of the cluster and cloud commands among `risks`, without a measurement, so the local hook can tell the
/// agent about them at once, while the rest of the command is still being measured.
pub fn cloud_report(command: &str, risks: &[PosixRisk]) -> Report {
    let clouds = risks.iter().filter_map(|r| match r {
        PosixRisk::Cloud(c) => Some(section(r.label(), None, command, cloud_body(c, None))),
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
    pub doubt: Option<ClusterDoubt>,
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
        section.notes.insert(0, Note::CloudCluster { cluster: name.cluster.clone(), systems: name.systems.clone(), production: name.production, doubt: name.doubt, account: name.account });
    }
}

fn too_many(title: &str) -> Body {
    Body::new(Outcome::TooManyFragments { title: title.into() }, vec![Note::TooManyFragments])
}

/// `measureAll(hold)`: one section per risk (per item for a forced command without risks), the
/// first `measure_max` of them measured. A local or remote POSIX risk uses one unit of the budget,
/// a PowerShell item one unit for its whole script, an unmeasured item none.
pub async fn measure_all<E: Executors + Sync + ?Sized>(items: &[HoldItem], executors: &E, limits: &Limits) -> Report {
    let mut sections = Vec::new();
    let mut budget = Budget(limits.measure_max);
    for item in items {
        match item {
            HoldItem::Local { command, risks } => {
                for risk in risks {
                    let title = risk.label();
                    let body = if let PosixRisk::Cloud(c) = risk {
                        measure_cloud(command, c, executors.local().map(|e| (e, Place::Local)), &|f| executors.knows_kubeconfig(f), &mut budget, limits).await
                    } else if let PosixRisk::PowerShell(_) | PosixRisk::Unread = risk {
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
                        (measure_cloud(command, c, executors.remote_posix(session).map(|e| (e, Place::Session)), &|_| false, &mut budget, limits).await, None)
                    } else if let PosixRisk::Unread = risk {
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
        if out.exit_code == GIT_REFUSED && argv.first() == Some(&"git") {
            return Err(ExecError::Failed(js_trim(&out.stderr).to_string()));
        }
        // Git before 2.0 takes no empty value from `-c` when a filter is to be switched off, and does nothing then.
        if out.exit_code == 128 && argv.first() == Some(&"git") && out.stderr.contains("unable to parse command-line config") {
            return Err(ExecError::Failed("this git is too old to run without the content filters of the repository".into()));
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
        PosixRisk::GitPushDelete { args, .. } => measure_push_delete(risk, args, ctx).await,
        PosixRisk::GitClean { args, .. } => measure_clean(args, ctx).await,
        PosixRisk::GitResetHard { .. } | PosixRisk::GitCheckoutAll { .. } => measure_discard(risk, ctx).await,
        // Measured before ([`measure_cloud`]).
        PosixRisk::Cloud(c) => Ok(Some(cloud_body(c, Some(CloudSkip::Failed)))),
        PosixRisk::FindDelete { args, .. } => measure_find_delete(risk, args, ctx).await,
        PosixRisk::PowerShell(_) | PosixRisk::Unread => Ok(Some(unmeasured(&risk.label()))),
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
    let numbers: Option<Vec<u64>> = lines.first().and_then(|head| head.split(' ').map(|x| x.trim().parse().ok()).collect());
    // Deliberate difference: the original read a missing answer as four zeros, "delete nothing".
    let Some(&[files, bytes, found, capped, unseen]) = numbers.as_deref() else {
        let reason = cut(js_trim(&run.stderr), 200);
        return Ok(Some(Body::failed(&risk.label(), if reason.is_empty() { "the count did not finish" } else { &reason })));
    };
    let (capped, unseen) = (capped != 0, unseen != 0);
    if unseen && files == 0 {
        return Ok(Some(Body::new(Outcome::RemoveDynamicPath { label: risk.label() }, vec![Note::PathsUnseen { targets: targets.to_vec() }])));
    }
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
    if unseen {
        notes.push(Note::CountIncomplete);
    }
    Ok(Some(Body { outcome: Outcome::RemoveFiles { files, bytes, capped_at: capped.then_some(ctx.limits.count_max) }, items: rest, more, notes }))
}

/// `find … -delete` (the port's own, job-8vg.55): the same `find`, which prints instead ([`find_dry_run_args`]), with the numbers of
/// `rm`.
async fn measure_find_delete(risk: &PosixRisk, args: &[String], ctx: &mut Ctx<'_>) -> Measured {
    let Some((find, paths)) = find_dry_run_args(args) else {
        return Ok(Some(unmeasured(&risk.label())));
    };
    let dynamic: Vec<String> = find.iter().filter(|t| t.contains('$') || t.contains('`')).cloned().collect();
    if !dynamic.is_empty() {
        return Ok(Some(Body::new(Outcome::RemoveDynamicPath { label: risk.label() }, vec![Note::DynamicPath { paths: dynamic }])));
    }
    // Whether the shell expands these is not known here, as the quotes around them are gone.
    if paths.iter().any(|p| p.contains(['*', '?', '[', '{'])) || paths.iter().any(|p| p.starts_with('~') && p != "~" && !p.starts_with("~/")) {
        return Ok(Some(Body::new(Outcome::RemoveDynamicPath { label: risk.label() }, vec![Note::PathsUnseen { targets: paths }])));
    }
    let script = find_script(ctx.limits);
    let mut argv = vec!["bash", "-c", script.as_str(), "partnerit-gate"];
    argv.extend(find.iter().map(String::as_str));
    let run = ctx.exec(&argv, RM_TIMEOUT).await?;
    if run.no_dir {
        return Ok(None);
    }
    let lines: Vec<&str> = run.stdout.split('\n').filter(|l| !l.is_empty()).collect();
    let numbers: Option<Vec<u64>> = lines.first().and_then(|head| head.split(' ').map(|x| x.trim().parse().ok()).collect());
    let Some(&[files, bytes, directories, capped, unseen]) = numbers.as_deref() else {
        let reason = cut(js_trim(&run.stderr), 200);
        return Ok(Some(Body::failed(&risk.label(), if reason.is_empty() { "the count did not finish" } else { &reason })));
    };
    let (capped, unseen) = (capped != 0, unseen != 0);
    let mut notes = vec![Note::Paths { targets: paths.clone() }];
    if files == 0 && directories == 0 {
        return Ok(Some(if unseen {
            Body::new(Outcome::RemoveDynamicPath { label: risk.label() }, vec![Note::PathsUnseen { targets: paths }])
        } else {
            Body::new(Outcome::RemoveNothing { targets: paths }, Vec::new())
        }));
    }
    if capped {
        notes.push(Note::CountCapped { limit: ctx.limits.count_max });
    }
    if unseen {
        notes.push(Note::CountIncomplete);
    }
    if files == 0 {
        return Ok(Some(Body::new(Outcome::RemoveEmptyPaths { paths: directories }, notes)));
    }
    let items: Vec<String> = lines.iter().skip(1).map(|l| l.strip_prefix("./").unwrap_or(l).to_string()).collect();
    let more = if capped { 0 } else { files.saturating_sub(items.len() as u64) };
    Ok(Some(Body { outcome: Outcome::RemoveFiles { files, bytes, capped_at: capped.then_some(ctx.limits.count_max) }, items, more, notes }))
}

/// The dry run of a `git clean`: only the options that choose what is listed (`-d`, `-x`, `-X`, `--exclude`) are passed on,
/// each in a form that takes no other word, a doubled `--force` (without it git does not list another repository inside this
/// one, which the command removes), then `-n` as the last option, then `--` and the paths.
///
/// Deliberate difference: the original passed on every other letter and `-e` with the word behind it, so a word of the command
/// could take the place of `--` and what followed was read as options.
pub fn clean_dry_run_args(args: &[String]) -> Vec<String> {
    let mut out = vec!["git".to_string(), "clean".into()];
    let mut paths = Vec::new();
    let mut forced = 0;
    let mut words = args.iter();
    while let Some(a) = words.next() {
        if a == "--" {
            paths.extend(words.by_ref().cloned());
        } else if let Some(long) = a.strip_prefix("--") {
            // `--exclude`, also abbreviated; the other long options (`--force`, `--no-dry-run`) choose nothing.
            let (name, value) = long.split_once('=').map_or((long, None), |(name, value)| (name, Some(value.to_string())));
            if !name.is_empty() && "force".starts_with(name) {
                forced += 1;
            } else if !name.is_empty() && "exclude".starts_with(name) {
                out.push(format!("--exclude={}", value.or_else(|| words.next().cloned()).unwrap_or_default()));
            }
        } else if let Some(letters) = a.strip_prefix('-').filter(|l| !l.is_empty()) {
            // The letters end at `e`, which takes the rest of the word or the next word as its pattern.
            let (own, pattern) = letters.split_once('e').map_or((letters, None), |(own, pattern)| (own, Some(pattern)));
            forced += own.matches('f').count();
            out.extend(own.chars().filter(|c| matches!(c, 'd' | 'x' | 'X')).map(|c| format!("-{c}")));
            if let Some(pattern) = pattern {
                let pattern = if pattern.is_empty() { words.next().cloned().unwrap_or_default() } else { pattern.to_string() };
                out.push(format!("--exclude={pattern}"));
            }
        } else {
            paths.push(a.clone());
        }
    }
    if forced > 1 {
        out.push("-ff".into());
    }
    out.push("-n".into());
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

/// `measureGit` for `git reset --hard` and `git checkout`/`git restore` of the whole tree. `git checkout --force` throws staged
/// changes away too, like a reset.
///
/// Deliberate differences: git runs without the programs of the repository ([`crate::git`]), so two answers of the original are
/// not known here, and the section says so: which files with a content filter are changed, and what a command that also resets
/// the submodules discards in them. Without `--recurse-submodules` the command leaves the changes inside a submodule alone, so
/// a submodule with such changes is no longer counted.
async fn measure_discard(risk: &PosixRisk, ctx: &mut Ctx<'_>) -> Measured {
    let reset = matches!(risk, PosixRisk::GitResetHard { .. }) || risk.label().ends_with("--force");
    let status = ctx.exec(&["git", "status", "--porcelain", "--ignore-submodules=dirty"], GIT_TIMEOUT).await?;
    if status.no_dir {
        return Ok(None);
    }
    if status.exit_code != 0 {
        return Ok(Some(Body::new(Outcome::NotARepository { label: risk.label() }, vec![Note::CommandError { text: cut(js_trim(&status.stderr), 200) }])));
    }
    let settings = ctx.exec(&["git", "config", "--get-regexp", r"^(filter\..*\.(clean|process)|submodule\.(recurse|.*\.url))$"], GIT_SHORT_TIMEOUT).await?;
    if discards_in_submodules(risk, &settings.stdout) {
        return Ok(Some(Body::failed(&risk.label(), "the command also discards the changes inside submodules, which are not measured")));
    }
    let rows: Vec<&str> = status.stdout.split('\n').filter(|l| l.chars().count() > 3 && !l.starts_with("??")).collect();
    let modified = |l: &&str| l.chars().nth(1) == Some('M');
    if settings.stdout.lines().any(|l| l.starts_with("filter.")) && rows.iter().any(modified) {
        let filtered = ctx.exec(&["git", "status", "--porcelain", "--ignore-submodules=dirty", "--", ":(top,exclude,attr:!filter)"], GIT_TIMEOUT).await?;
        // (Git before 2.13 does not know `attr`.)
        if filtered.exit_code != 0 {
            return Ok(Some(Body::failed(&risk.label(), "the repository has content filters, which are not run before the decision")));
        }
        // (Not their names: a reason is not redacted like the list.)
        let files = filtered.stdout.split('\n').filter(modified).count();
        if files > 0 {
            return Ok(Some(Body::failed(&risk.label(), &format!("whether {} changed is decided by a content filter, which is not run before the decision", if files == 1 { "1 file is".to_string() } else { format!("{files} files are") }))));
        }
    }
    // `git checkout -- .` keeps staged changes: only rows with a worktree change count.
    let lost: Vec<&str> = if reset { rows } else { rows.into_iter().filter(|l| l.chars().nth(1) != Some(' ')).collect() };
    let stat = ctx.exec(&["git", "diff", "--shortstat", "--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty", if reset { "HEAD" } else { "--" }], GIT_TIMEOUT).await?;
    let shortstat = js_trim(&stat.stdout).to_string();
    let listed: Vec<String> = lost.iter().map(|l| format!("{} {}", l.chars().take(2).collect::<String>(), l.chars().skip(3).collect::<String>())).collect();
    let note = if shortstat.is_empty() { Note::FromGitStatus } else { Note::Shortstat { text: shortstat } };
    Ok(Some(Body::listed(Outcome::DiscardChanges { files: lost.len() as u64 }, listed, ctx.limits.list_max, vec![note])))
}

/// Whether the command acts inside submodules too: by an option or by `submodule.recurse`, when the repository has one.
/// `settings` is what `git config --get-regexp` lists; its last value of a name counts.
fn discards_in_submodules(risk: &PosixRisk, settings: &str) -> bool {
    let (PosixRisk::GitResetHard { args, .. } | PosixRisk::GitCheckoutAll { args, .. }) = risk else { return false };
    let own = args.iter().rev().find_map(|a| match a.split_once('=').map_or((a.as_str(), ""), |(name, value)| (name, value)) {
        (name, value) if name.len() > 4 && "--recurse-submodules".starts_with(name) => Some(value != "no"),
        (name, _) if name.len() > 7 && "--no-recurse-submodules".starts_with(name) => Some(false),
        _ => None,
    });
    let configured = || {
        let last = settings.lines().rev().find_map(|l| l.strip_prefix("submodule.recurse"));
        last.is_some_and(|value| !matches!(value.trim().to_ascii_lowercase().as_str(), "false" | "no" | "off" | "0"))
    };
    settings.lines().any(|l| l.starts_with("submodule.") && !l.starts_with("submodule.recurse")) && own.unwrap_or_else(configured)
}

/// `measurePush(risk, ctx)`.
async fn measure_push(risk: &PosixRisk, args: &[String], ctx: &mut Ctx<'_>) -> Measured {
    // (Deliberate difference: the original takes the value of an option, `-o ci.skip`, for the remote.)
    let words = push_words(args);
    let positional = &words.positional;
    // Deliberate difference: only one branch is measured, so a push of several does not get the answer for the first of them.
    if positional.len() > 2 || positional.iter().skip(1).any(|spec| spec.contains('*')) || words.all || words.mirror {
        return Ok(Some(Body::failed(&risk.label(), "the push names several branches")));
    }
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
    if log.exit_code != 0 {
        return Ok(Some(Body::failed(&risk.label(), &cut(js_trim(&log.stderr), 200))));
    }
    let dropped: Vec<String> = log.stdout.split('\n').filter(|l| !l.is_empty()).map(String::from).collect();
    let n = dropped.len() as u64;
    let note = Note::PushBasis { reference: reference.clone(), source };
    Ok(Some(Body::listed(Outcome::ForcePush { reference, dropped: n }, dropped, ctx.limits.list_max, vec![note])))
}

/// How many of the deleted refs are counted one by one: each is a command, in a remote session a visible line.
const COUNTED_REFS: usize = 5;

/// `git push --delete`, `:branch`, `--prune`, `--mirror` (job-r6n0; the original holds no deletion). Only what is here is read,
/// as for a force push: the remote-tracking branches of the last fetch tell which commits go with a branch. The state of a tag
/// on the remote is kept nowhere here.
async fn measure_push_delete(risk: &PosixRisk, args: &[String], ctx: &mut Ctx<'_>) -> Measured {
    let words = push_words(args);
    // Which remote is meant without a name is in the settings of the branch. An address may hold a password, and the branches of
    // one are not kept here.
    let remote = words.positional.first().or(words.repo.as_ref()).map_or("", String::as_str);
    let unnamed = remote.is_empty() || remote.contains([':', '@']) || remote.starts_with(['/', '.', '~', '+']);
    let shown = if unnamed { "the remote" } else { remote }.to_string();
    let mut names = words.deleted();
    let told = |name: &String| !name.contains(['$', '`', '{', '*', '?', '[']);
    // `--prune` and `--mirror` delete what has no counterpart here; that is known for branches pushed under their own names.
    let specs = words.positional.get(1..).unwrap_or_default();
    let own_names = |s: &String| matches!(s.trim_start_matches('+'), "refs/heads/*" | "refs/heads/*:refs/heads/*");
    let sweeps = words.mirror || words.prune;
    let known_sweep = words.mirror || words.all || (!specs.is_empty() && specs.iter().all(own_names));
    if unnamed || !told(&shown) || !names.iter().all(told) || if sweeps { !known_sweep } else { names.is_empty() } {
        return Ok(Some(Body::new(Outcome::PushDeleteUnknown { remote: shown }, vec![Note::DeleteRefsUnknown])));
    }
    let tracking = format!("refs/remotes/{remote}/");
    let mut list = vec!["git", "for-each-ref", "--format=%(refname)", tracking.as_str()];
    if sweeps {
        list.push("refs/heads/");
    }
    let listed = ctx.exec(&list, GIT_TIMEOUT).await?;
    if listed.no_dir {
        return Ok(None);
    }
    if listed.exit_code != 0 {
        return Ok(Some(Body::new(Outcome::NotARepository { label: risk.label() }, vec![Note::CommandError { text: cut(js_trim(&listed.stderr), 200) }])));
    }
    // (A list that was cut would make branches out of nothing disappear.)
    if listed.stdout.len() >= OUTPUT_CAP || listed.timed_out_after_secs.is_some() {
        return Ok(Some(Body::failed(&risk.label(), "the repository has too many branches to list")));
    }
    let refs: HashSet<&str> = listed.stdout.lines().collect();
    if sweeps {
        let mut gone: Vec<&str> = refs.iter().filter_map(|r| r.strip_prefix(tracking.as_str())).filter(|b| *b != "HEAD").collect();
        if gone.is_empty() {
            return Ok(Some(Body::new(Outcome::PushDeleteUnknown { remote: shown }, vec![Note::DeleteRefsUnknown])));
        }
        gone.retain(|b| !refs.contains(format!("refs/heads/{b}").as_str()));
        gone.sort_unstable();
        names.extend(gone.into_iter().map(String::from));
    }
    let mut seen = HashSet::new();
    names.retain_mut(|n| {
        if let Some(short) = n.strip_prefix("refs/heads/") {
            *n = short.into();
        }
        seen.insert(n.clone())
    });
    let here = |name: &str| refs.contains(format!("{tracking}{name}").as_str());
    let branches: Vec<&str> = names.iter().map(String::as_str).filter(|n| here(n)).collect();
    // The commits of `of` that no remote-tracking branch has once all the deleted ones are gone. (`HEAD` of the remote is
    // another name of one of them.)
    let mut without = vec!["--not".to_string(), format!("--exclude={remote}/HEAD")];
    without.extend(branches.iter().map(|b| format!("--exclude={remote}/{b}")));
    without.push("--remotes".into());
    let mut items = Vec::new();
    let mut lost = None;
    for name in &names {
        items.push(if !here(name) {
            let why = if name.starts_with("refs/tags/") { "the state of a tag on the remote is not kept here" } else { "no local copy of such a branch" };
            format!("{name}: commits not known ({why})")
        } else if branches.len() > COUNTED_REFS {
            name.clone()
        } else {
            let n = commits_only_in(&[name], &tracking, &without, ctx).await?;
            if branches.len() == 1 {
                lost = n;
            }
            match n {
                None => format!("{name}: commits not known"),
                Some(0) => format!("{name}: every commit is on another known remote branch"),
                Some(1) => format!("{name}: 1 commit on no other known remote branch"),
                Some(n) => format!("{name}: {n} commits on no other known remote branch"),
            }
        });
    }
    if branches.len() > 1 {
        lost = commits_only_in(&branches, &tracking, &without, ctx).await?;
    }
    if branches.len() < names.len() {
        lost = None;
    }
    let name = if let [only] = names.as_slice() { Some(only.clone()) } else { None };
    let mut notes = vec![Note::DeleteBasis { remote: shown.clone() }];
    if words.mirror {
        notes.push(Note::MirrorDeletes);
    }
    Ok(Some(Body::listed(Outcome::PushDelete { remote: shown, name, refs: names.len() as u64, lost }, items, ctx.limits.list_max, notes)))
}

/// How many commits the branches have that are in none of `without`; `None` when git does not say.
async fn commits_only_in(branches: &[&str], tracking: &str, without: &[String], ctx: &mut Ctx<'_>) -> Result<Option<u64>, ExecError> {
    let refs: Vec<String> = branches.iter().map(|b| format!("{tracking}{b}")).collect();
    let argv: Vec<&str> = ["git", "rev-list", "--count"].into_iter().chain(refs.iter().map(String::as_str)).chain(without.iter().map(String::as_str)).collect();
    let out = ctx.exec(&argv, GIT_TIMEOUT).await?;
    Ok(if out.exit_code == 0 { js_trim(&out.stdout).parse().ok() } else { None })
}

/// The command that lists the pending migrations of a tool.
pub fn migration_status(tool: MigrationTool) -> Option<&'static str> {
    match tool {
        MigrationTool::Django => Some("python3 manage.py showmigrations --plan"),
        MigrationTool::Alembic => Some("alembic history -r current:head"),
        MigrationTool::Rails => Some("bin/rails db:migrate:status"),
        MigrationTool::Prisma => Some("npx --no-install prisma migrate status"),
        MigrationTool::Unknown => None,
    }
}

/// `measureMigrations(risk, ctx)`.
///
/// Deliberate difference: the original ran the status command of the tool and listed what is pending. That command loads the
/// settings and the code of the project (`manage.py`, `env.py`, `config/application.rb`), which may do anything, before a person
/// has decided. The person is told the command instead.
async fn measure_migrations(risk: &PosixRisk, tool: MigrationTool, ctx: &mut Ctx<'_>) -> Measured {
    // The original asked a remote session for its host here; the probe also finds a missing directory.
    let probe = ctx.exec(&["true"], GIT_SHORT_TIMEOUT).await?;
    if probe.no_dir {
        return Ok(None);
    }
    Ok(Some(match migration_status(tool) {
        Some(command) => Body::new(Outcome::MigrationsNotListed { label: risk.label() }, vec![Note::StatusCommand { command: command.into() }]),
        None => Body::new(Outcome::MigrationsUnknownTool, vec![Note::UnknownMigrationTool]),
    }))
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
    let plan = ps_measure_command(command, risks, limits);
    let mut sections: Vec<Section> = plan
        .parts
        .iter()
        .map(|p| {
            let title = format!("{origin} · {}", p.risk.label());
            if let PsRisk::Cloud(c) = &p.risk {
                let why = if c.tool == CloudTool::Kubectl { CloudSkip::RemoteDesktop } else { CloudSkip::OtherTool };
                return section(title, server.clone(), command, cloud_body(c, Some(why)));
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
        assert_eq!(a(&["-fdx"]), ["git", "clean", "-d", "-x", "-n", "--"]);
        assert_eq!(a(&["-f", "--force", "-e", "*.log", "src"]), ["git", "clean", "--exclude=*.log", "-ff", "-n", "--", "src"]);
        assert_eq!(a(&["-ffq", "--exclude=x", "-ex", "--", "a", "-b"]), ["git", "clean", "--exclude=x", "--exclude=x", "-ff", "-n", "--", "a", "-b"]);
        assert_eq!(a(&["-i"]), ["git", "clean", "-n", "--"]);
        // Whatever stands where, the last option is `-n` and what follows `--` is a path.
        assert_eq!(a(&["-fde", ".", "--", "--no-dry-run", "-f"]), ["git", "clean", "-d", "--exclude=.", "-n", "--", "--no-dry-run", "-f"]);
        assert_eq!(a(&["-fde", "--", "--no-dry-run", "-f"]), ["git", "clean", "-d", "--exclude=--", "-ff", "-n", "--"]);
        assert_eq!(a(&["-fdenx"]), ["git", "clean", "-d", "--exclude=nx", "-n", "--"]);
        assert_eq!(a(&["--excl", "-f", "--no-dry-run", "x"]), ["git", "clean", "--exclude=-f", "-n", "--", "x"]);
        assert_eq!(a(&["-fd", "-e"]), ["git", "clean", "-d", "--exclude=", "-n", "--"]);
    }

    #[test]
    fn migrations_name_their_status_command() {
        assert_eq!(migration_status(MigrationTool::Rails), Some("bin/rails db:migrate:status"));
        assert_eq!(migration_status(MigrationTool::Unknown), None);
    }
}
