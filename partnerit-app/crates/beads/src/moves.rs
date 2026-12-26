//! Changing the prefix of a database and moving issues from one database to another, without losing the old
//! identifiers.
//!
//! # Former identifiers
//!
//! Next to the prefix record every database keeps `partnerit-aliases.json`:
//!
//! ```json
//! { "format": 1,
//!   "ids": { "old-3f2": { "id": "new-3f2" }, "gone-9a1": { "id": "other-9a1", "system": "<uuid of the system>" } },
//!   "prefixes": ["old"] }
//! ```
//!
//! `ids` maps an identifier that no longer names an issue of this database to the identifier it has now, in this
//! database (a renamed prefix) or in the database of another system (`system`; an issue that was moved). `prefixes`
//! lists the earlier prefixes of the database. The file is written atomically **before** the old identifiers
//! disappear, so an interruption never leaves an issue without a way to find it.
//!
//! [`Beads::resolve_id`] follows the chain to its end (renamed, moved, renamed again), never loops, and lets a live
//! identifier win over an alias: when a prefix returns to an earlier value the identifiers are live again.
//!
//! # A rename
//!
//! `bd rename-prefix` renames the identifiers and the links between the issues of the whole database. It does not
//! rewrite free text (a description that names another issue keeps the old identifier, which still resolves).
//! The events of the journal are a deletion of each old identifier and a creation of each new one, so the upload
//! needs nothing special.
//!
//! # A move
//!
//! [`Beads::move_issues`] holds the write locks of both databases and goes through these steps, each of which can
//! be interrupted (a journal file `<root>/moves/<id>.json` says how far it got):
//!
//! 1. the journal is written;
//! 2. the issues are copied to the target database with their text, comments, state, labels and the links among the
//!    moved issues, under new identifiers that carry the prefix of the target;
//! 3. the copy is verified (count, title, state, labels, comments, links) and undone when it differs;
//! 4. the aliases of the source are written;
//! 5. the caller's switch happens (the registry, in the application);
//! 6. the caller carries the rest over (the notes);
//! 7. the issues are deleted from the source and the journal is removed.
//!
//! [`Beads::recover_interrupted`] finishes a move whose switch had happened and undoes one whose switch had not.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::PoisonError,
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    db::{atomic_write, ok_or_failed, read_meta, Beads, Database, Meta, META_FILE, PREFIX_LOCK},
    error::{io_err, Error, Result},
    target::{validate_prefix, Target},
};

pub(crate) const ALIASES_FILE: &str = "partnerit-aliases.json";
const PENDING_FILE: &str = "partnerit-pending.json";
const MOVES_DIR: &str = "moves";

/// Where an issue identifier that is no longer live leads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Former {
    /// The identifier now.
    pub id: String,
    /// The system whose database holds it; `None` for the same database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Aliases {
    #[serde(default)]
    format: u32,
    #[serde(default)]
    ids: BTreeMap<String, Former>,
    #[serde(default)]
    prefixes: BTreeSet<String>,
}

fn load_aliases(dir: &Path) -> Aliases {
    fs::read(dir.join(ALIASES_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_aliases(dir: &Path, aliases: &Aliases) -> Result<()> {
    let mut a = aliases.clone();
    a.format = 1;
    if a.ids.is_empty() && a.prefixes.is_empty() {
        let _ = fs::remove_file(dir.join(ALIASES_FILE));
        return Ok(());
    }
    atomic_write(&dir.join(ALIASES_FILE), &serde_json::to_vec_pretty(&a).expect("aliases"))
}

/// Where an identifier given by an agent or the person leads now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The database that holds the issue now.
    pub target: Target,
    /// Its identifier there.
    pub id: String,
    /// The identifier given was a former one.
    pub changed: bool,
    /// The issue is in another database than the one asked.
    pub moved: bool,
}

/// How far a move got; for [`MovePlan::stop_after`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveStep {
    Journal,
    Copied,
    Verified,
    Aliased,
    Switched,
    CarriedOver,
}

/// What [`Beads::move_issues`] is to move.
#[derive(Debug, Clone)]
pub struct MovePlan {
    pub from: Target,
    pub to: Target,
    /// The prefix the target database has or gets.
    pub to_prefix: String,
    /// The identifiers (in the source) of the issues to move.
    pub ids: Vec<String>,
    /// What the caller needs to recognise its own part of the move after a restart; kept in the journal as given.
    pub payload: Value,
    /// For tests: stop with an error right after this step, leaving everything as it is (an interruption).
    pub stop_after: Option<MoveStep>,
}

/// What a move did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MoveOutcome {
    /// Old identifier and new one, in the order of the plan.
    pub pairs: Vec<(String, String)>,
    /// Issues that stay in the source and were linked to a moved one: (staying id, old id of the moved one).
    pub left_links: Vec<(String, String)>,
    /// Links from moved issues to issues that stay: (new id of the moved one, id that stays).
    pub lost_links: Vec<(String, String)>,
}

/// The caller's part of a move (the registry and the notes in the application).
pub trait MoveSteps {
    /// Whether the switch of `payload` has happened.
    fn switched(&self, payload: &Value) -> bool;
    /// Makes the switch; an error undoes the copy.
    fn switch(&self, payload: &Value) -> std::result::Result<(), String>;
    /// What follows the switch; repeatable. An error leaves the move to be finished by [`Beads::recover_interrupted`].
    fn carry_over(&self, payload: &Value) -> std::result::Result<(), String>;
}

#[derive(Debug, Serialize, Deserialize)]
struct MoveJournal {
    format: u32,
    from: String,
    to: String,
    to_prefix: String,
    /// The move made the target database; undoing it removes the database again.
    #[serde(default)]
    created_target: bool,
    pairs: Vec<(String, String)>,
    payload: Value,
    /// `copying`, `copied`, `switched`
    phase: String,
}

fn failed(what: impl Into<String>) -> Error {
    Error::NotAllowed(what.into())
}

fn system_of(t: &Target) -> Result<String> {
    match t {
        Target::System(id) => Ok(id.clone()),
        other => Err(failed(format!("issues move between systems only, not from or to {other}"))),
    }
}

fn is_issue(v: &Value) -> bool {
    v.get("_type").and_then(Value::as_str).is_none_or(|t| t == "issue") && v.get("id").and_then(Value::as_str).is_some()
}

fn id_of(v: &Value) -> &str {
    v.get("id").and_then(Value::as_str).unwrap_or_default()
}

impl Database {
    fn export_locked(&self) -> Result<Vec<Value>> {
        let raw = ok_or_failed("export", self.exec(&["export".to_string()], true)?)?;
        let mut out = Vec::new();
        for line in raw.stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let v: Value = serde_json::from_str(line).map_err(|e| Error::Parse { subcommand: "export".into(), detail: format!("a line is not JSON: {e}") })?;
            if is_issue(&v) {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// Every issue with its comments, labels and links (`bd export`), closed ones too.
    pub fn issue_lines(&self) -> Result<Vec<Value>> {
        let _shared = self.state.lock.read().unwrap_or_else(PoisonError::into_inner);
        if !self.exists() {
            return Ok(Vec::new());
        }
        self.export_locked()
    }

    /// The identifiers that were renamed or moved away from this database, with where they lead.
    pub fn former_ids(&self) -> BTreeMap<String, Former> {
        load_aliases(&self.dir).ids
    }

    /// The earlier prefixes of the database.
    pub fn former_prefixes(&self) -> BTreeSet<String> {
        load_aliases(&self.dir).prefixes
    }

    /// Gives the issues of the database the prefix `new`, leaving the old identifiers findable (see the module). Returns
    /// the pairs (old identifier, new one). Nothing changes when `bd` fails.
    pub fn rename_prefix(&self, new: &str) -> Result<Vec<(String, String)>> {
        validate_prefix(new)?;
        let _turn = self.state.lock.write().unwrap_or_else(PoisonError::into_inner);
        self.check_location()?;
        if !self.exists() {
            return Err(Error::NoDatabase(self.target.to_string()));
        }
        let old = read_meta(&self.dir).map(|m| m.prefix).ok_or_else(|| failed("the database has no prefix record"))?;
        if old == new {
            return Ok(Vec::new());
        }
        let beads = Beads { inner: self.inner.clone() };
        // The prefix lock: from the check that the prefix is free until the record carries it.
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.inner.root.join(PREFIX_LOCK))
            .map_err(|e| io_err("cannot open the prefix lock file", e))?;
        lock.lock().map_err(|e| io_err("cannot lock the prefix lock file", e))?;
        beads.check_prefix_free(new, &self.dir, self.target.kind())?;

        let ids: Vec<String> = self.export_locked()?.iter().map(|v| id_of(v).to_string()).collect();
        let mut pairs = Vec::new();
        for id in &ids {
            match id.strip_prefix(&format!("{old}-")) {
                Some(rest) => pairs.push((id.clone(), format!("{new}-{rest}"))),
                None => return Err(failed(format!("the issue {id} does not carry the prefix {old}, so the prefix cannot be changed"))),
            }
        }
        let before = load_aliases(&self.dir);
        let mut aliases = before.clone();
        aliases.prefixes.insert(old.clone());
        aliases.prefixes.remove(new);
        for (o, n) in &pairs {
            aliases.ids.remove(n);
            aliases.ids.insert(o.clone(), Former { id: n.clone(), system: None });
        }
        save_aliases(&self.dir, &aliases)?;
        atomic_write(&self.dir.join(PENDING_FILE), &serde_json::to_vec(&json!({ "rename": { "from": old, "to": new } })).expect("pending"))?;
        let run = self.exec(&["rename-prefix".to_string(), format!("{new}-")], false).and_then(|raw| ok_or_failed("rename-prefix", raw));
        if let Err(e) = run {
            let _ = save_aliases(&self.dir, &before);
            let _ = fs::remove_file(self.dir.join(PENDING_FILE));
            return Err(e);
        }
        finish_rename(&self.dir, new, self.target.kind())?;
        Beads::note_change(&self.inner);
        Ok(pairs)
    }
}

fn finish_rename(dir: &Path, new: &str, kind: &str) -> Result<()> {
    let meta = Meta { format: 1, prefix: new.to_string(), kind: kind.to_string() };
    atomic_write(&dir.join(META_FILE), &serde_json::to_vec_pretty(&meta).expect("meta"))?;
    let _ = fs::remove_file(dir.join(PENDING_FILE));
    Ok(())
}

impl Beads {
    fn aliases_of(&self, target: &Target) -> Aliases {
        self.dir_of(target).map(|d| load_aliases(&d)).unwrap_or_default()
    }

    /// The database of a system whose earlier prefix was `prefix` (renamed since), if the prefix is not live anywhere
    /// it could be asked for.
    pub fn systems_formerly(&self, prefix: &str) -> Vec<String> {
        let Ok(entries) = fs::read_dir(self.inner.root.join("systems")) else { return Vec::new() };
        let mut found: Vec<String> = entries
            .flatten()
            .filter(|e| load_aliases(&e.path()).prefixes.contains(prefix))
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        found.sort();
        found
    }

    /// Where `id`, asked in the database of `target`, leads now: the same when it is a live identifier or no alias knows
    /// it, otherwise the end of the chain of aliases. A chain is followed at most 16 steps and never twice through one
    /// identifier.
    pub fn resolve_id(&self, target: &Target, id: &str) -> Resolved {
        let mut at = (target.clone(), id.to_string());
        let mut seen = HashSet::new();
        for _ in 0..16 {
            let Some(next) = self.aliases_of(&at.0).ids.get(&at.1).cloned() else { break };
            if !seen.insert(at.clone()) {
                break;
            }
            // A live identifier wins over an alias.
            let live = self.existing(at.0.clone()).ok().flatten().is_some_and(|d| d.show(&at.1).is_ok());
            if live {
                break;
            }
            let to = match &next.system {
                Some(s) => match Target::system(s) {
                    Ok(t) => t,
                    Err(_) => break,
                },
                None => at.0.clone(),
            };
            at = (to, next.id);
        }
        Resolved { changed: at.1 != id, moved: at.0 != *target, target: at.0, id: at.1 }
    }

    fn pair_locks<'a>(a: &'a Database, b: &'a Database) -> (std::sync::RwLockWriteGuard<'a, ()>, std::sync::RwLockWriteGuard<'a, ()>) {
        let (first, second) = if a.dir <= b.dir { (a, b) } else { (b, a) };
        let g1 = first.state.lock.write().unwrap_or_else(PoisonError::into_inner);
        let g2 = second.state.lock.write().unwrap_or_else(PoisonError::into_inner);
        (g1, g2)
    }

    fn moves_dir(&self) -> PathBuf {
        self.inner.root.join(MOVES_DIR)
    }

    /// Moves issues of one system's database to another's (see the module). The caller's `steps` make the switch.
    pub fn move_issues(&self, plan: &MovePlan, steps: &dyn MoveSteps) -> Result<MoveOutcome> {
        let (from_id, to_id) = (system_of(&plan.from)?, system_of(&plan.to)?);
        if from_id == to_id {
            return Err(failed("the issues are to move to another system"));
        }
        validate_prefix(&plan.to_prefix)?;
        let a = self.existing(plan.from.clone())?.ok_or_else(|| Error::NoDatabase(plan.from.to_string()))?;
        let b = self.database(plan.to.clone(), &plan.to_prefix)?;
        let (_ga, _gb) = Self::pair_locks(&a, &b);
        a.check_location()?;
        if plan.ids.is_empty() {
            return Ok(MoveOutcome::default());
        }
        let created_target = !b.exists();
        b.ensure_initialized()?;
        let stop = |step: MoveStep| -> Result<()> {
            if plan.stop_after == Some(step) {
                Err(failed(format!("interrupted after {step:?} (a test)")))
            } else {
                Ok(())
            }
        };

        let source = a.export_locked()?;
        let present: BTreeSet<&str> = source.iter().map(id_of).collect();
        let mut wanted: Vec<String> = Vec::new();
        for id in &plan.ids {
            if !present.contains(id.as_str()) {
                return Err(failed(format!("the issue {id} is not in the source database")));
            }
            if !wanted.contains(id) {
                wanted.push(id.clone());
            }
        }
        let from_prefix = read_meta(&a.dir).map(|m| m.prefix).ok_or_else(|| failed("the source has no prefix record"))?;
        let taken: BTreeSet<String> = b.export_locked()?.iter().map(|v| id_of(v).to_string()).collect();
        let b_aliases = load_aliases(&b.dir);
        let mut pairs = Vec::new();
        for id in &wanted {
            let rest = id.strip_prefix(&format!("{from_prefix}-")).ok_or_else(|| failed(format!("the issue {id} does not carry the prefix {from_prefix}")))?;
            let new = format!("{}-{rest}", plan.to_prefix);
            // An alias in the target that leads (through any chain) to exactly this issue is its own former identifier: a move
            // back gives the issue its first id again.
            // (The chain is read from the alias files alone: both databases are locked here, so no `show`.)
            let returning = b_aliases.ids.contains_key(&new) && {
                let mut at = (to_id.clone(), new.clone());
                let mut seen = HashSet::new();
                while seen.insert(at.clone()) && seen.len() <= 16 {
                    let Some(f) = self.aliases_of(&Target::system(&at.0)?).ids.get(&at.1).cloned() else { break };
                    at = (f.system.unwrap_or(at.0), f.id);
                }
                at == (from_id.clone(), id.clone())
            };
            if taken.contains(&new) || (b_aliases.ids.contains_key(&new) && !returning) {
                return Err(failed(format!("the identifier {new} is already used in the target database, so {id} cannot be moved with it")));
            }
            pairs.push((id.clone(), new));
        }
        let map: BTreeMap<&str, &str> = pairs.iter().map(|(o, n)| (o.as_str(), n.as_str())).collect();

        let mut outcome = MoveOutcome { pairs: pairs.clone(), ..Default::default() };
        let mut lines = Vec::new();
        for v in &source {
            let id = id_of(v);
            let Some(new) = map.get(id) else {
                for d in v.get("dependencies").and_then(Value::as_array).into_iter().flatten() {
                    let on = d.get("depends_on_id").and_then(Value::as_str).unwrap_or_default();
                    if map.contains_key(on) {
                        outcome.left_links.push((id.to_string(), on.to_string()));
                    }
                }
                continue;
            };
            let mut v = v.clone();
            v["id"] = json!(new);
            for c in v.get_mut("comments").and_then(Value::as_array_mut).into_iter().flatten() {
                c["issue_id"] = json!(new);
            }
            let mut kept = Vec::new();
            for d in v.get("dependencies").and_then(Value::as_array).cloned().unwrap_or_default() {
                let on = d.get("depends_on_id").and_then(Value::as_str).unwrap_or_default().to_string();
                match map.get(on.as_str()) {
                    Some(n) => {
                        let mut d = d;
                        d["issue_id"] = json!(new);
                        d["depends_on_id"] = json!(n);
                        kept.push(d);
                    }
                    None => outcome.lost_links.push((new.to_string(), on)),
                }
            }
            // `bd` exports no such field for an issue without links, and the copy is compared field by field ([`verify`]).
            if kept.is_empty() {
                v.as_object_mut().expect("an issue is an object").remove("dependencies");
            } else {
                v["dependencies"] = Value::Array(kept);
            }
            for key in ["parent", "parent_id"] {
                if let Some(p) = v.get(key).and_then(Value::as_str).map(str::to_string) {
                    match map.get(p.as_str()) {
                        Some(n) => v[key] = json!(n),
                        None => {
                            v.as_object_mut().expect("an issue is an object").remove(key);
                        }
                    }
                }
            }
            lines.push(v);
        }

        // 1. The journal.
        let name = format!("{from_id}-{to_id}");
        let mut journal = MoveJournal { format: 1, from: from_id.clone(), to: to_id.clone(), to_prefix: plan.to_prefix.clone(), created_target, pairs: pairs.clone(), payload: plan.payload.clone(), phase: "copying".into() };
        let journal_path = self.moves_dir().join(format!("{name}.json"));
        fs::create_dir_all(self.moves_dir()).map_err(|e| io_err("cannot create the moves directory", e))?;
        if journal_path.exists() {
            return Err(failed("an earlier move between these systems is not finished yet"));
        }
        atomic_write(&journal_path, &serde_json::to_vec_pretty(&journal).expect("journal"))?;
        stop(MoveStep::Journal)?;

        // 2. The copy.
        let undo = |why: Error| -> Error {
            let _ = delete_ids(&b, pairs.iter().map(|(_, n)| n.as_str()));
            let mut al = load_aliases(&a.dir);
            for (o, _) in &pairs {
                al.ids.remove(o);
            }
            let _ = save_aliases(&a.dir, &al);
            if created_target {
                remove_created(&b);
            }
            let _ = fs::remove_file(&journal_path);
            why
        };
        if let Err(e) = import_lines(&b, &lines) {
            return Err(undo(e));
        }
        journal.phase = "copied".into();
        atomic_write(&journal_path, &serde_json::to_vec_pretty(&journal).expect("journal"))?;
        stop(MoveStep::Copied)?;

        // 3. The check.
        if let Err(e) = verify(&b, &lines) {
            return Err(undo(e));
        }
        for (new, _) in &outcome.lost_links {
            // Without the identifier of the other issue: who reads this database may not see the system it stayed in. The
            // person gets both identifiers in the outcome.
            let text = "Linked to an issue that stayed in the system this issue was moved from; the link was not carried over.".to_string();
            if let Err(e) = b.exec(&["comments".to_string(), "add".into(), new.clone(), text], false).and_then(|raw| ok_or_failed("comments add", raw)) {
                return Err(undo(e));
            }
        }
        stop(MoveStep::Verified)?;

        // 4. The aliases of the source.
        let mut al = load_aliases(&a.dir);
        for (o, n) in &pairs {
            al.ids.insert(o.clone(), Former { id: n.clone(), system: Some(to_id.clone()) });
        }
        if let Err(e) = save_aliases(&a.dir, &al) {
            return Err(undo(e));
        }
        let mut bal = load_aliases(&b.dir);
        let mut changed = false;
        for (_, n) in &pairs {
            changed |= bal.ids.remove(n).is_some();
        }
        if changed {
            save_aliases(&b.dir, &bal)?;
        }
        stop(MoveStep::Aliased)?;

        // 5. The switch.
        if !steps.switched(&plan.payload) {
            if let Err(e) = steps.switch(&plan.payload) {
                return Err(undo(failed(format!("the switch failed: {e}"))));
            }
        }
        journal.phase = "switched".into();
        atomic_write(&journal_path, &serde_json::to_vec_pretty(&journal).expect("journal"))?;
        stop(MoveStep::Switched)?;

        // 6. The rest of the caller's part, and 7. the removal.
        steps.carry_over(&plan.payload).map_err(Error::MoveUnfinished)?;
        stop(MoveStep::CarriedOver)?;
        finish(&a, &b, &journal, &journal_path, &outcome.left_links)?;
        Ok(outcome)
    }

    /// Finishes the moves whose switch had happened and undoes the others; completes or drops an unfinished change of
    /// a prefix. Returns what could not be done (empty when all is well).
    pub fn recover_interrupted(&self, steps: &dyn MoveSteps) -> Vec<String> {
        let mut problems = Vec::new();
        for db in self.databases() {
            let pending = db.dir.join(PENDING_FILE);
            if !pending.exists() {
                continue;
            }
            let _turn = db.state.lock.write().unwrap_or_else(PoisonError::into_inner);
            let to = fs::read(&pending).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v["rename"]["to"].as_str().map(str::to_string));
            let current = db.exec(&["config".to_string(), "get".into(), "issue_prefix".into()], true).ok().map(|r| r.stdout.trim().to_string());
            match (to, current) {
                (Some(to), Some(now)) if to == now => {
                    if let Err(e) = finish_rename(&db.dir, &to, db.target.kind()) {
                        problems.push(e.to_string());
                    }
                }
                (_, Some(_)) => {
                    let _ = fs::remove_file(&pending);
                }
                _ => problems.push(format!("the change of the prefix of {} is unfinished and its state cannot be read", db.target)),
            }
        }
        let Ok(entries) = fs::read_dir(self.moves_dir()) else { return problems };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(journal) = fs::read(&path).ok().and_then(|b| serde_json::from_slice::<MoveJournal>(&b).ok()) else { continue };
            if let Err(e) = self.recover_move(&journal, &path, steps) {
                problems.push(e.to_string());
            }
        }
        problems
    }

    fn recover_move(&self, j: &MoveJournal, path: &Path, steps: &dyn MoveSteps) -> Result<()> {
        let (from, to) = (Target::system(&j.from)?, Target::system(&j.to)?);
        let Some(a) = self.existing(from)? else {
            let _ = fs::remove_file(path);
            return Ok(());
        };
        let b = self.database(to, &j.to_prefix)?;
        let (_ga, _gb) = Self::pair_locks(&a, &b);
        // Once the switch is recorded the move is always finished, whatever the registry says now (the hosts may have been
        // placed elsewhere or back since); before that the registry decides.
        if j.phase == "switched" || steps.switched(&j.payload) {
            steps.carry_over(&j.payload).map_err(Error::MoveUnfinished)?;
            finish(&a, &b, j, path, &[])
        } else {
            // A copy is deleted only while every original is still there.
            let live: BTreeSet<String> = a.export_locked()?.iter().map(|v| id_of(v).to_string()).collect();
            if let Some((old, _)) = j.pairs.iter().find(|(o, _)| !live.contains(o)) {
                return Err(failed(format!("the move cannot be undone: the original {old} is gone from the source, so its copy is kept")));
            }
            let _ = delete_ids(&b, j.pairs.iter().map(|(_, n)| n.as_str()));
            let mut al = load_aliases(&a.dir);
            for (o, _) in &j.pairs {
                al.ids.remove(o);
            }
            save_aliases(&a.dir, &al)?;
            if j.created_target {
                remove_created(&b);
            }
            let _ = fs::remove_file(path);
            Ok(())
        }
    }
}

/// A target database that only the move made, taken away again: nothing of it is wanted. The caller holds its lock.
fn remove_created(b: &Database) {
    if b.check_location().is_ok() && b.export_locked().map(|l| l.is_empty()).unwrap_or(false) {
        let _ = fs::remove_dir_all(&b.dir);
    }
}

/// The removal from the source and the end of the journal.
fn finish(a: &Database, b: &Database, j: &MoveJournal, path: &Path, left_links: &[(String, String)]) -> Result<()> {
    // A staying issue that was linked to a moved one says so in words, as `bd delete` takes the link away.
    for (staying, old) in left_links {
        // Only the old identifier: the readers of this database may not be allowed to see the other side.
        let text = format!("Was linked to {old}, which was moved to another system.");
        let _ = a.exec(&["comments".to_string(), "add".into(), staying.clone(), text], false);
    }
    // The originals go only when every copy is in the target.
    let there: BTreeSet<String> = b.export_locked()?.iter().map(|v| id_of(v).to_string()).collect();
    if let Some((_, new)) = j.pairs.iter().find(|(o, n)| !there.contains(n) && a.export_locked().map(|l| l.iter().any(|v| id_of(v) == o)).unwrap_or(true)) {
        return Err(failed(format!("the copy {new} is missing in the target, so the originals are kept")));
    }
    delete_ids(a, j.pairs.iter().map(|(o, _)| o.as_str()))?;
    let _ = fs::remove_file(path);
    Beads::note_change(&a.inner);
    Beads::note_change(&b.inner);
    Ok(())
}

/// Deletes the issues that exist; the caller holds the lock.
fn delete_ids<'a>(db: &Database, ids: impl Iterator<Item = &'a str>) -> Result<()> {
    if !db.exists() {
        return Ok(());
    }
    let live: BTreeSet<String> = db.export_locked()?.iter().map(|v| id_of(v).to_string()).collect();
    let gone: Vec<&str> = ids.filter(|i| live.contains(*i)).collect();
    if gone.is_empty() {
        return Ok(());
    }
    let mut args = vec!["delete".to_string()];
    args.extend(gone.iter().map(|s| s.to_string()));
    args.push("--force".into());
    ok_or_failed("delete", db.exec(&args, false)?).map(|_| ())
}

fn import_lines(db: &Database, lines: &[Value]) -> Result<()> {
    let file = "partnerit-import.jsonl";
    let text: String = lines.iter().map(|v| format!("{v}\n")).collect();
    atomic_write(&db.dir.join(file), text.as_bytes())?;
    let run = db.exec(&["import".to_string(), file.to_string()], false).and_then(|raw| ok_or_failed("import", raw));
    let _ = fs::remove_file(db.dir.join(file));
    run.map(|_| ())
}

/// Fields that are derived by `bd` (counts of the other lists) and are not compared.
const DERIVED: [&str; 3] = ["dependency_count", "dependent_count", "comment_count"];

/// The copy equals what was exported, field by field: every field of the exported line must be in the copy with the same
/// value. Not compared: the derived counts, and the identifier of each comment (the copy's comments keep author, text
/// and time). A field `bd import` does not keep makes the move fail.
fn verify(b: &Database, wanted: &[Value]) -> Result<()> {
    let got: BTreeMap<String, Value> = b.export_locked()?.into_iter().map(|v| (id_of(&v).to_string(), v)).collect();
    let canon = |key: &str, v: &Value| -> Value {
        let list = v.as_array();
        match (key, list) {
            ("comments", Some(l)) => {
                let mut c: Vec<String> = l.iter().map(|c| json!([c["issue_id"], c["author"], c["text"], c["created_at"]]).to_string()).collect();
                c.sort();
                json!(c)
            }
            ("labels", Some(l)) | ("dependencies", Some(l)) => {
                let mut c: Vec<String> = l.iter().map(Value::to_string).collect();
                c.sort();
                json!(c)
            }
            _ => v.clone(),
        }
    };
    for w in wanted {
        let id = id_of(w);
        let Some(g) = got.get(id) else { return Err(failed(format!("the copy of an issue is missing in the target ({id})"))) };
        for (key, value) in w.as_object().into_iter().flatten().filter(|(k, v)| !DERIVED.contains(&k.as_str()) && !v.is_null()) {
            let copy = g.get(key).cloned().unwrap_or(Value::Null);
            if canon(key, value) != canon(key, &copy) {
                return Err(failed(format!("the copy of {id} differs from the original in the field {key}; nothing was moved")));
            }
        }
    }
    Ok(())
}
