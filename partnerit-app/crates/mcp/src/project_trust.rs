//! The second look at a project that a launch marked as trusted without a question, because it had no code for the CLI at that moment.
//!
//! `partnerit-agents` knows which files count and leaves its check here together with a note in the launch directory; the hook endpoint asks before each
//! prompt. Used for Grok Build. Antigravity CLI has a check of its own ([`crate::antigravity`]), which this crate needs for its events anyway. Copilot CLI
//! has no hook that can stop a prompt, so a second look could not change anything there.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// What a project (its working directory, the person's home directory) brings that the CLI would run or take settings from, without what is among the names
/// that the launch noted, because it turned those off.
pub type Check = fn(&Path, &Path, &[String]) -> Vec<String>;

static CHECK: OnceLock<Check> = OnceLock::new();

/// The file of a launch directory with the project that the launch marked as trusted.
const NOTE: &str = "trusted-without-code.json";

/// Notes that the launch in `launch_dir` marked the project of `workdir` as trusted without a question. `known`: what it had that the launch turned off.
pub fn remember(launch_dir: &Path, check: Check, workdir: &Path, home: &Path, known: &[String]) -> std::io::Result<()> {
    CHECK.get_or_init(|| check);
    // Paths that are not text cannot be looked at again; the note then says nothing that could be wrong.
    let (Some(workdir), Some(home)) = (workdir.to_str(), home.to_str()) else { return Ok(()) };
    std::fs::write(launch_dir.join(NOTE), json!({"workdir": workdir, "home": home, "known": known}).to_string())
}

/// Why the prompt cannot go on, for the person.
pub(crate) fn code_since_start(launch_dir: Option<&Path>) -> Option<String> {
    let note = std::fs::read(launch_dir?.join(NOTE)).ok()?;
    let note: Value = serde_json::from_slice(&note).ok()?;
    let path = |key: &str| note.get(key).and_then(Value::as_str).map(PathBuf::from);
    let known: Vec<String> = note.get("known").and_then(Value::as_array).into_iter().flatten().filter_map(|n| n.as_str().map(str::to_string)).collect();
    let found = CHECK.get()?(&path("workdir")?, &path("home")?, &known);
    (!found.is_empty()).then(|| {
        format!(
            "PartnerIT stopped this: the project now brings {}, and the folder was marked as trusted when it had none. Look at these files, end this session and \
             start the agent again; Grok Build then asks whether you trust the folder.",
            found.into_iter().take(10).collect::<Vec<_>>().join(", ")
        )
    })
}
