//! Typed views of the JSON that `bd --json` prints, and the arguments of the typed commands.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Error, Result};

/// One issue as `bd` prints it. Only the fields the application relies on are typed; everything else is kept in
/// `extra` so nothing is lost when `bd` adds fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Issue {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub priority: i64,
    #[serde(default)]
    pub issue_type: String,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub closed_at: Option<String>,
    #[serde(default)]
    pub close_reason: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `bd` prints a single object for some commands (`create`, `note`) and an array for others (`show`, `update`,
/// `close`, `list`); both are accepted.
pub(crate) fn parse_issues(subcommand: &str, stdout: &str) -> Result<Vec<Issue>> {
    let parse_err = |detail: String| Error::Parse { subcommand: subcommand.to_string(), detail };
    let value: Value = serde_json::from_str(stdout).map_err(|e| parse_err(e.to_string()))?;
    match value {
        Value::Array(items) => items
            .into_iter()
            .map(|v| serde_json::from_value(v).map_err(|e| parse_err(e.to_string())))
            .collect(),
        object @ Value::Object(_) => Ok(vec![serde_json::from_value(object).map_err(|e| parse_err(e.to_string()))?]),
        other => Err(parse_err(format!("expected an object or an array, got {other}"))),
    }
}

/// Arguments of `create`.
#[derive(Debug, Clone, Default)]
pub struct NewIssue {
    pub title: String,
    pub description: Option<String>,
    /// `task`, `bug`, `feature`, `epic`, `chore`, `decision`, ... (checked by `bd`).
    pub issue_type: Option<String>,
    /// 0 to 4; the conventions use 1 to 3.
    pub priority: Option<u8>,
    pub labels: Vec<String>,
    pub parent: Option<String>,
    /// Do not take the labels of the parent (`bd create` copies them, `host:<id>` included).
    pub no_inherit_labels: bool,
    pub assignee: Option<String>,
    pub acceptance: Option<String>,
    pub design: Option<String>,
}

/// Arguments of `update`. Only the fields that are set are changed.
#[derive(Debug, Clone, Default)]
pub struct IssueUpdate {
    pub title: Option<String>,
    pub description: Option<String>,
    pub status: Option<String>,
    pub issue_type: Option<String>,
    pub priority: Option<u8>,
    pub assignee: Option<String>,
    pub add_labels: Vec<String>,
    pub remove_labels: Vec<String>,
    pub append_notes: Option<String>,
    /// Atomically take the issue: assignee becomes the actor, status `in_progress`.
    pub claim: bool,
}

/// Filter of `list`.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// Statuses (`open`, `in_progress`, `blocked`, `deferred`, `closed`); empty means the default of `bd`
    /// (everything that is not closed).
    pub status: Vec<String>,
    pub issue_type: Option<String>,
    pub assignee: Option<String>,
    /// Issues that carry all of these labels.
    pub labels: Vec<String>,
    /// `None` means no limit.
    pub limit: Option<u32>,
    /// Include closed issues.
    pub all: bool,
}
