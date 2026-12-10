//! The conventions for the text of issues, for the agent instructions template (the template itself is built
//! later; it includes this constant).
//!
//! Source: the paragraph "Beads." of the plan (architecture section), which keeps the conventions of the
//! knowledge base that the owner uses for his own systems.

/// English conventions for issues. The four section headings are the same as in the owner's knowledge base
/// (State, To do, Verification, Owners), so an issue can be moved between the two without rewriting.
pub const ISSUE_CONVENTIONS: &str = "\
Issue conventions

Every issue describes one piece of work on one system (or one area, or the workstation when it belongs to no \
system). Write the description in four short sections, in this order:

- State: what is true now (what was observed, on which host, when). Facts only, with the command or the place \
where you saw them.
- To do: what has to happen, as steps that someone else could follow.
- Verification: how to tell that it is done (the command to run and the output to expect).
- Owners: who is responsible (a person or an agent), and who must be asked before the change.

Issue types: use `task` for work, `bug` for something that is broken, and `decision` for a choice that was made \
or is waiting to be made. A `decision` records the options, the choice and the reason, so nobody has to reopen \
the discussion later.

Priorities: 1 is urgent (it blocks work or a service is affected), 2 is normal, 3 is low (do when convenient). \
Do not use 0 or 4.

Rules:
- Search before you create (`search`), so the same problem is not filed twice.
- Take an issue with `update <id> --claim` before you work on it, and add what you found with `note <id> <text>`.
- Close an issue with a reason that says what was done and how it was verified.
- Never put a password, a token, a key or any secret in an issue; refer to where it is kept.
";
