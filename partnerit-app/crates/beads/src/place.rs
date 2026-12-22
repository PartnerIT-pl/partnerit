//! Which hosts an issue database may be tied to (the label `host:<short id>`): the rule of the tool `bd` and of the
//! person's commands of the window, in one place.
//!
//! A system's database takes the hosts of that system; the database of an area (a system group) takes the hosts of the
//! systems that have it among their areas; the general database takes every host, as it always has, because an unplaced host has nowhere
//! else to go.

use partnerit_systems::{Host, System};

use crate::target::Target;

/// The systems whose hosts `target` takes. Empty for the general database, which takes every host.
pub fn systems_of<'a>(all: &'a [System], target: &Target) -> Vec<&'a System> {
    match target {
        Target::General => Vec::new(),
        Target::System(id) => all.iter().filter(|s| s.id == *id).collect(),
        Target::Area(area) => all.iter().filter(|s| s.areas.iter().any(|a| a == area)).collect(),
    }
}

/// Whether an issue of `target` may be tied to `host`.
pub fn host_fits(all: &[System], host: &Host, target: &Target) -> bool {
    matches!(target, Target::General) || systems_of(all, target).iter().any(|s| host.systems.contains(&s.id))
}
