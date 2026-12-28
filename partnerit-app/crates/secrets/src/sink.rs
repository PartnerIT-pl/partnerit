//! Where incidents go: the one sink every route reports to (work package 6.2).
//!
//! The SSH manager and the hook handler are given an [`IncidentSink`]; the default, [`AuditSink`], appends the
//! incident's audit event (`secret_detected`) with the incident's who and where as the record's context. The
//! incident panel and the synchronisation queue are later packages: they get their own sink (or wrap this one).
//!
//! The audit writer's own redaction of free-text fields (route `audit_field`) does not go through a sink: the writer
//! records those hits itself, and a sink that appends to the same writer would re-enter it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use partnerit_audit::{Context, Writer};

use crate::context::{CorrelationKey, RedactedHit};
use crate::evidence::{Detected, Missing};
use crate::incident::Incident;

/// Receives every incident of every route. Implementations must not block for long: they are called on the path of
/// a tool result or a hook answer.
pub trait IncidentSink: Send + Sync {
    /// Records one incident. Never carries the secret (see [`Incident`]).
    fn record(&self, incident: Incident);

    /// Records one incident that came with its original text. A sink that does not keep the text drops it here, which is what
    /// the default does; one that wraps another hands it on.
    fn record_detected(&self, detected: Detected) {
        self.record(detected.incident);
    }

    /// Records the incidents of one carrier (one tool result, one hook payload). A sink for which one write for all of them is
    /// cheaper than one for each does that here, and one that wraps another hands them on together.
    fn record_all(&self, detected: Vec<Detected>) {
        for d in detected {
            self.record_detected(d);
        }
    }
}

/// The default sink: the incident's audit event in the application's audit log.
pub struct AuditSink {
    audit: Arc<Writer>,
}

impl AuditSink {
    pub fn new(audit: Arc<Writer>) -> AuditSink {
        AuditSink { audit }
    }
}

impl IncidentSink for AuditSink {
    fn record(&self, incident: Incident) {
        let ctx = Context {
            user_id: incident.who.user.clone(),
            conversation: incident.who.conversation.clone(),
            system_id: incident.where_.system.clone(),
            host_id: incident.where_.host.clone(),
            session_key: incident.where_.session.clone(),
        };
        // A failed append is the writer's error to report; the caller has already redacted or refused. Not synced first: the hooks of
        // the agents wait here (job-ir23).
        let _ = self.audit.append_written(&ctx, incident.audit_event());
    }
}

/// A new incident identifier, unique on this device: `inc-<random per process>-<counter>`. The random part (64
/// bits from the system random source, drawn once per process) keeps two runs of the application apart; the counter
/// keeps the incidents of one run apart.
///
/// # Panics
/// When the system random source fails (as [`crate::RedactionContext::new`] does).
pub fn incident_id() -> String {
    static PREFIX: OnceLock<String> = OnceLock::new();
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let prefix = PREFIX.get_or_init(|| {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).expect("system random source");
        b.iter().map(|x| format!("{x:02x}")).collect()
    });
    format!("inc-{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Distinct secrets of one carrier that become incidents of their own. A person decides about each, and each is written to the
/// store, the audit log and the queue, so a file full of them (or an output made to look like one) must not make thousands.
pub const MAX_GROUPS: usize = 100;

/// Groups the hits of one carrier (one tool result, one hook payload) so that the same secret repeated in it is one
/// incident with a count: hits with the same rule and the same correlation key (the same value, within the
/// redaction context that numbered them) form one group, kept at its first hit. `T` tags each hit with where it was
/// (the field name).
///
/// Behind [`MAX_GROUPS`] secrets the others are one more group together: the first of them, with the number of hits of all of
/// them, how many secrets they are instead of an excerpt ([`crate::Missing::Rest`]) and a correlation key made of all their keys, so the same carrier read again
/// has the same one, and another set of secrets another. Then no group has an excerpt: the values of the others are not kept, so
/// nothing could say whether one of them stands bare in it (`evidence::compare`).
#[derive(Debug, Clone)]
pub struct HitGroups<T> {
    groups: Vec<(T, RedactedHit, u32)>,
    /// Where the group of a secret is, by its rule and correlation key; behind [`MAX_GROUPS`] the group of the others.
    index: HashMap<(&'static str, CorrelationKey), usize>,
    /// The correlation key of the group of the others.
    others: Option<CorrelationKey>,
}

impl<T> Default for HitGroups<T> {
    fn default() -> Self {
        HitGroups { groups: Vec::new(), index: HashMap::new(), others: None }
    }
}

impl<T> HitGroups<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one hit. Returns the place of its group in [`HitGroups::into_vec`].
    pub fn add(&mut self, tag: T, hit: RedactedHit) -> usize {
        let new = self.index.len();
        let at = *self.index.entry((hit.rule.id(), hit.correlation.clone())).or_insert_with(|| new.min(MAX_GROUPS));
        if self.index.len() > new && new >= MAX_GROUPS {
            self.others = Some(match self.others.take() {
                None => hit.correlation.clone(),
                Some(k) => combined(&k, &hit.correlation),
            });
        }
        match self.groups.get_mut(at) {
            Some(g) => g.2 = g.2.saturating_add(1),
            None => self.groups.push((tag, hit, 1)),
        }
        at
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Number of distinct secrets.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// The groups: the tag and hit of the first occurrence, and how many hits the group has.
    pub fn into_vec(mut self) -> Vec<(T, RedactedHit, u32)> {
        crate::evidence::compare(&mut self.groups);
        if self.index.len() > MAX_GROUPS + 1 {
            if let (Some(key), Some((_, hit, _))) = (self.others, self.groups.get_mut(MAX_GROUPS)) {
                hit.correlation = key;
            }
            for shown in self.groups.iter_mut().filter_map(|(_, hit, _)| hit.shown.as_mut()) {
                shown.excerpt = Err(Missing::TooMany);
            }
            // The secrets are counted, not the hits: a repeated one is one.
            let rest = u32::try_from(self.index.len() - MAX_GROUPS).unwrap_or(u32::MAX);
            if let Some((_, hit, _)) = self.groups.get_mut(MAX_GROUPS) {
                let evidence = hit.shown.take().and_then(|s| s.evidence);
                hit.shown = Some(crate::evidence::Shown { evidence, excerpt: Err(Missing::Rest(rest)) });
            }
        }
        self.groups
    }
}

/// Two correlation keys as one of the same form, the same in either order. Both are digests with the key of the context, so this
/// tells of the values no more than they do.
fn combined(a: &CorrelationKey, b: &CorrelationKey) -> CorrelationKey {
    let digit = |c: u8| char::from(c).to_digit(16).unwrap_or(0);
    CorrelationKey(a.0.bytes().zip(b.0.bytes()).filter_map(|(a, b)| char::from_digit(digit(a) ^ digit(b), 16)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RedactionContext;

    #[test]
    fn ids_are_distinct() {
        let a = incident_id();
        let b = incident_id();
        assert_ne!(a, b);
        assert!(a.starts_with("inc-") && a.len() > 20, "{a}");
    }

    #[test]
    fn repeats_of_one_secret_are_one_group() {
        let token = ["gh", "p_", &"FaKe0ExAmPlE1q7W9z2X".repeat(2)[..36]].concat();
        let other = ["gh", "p_", &"ExAmPlE1q7W9z2XFaKe0".repeat(2)[..36]].concat();
        let mut ctx = RedactionContext::with_key([3; 32]);
        let r = ctx.redact(&format!("{token}\n{token}\n{other}\n{token}\n"));
        assert_eq!(r.hits.len(), 4);
        let mut g = HitGroups::new();
        for h in r.hits {
            g.add("output", h);
        }
        let v = g.into_vec();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].2, v[1].2), (3, 1));
        assert_eq!(v[0].1.line, 1);
    }

    /// A result with very many secrets: a bounded number of incidents, one of them for the rest, and no search through all the
    /// groups for each hit.
    #[test]
    fn many_secrets_of_one_carrier_are_a_bounded_number_of_groups() {
        let mut ctx = RedactionContext::with_key([3; 32]);
        let text = |n: usize| (0..n).map(|i| format!("password=Fk9Q-EXAMPLE-ST{i}\n")).collect::<String>();
        let mut grouped = |n: usize| {
            let mut g = HitGroups::new();
            for h in ctx.redact(&text(n)).hits {
                g.add("output", h);
            }
            assert_eq!(g.len(), n);
            g.into_vec()
        };
        let all = grouped(40_000);
        assert_eq!(all.len(), MAX_GROUPS + 1);
        assert!(all[..MAX_GROUPS].iter().all(|g| g.2 == 1));
        let rest = &all[MAX_GROUPS];
        assert_eq!((rest.2 as usize, rest.1.line as usize), (40_000 - MAX_GROUPS, MAX_GROUPS + 1));
        // The same again is the same incident, a different rest another one; one alone is itself.
        assert_eq!(grouped(40_000)[MAX_GROUPS].1.correlation, rest.1.correlation);
        assert_ne!(grouped(39_999)[MAX_GROUPS].1.correlation, rest.1.correlation);
        assert_eq!(rest.1.correlation.0.len(), 32);
        assert!(grouped(MAX_GROUPS + 1)[MAX_GROUPS].1.correlation != rest.1.correlation);
        assert_eq!(grouped(MAX_GROUPS + 2)[MAX_GROUPS].1.shown.as_ref().unwrap().excerpt, Err(Missing::Rest(2)));
        assert_eq!(grouped(MAX_GROUPS + 2)[0].1.shown.as_ref().unwrap().excerpt, Err(Missing::TooMany));
    }
}
