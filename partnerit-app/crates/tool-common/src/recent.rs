//! What a session has reported already, for the whole of its life without growing without an end.

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;

/// Secrets that a session remembers. A session can run for weeks, and a remote command decides how many values it prints.
pub const MAX_REMEMBERED: usize = 5000;

/// The newest `max` different values, found by their hash. Behind the limit the oldest is forgotten, not the new one refused: a
/// secret seen again after so many others is one more incident, never one less.
#[derive(Debug, Clone)]
pub struct Recent<T> {
    known: HashSet<T>,
    order: VecDeque<T>,
    max: usize,
}

impl<T> Default for Recent<T> {
    fn default() -> Self {
        Recent { known: HashSet::new(), order: VecDeque::new(), max: MAX_REMEMBERED }
    }
}

impl<T: Hash + Eq + Clone> Recent<T> {
    pub fn contains(&self, value: &T) -> bool {
        self.known.contains(value)
    }

    /// Adds `value`; `false` when it is there already.
    pub fn insert(&mut self, value: T) -> bool {
        if !self.known.insert(value.clone()) {
            return false;
        }
        self.order.push_back(value);
        if self.order.len() > self.max {
            if let Some(oldest) = self.order.pop_front() {
                self.known.remove(&oldest);
            }
        }
        true
    }

    pub fn len(&self) -> usize {
        self.known.len()
    }

    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_values_are_known_and_their_number_is_bounded() {
        let mut r = Recent::default();
        assert!(r.is_empty() && r.insert(0) && !r.insert(0));
        for n in 1..=MAX_REMEMBERED {
            assert!(r.insert(n));
        }
        assert_eq!((r.len(), r.contains(&0), r.contains(&1), r.contains(&MAX_REMEMBERED)), (MAX_REMEMBERED, false, true, true));
        assert_eq!(r.order.len(), MAX_REMEMBERED);
        assert!(r.insert(0) && !r.contains(&1));
    }
}
