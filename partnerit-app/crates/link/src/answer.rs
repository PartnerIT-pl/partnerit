//! The time left to answer a question that waits for the person (owner's request, 2026-12-22: the window counts it
//! down). Every such question the window receives carries `answerWithinMs`: the milliseconds left when the core sent it,
//! not a moment of the core's clock (a remote core's clock can differ from the window's); the window adds its own
//! receipt time. `null` where the question has no limit or the limit can be extended. The limits themselves are
//! enforced where each question is asked (the askpass service, the RDP client, the web manager, the hand-over wait).
//! Here because the core's services and the window both use it (the window keeps and re-sends the questions it relays).

use std::time::{Duration, Instant};

/// The JSON name of the field in every question's payload.
pub const FIELD: &str = "answerWithinMs";

/// The same time left under the name a hold of the approval gate has carried since before [`FIELD`]
/// (`partnerit-services`' `HoldView::remaining_ms`); a hold has both.
const HOLD_FIELD: &str = "remaining_ms";

/// Milliseconds left until `deadline` (zero once it has passed).
pub fn left_ms(deadline: Instant) -> u64 {
    deadline.saturating_duration_since(Instant::now()).as_millis() as u64
}

/// The moment a question asked now gives up after `limit`.
pub fn deadline_in(limit: Duration) -> Instant {
    Instant::now() + limit
}

/// Lowers the `answerWithinMs` of `question` (a JSON object a window was or will be sent) by the `age` that passed since
/// it was made, never below zero; a question without the field, or with `null` (no limit), stays as it is. A hold's
/// `remaining_ms` is lowered with it, so the two never disagree.
pub fn age(question: &mut serde_json::Value, age: Duration) {
    for field in [FIELD, HOLD_FIELD] {
        if let Some(left) = question.get(field).and_then(serde_json::Value::as_u64) {
            question[field] = serde_json::Value::from(left.saturating_sub(age.as_millis() as u64));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_question_is_aged_by_the_time_since_it_was_made() {
        let mut q = serde_json::json!({ "id": 1, "answerWithinMs": 120_000 });
        age(&mut q, Duration::from_secs(30));
        assert_eq!(q["answerWithinMs"], 90_000);
        age(&mut q, Duration::from_secs(500));
        assert_eq!(q["answerWithinMs"], 0, "never below zero");
        let mut none = serde_json::json!({ "answerWithinMs": null });
        age(&mut none, Duration::from_secs(5));
        assert!(none["answerWithinMs"].is_null(), "no limit stays none");
        let mut plain = serde_json::json!({ "id": 3 });
        age(&mut plain, Duration::from_secs(5));
        assert_eq!(plain, serde_json::json!({ "id": 3 }));
    }

    #[test]
    fn the_time_left_counts_down_and_stops_at_zero() {
        let d = deadline_in(Duration::from_secs(120));
        let left = left_ms(d);
        assert!(left <= 120_000 && left > 119_000, "{left}");
        assert_eq!(left_ms(Instant::now() - Duration::from_secs(1)), 0);
    }
}
