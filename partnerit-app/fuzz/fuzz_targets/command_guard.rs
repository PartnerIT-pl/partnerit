//! The guards on a command that an agent sends to a remote machine or runs on this one.
//!
//! - `force` lifts a refusal into a question for a person, and never into a pass; it hides none of the risks.
//! - The end of the login shell stays refused with `force`.
//! - A harmless command on a line in front hides nothing: what was refused or held for a person still is.
#![no_main]

use libfuzzer_sys::fuzz_target;
use partnerit_classify::guard::{assess_local_in, assess_posix, assess_powershell, assess_powershell_exec, assess_typed_text};
use partnerit_classify::{secret_output, Assessment, Context, Dialect, Refusal};

/// What `force` may change.
fn check_force<R: PartialEq + std::fmt::Debug>(plain: &Assessment<R>, forced: &Assessment<R>, text: &str) {
    match (plain, forced) {
        (Assessment::Refused(a @ Refusal::LoginShellExit(_)), Assessment::Refused(b)) => assert_eq!(a, b, "{text:?}"),
        (Assessment::Refused(a), Assessment::Hold { forced: true, .. }) => assert!(a.force_overrides(), "{text:?}"),
        (Assessment::Hold { forced: false, risks: a }, Assessment::Hold { forced: true, risks: b }) => assert_eq!(a, b, "{text:?}"),
        (Assessment::Pass, Assessment::Hold { forced: true, risks }) => assert!(risks.is_empty(), "{text:?}"),
        // Nothing is asked about an empty text.
        (Assessment::Pass, Assessment::Pass) => assert!(text.is_empty(), "{text:?}"),
        other => panic!("{other:?} for {text:?}"),
    }
}

fuzz_target!(|text: &str| {
    for context in [Context::Interactive, Context::Job] {
        let plain = assess_posix(text, context, false);
        check_force(&plain, &assess_posix(text, context, true), text);
        if plain != Assessment::Pass {
            let behind = assess_posix(&format!("true\n{text}"), context, false);
            assert_ne!(behind, Assessment::Pass, "a harmless line in front hides {text:?}");
        }
    }
    check_force(&assess_powershell(text, false), &assess_powershell(text, true), text);
    check_force(&assess_powershell_exec(text, false), &assess_powershell_exec(text, true), text);

    if !assess_local_in(text, Dialect::Posix).is_empty() {
        assert!(!assess_local_in(&format!("true\n{text}"), Dialect::Posix).is_empty(), "a harmless line in front hides {text:?}");
    }
    let _ = assess_local_in(text, Dialect::Windows);
    let _ = assess_typed_text(text);
    let _ = secret_output(text, Dialect::Posix);
    let _ = secret_output(text, Dialect::Windows);
});
