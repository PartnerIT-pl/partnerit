//! The bundled `bd` on a computer without git (job-vgu8). A program of its own, because `bd` gets the `PATH` of the process
//! and this one is changed. The database is in a temporary directory outside the repository; all values are visibly fake.
//!
//! When the executable has not been fetched, the test fails with a message that says so; set
//! `PARTNERIT_BEADS_SKIP_WITHOUT_BD=1` to skip it instead.

use partnerit_beads::{Beads, Config, Target, VerifiedBd};

#[test]
fn answers_are_json_without_a_warning_about_the_role() {
    let bd = match VerifiedBd::locate(None) {
        Ok(bd) => bd,
        Err(e) if std::env::var_os("PARTNERIT_BEADS_SKIP_WITHOUT_BD").is_some() => {
            eprintln!("SKIPPED: the bundled bd is not available ({e}); run partnerit-app/sidecars/fetch.sh");
            return;
        }
        Err(e) => panic!("the bundled bd is not available: {e}. Run partnerit-app/sidecars/fetch.sh (or set PARTNERIT_BEADS_SKIP_WITHOUT_BD=1 to skip)"),
    };
    let root = tempfile::tempdir().unwrap();
    let empty = root.path().join("empty-path");
    std::fs::create_dir(&empty).unwrap();
    // The only test of this program, so nothing else reads the environment now.
    std::env::set_var("PATH", &empty);
    let beads = Beads::new(Config::new(root.path().join("data"), "tester"), bd).unwrap();
    let db = beads.database(Target::system("0a1b2c3d-0000-4000-8000-000000000001").unwrap(), "fa").unwrap();
    let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    for argv in [args(&["create", "without git"]), args(&["list"]), args(&["ready"])] {
        let out = db.run(&argv).unwrap();
        assert!(out.json.is_some() && out.stderr.is_empty(), "{argv:?}: {} {}", out.stdout, out.stderr.expose());
    }
    // What bd says about the call itself still arrives.
    let e = db.run(&args(&["show", "fa-none"])).unwrap_err();
    assert!(e.to_string().contains("exit code"), "{e}");
}
