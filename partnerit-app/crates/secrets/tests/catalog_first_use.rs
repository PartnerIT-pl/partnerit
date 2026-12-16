//! Eight threads use the catalog for the first time at once. Alone in its file: another test in the same process would
//! have loaded it already.

use std::sync::Barrier;

use partnerit_secrets::scan;

#[test]
fn first_use_by_several_threads_at_once() {
    let value = format!("rl{}_acct_{}", "wy", "q7Zx1Vb9Kp3Rt8Lw2Yd6Jh4Nc5Mg0Tf7Us1Ea9Bi3Ok");
    let text = format!("{}use {value} now\n", "an ordinary line\n".repeat(500));
    let start = Barrier::new(8);
    std::thread::scope(|s| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    (0..20).map(|_| scan(&text).iter().map(|h| text[h.range()].to_string()).collect::<Vec<_>>()).collect::<Vec<_>>()
                })
            })
            .collect();
        for t in threads {
            assert!(t.join().unwrap().iter().all(|found| *found == [value.clone()]));
        }
    });
}
