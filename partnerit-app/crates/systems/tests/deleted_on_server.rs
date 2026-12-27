//! The mark of a local copy whose system was deleted on the server. All values are visibly fake.

use partnerit_systems::{Error, Registry};

const AT: &str = "2026-12-27T10:00:00.000Z";

#[test]
fn the_mark_survives_a_restart_is_no_change_and_ends_when_the_server_has_the_system_again() {
    let dir = tempfile::tempdir().unwrap();
    let r = Registry::open(dir.path()).unwrap();
    let shop = r.create_system("Shop", "shop", &[], "user-a").unwrap();
    let other = r.create_system("Other", "other", &[], "user-a").unwrap();
    let before = r.last_change();
    assert!(!r.keep_local(&shop.id).unwrap(), "nothing to decide without the mark");

    let marked = r.mark_deleted_on_server(&[(shop.id.to_uppercase(), AT.into()), ("00000000-0000-4000-8000-0000000000ff".into(), AT.into())]).unwrap();
    assert_eq!(marked.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), [shop.id.as_str()], "a system this core does not hold is passed over");
    assert!(r.mark_deleted_on_server(&[(shop.id.clone(), AT.into())]).unwrap().is_empty(), "marked once");
    // A time the server should not have sent is replaced, not stored.
    let odd = r.mark_deleted_on_server(&[(other.id.clone(), "yesterday".into())]).unwrap();
    assert_ne!(odd[0].deleted_on_server.as_ref().unwrap().deleted_at, "yesterday");
    assert!(r.back_on_server(&other.id).unwrap().is_some() && r.back_on_server(&other.id).unwrap().is_none());

    assert!(r.keep_local(&shop.id).unwrap() && !r.keep_local(&shop.id).unwrap());
    assert!(matches!(r.keep_local("unknown"), Err(Error::UnknownSystem(_))));
    assert_eq!(r.last_change(), before, "nothing of it is for the server");
    drop(r);

    let r = Registry::open(dir.path()).unwrap();
    let mark = r.system(&shop.id).unwrap().deleted_on_server.unwrap();
    assert_eq!((mark.deleted_at.as_str(), mark.kept), (AT, true));
    assert_eq!(r.deleted_on_server().into_iter().collect::<Vec<_>>(), [shop.id.clone()]);
    assert_eq!(r.back_on_server(&shop.id).unwrap().unwrap().id, shop.id, "a kept copy loses the mark too");
    assert!(r.deleted_on_server().is_empty());
}
