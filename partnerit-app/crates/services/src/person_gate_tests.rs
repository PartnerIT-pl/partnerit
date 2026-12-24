//! The person's openings ask the login gate first, like an agent's connect: without a valid login no new session starts,
//! whatever the arguments say. What runs already is not asked again.

use crate::gate::Gate;
use crate::services::{Services, ServicesConfig};
use std::sync::Arc;

#[tokio::test]
async fn no_opening_of_the_person_starts_without_a_login() {
    let dir = tempfile::tempdir().unwrap();
    let manager = Arc::new(crate::pty_host::Manager::new(Vec::new(), "/".into()));
    let services = |allow_all| {
        Services::new(ServicesConfig {
            kube: None,
            ui: Arc::new(crate::ui::NoUi),
            gate: Gate::new(allow_all),
            manager: manager.clone(),
            data_dir: dir.path().join("data"),
            runtime_dir: dir.path().join("run"),
            resource_dir: None,
            program: dir.path().join("bin/partnerit-core"),
            core: crate::services::test_core(),
            standalone: false,
            hooks: Default::default(),
        })
    };
    // The refusal of the gate, not that of services that do not run: the gate comes first.
    for (allow_all, code) in [(false, "login_required"), (true, "services_stopped")] {
        let s = services(allow_all);
        s.link().attach_local(1, None);
        let ssh = crate::ssh_person::UserSshOpen { address: Some("127.0.0.1".into()), account: Some("tester".into()), cols: 80, rows: 24, ..Default::default() };
        assert_eq!(crate::ssh_person::user_ssh_open(&s, &manager, ssh).await.unwrap_err().code, code, "ssh");
        let rdp = crate::desktop_person::UserRdpOpen { address: Some("127.0.0.1".into()), account: Some("tester".into()), ..Default::default() };
        assert_eq!(crate::desktop_person::user_rdp_open(&s, rdp).await.unwrap_err().code, code, "rdp");
        let vnc = crate::desktop_person::UserVncOpen { address: Some("127.0.0.1".into()), ..Default::default() };
        assert_eq!(crate::desktop_person::user_vnc_open(&s, vnc).await.unwrap_err().code, code, "vnc");
        let web = crate::web_person::UserWebOpen { url: Some("https://127.0.0.1/".into()), ..Default::default() };
        assert_eq!(crate::web_person::user_web_open(&s, None, web).await.unwrap_err().code, code, "web");
        let external = crate::web_person::WebOpenExternal { url: Some("https://127.0.0.1/".into()), ..Default::default() };
        assert_eq!(crate::web_person::web_open_external(&s, Some(1), external).unwrap_err().code, code, "the person's own browser");
    }
}
