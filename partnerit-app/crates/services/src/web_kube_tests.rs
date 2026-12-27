//! A web session to a panel inside a Kubernetes cluster end to end (job-kps7), as an agent opens it: `tmux_web_open` with
//! `kubernetes` through the MCP host, the knowledge layer's `kubectl port-forward` with a linked context, the core's browser
//! with the name the agent gave. Two clusters run the same body ([`run`]):
//!
//! - [`a_panel_inside_a_cluster_through_a_stand_in_port_forward`]: a stand-in for `kubectl port-forward`
//!   (`tests/kube-forward/fake_port_forward.py`) that relays to a test server of this process. Runs with every
//!   `cargo test`; prints SKIP without a browser or python3.
//! - [`a_panel_inside_a_real_k3s_cluster`] (`#[ignore]`d): k3s in a local privileged container
//!   (`partnerit-k3s-kps7-test-<pid>`, 2 GiB, API on 127.0.0.1 only) with a pod and a service that print the `Host`
//!   header, and k3s's own `kubectl` on this side. It needs the images `rancher/k3s:v1.37.3-k3s1` and `python:3-alpine`
//!   (the test downloads nothing; it builds a pause image from `alpine:latest`) and prints SKIP without them:
//!   `cargo test -p partnerit-services --lib web_kube_tests -- --ignored --nocapture`. The container is removed at the end.
//!
//! All names, addresses and values are fake; the kubeconfig is the test cluster's own, in a temporary directory.

#[path = "../../ssh/tests/common/mod.rs"]
mod common;

use crate::sessions::{kube_tunnel_rows, web_rows_with, HolderView};
use common::*;
use partnerit_feed::partnerit_kb::{BindingInput, Kb};
use partnerit_identity::ConversationId;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, FarEnd, KubeSetup, Options, SessionSource, Settings};
use partnerit_systems::{ClusterEvidence, CoreRef, Registry};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const URL: &str = "http://grafana.shop.example.test/";
const CORE: &str = "ops@ws.example.test (core-00000000000000000000000000000007)";

struct Nobody;
impl partnerit_secrets::IncidentSink for Nobody {
    fn record(&self, _: partnerit_secrets::Incident) {}
}

/// The cluster a run forwards into.
struct Cluster {
    /// `kubectl` (k3s's own, or the stand-in's wrapper).
    program: PathBuf,
    /// The home of the core's kubectl: `.kube/config` has the context `k3s-demo`.
    home: PathBuf,
    server: String,
    /// The stand-in's state directory (its `pf-pid` and `pf-mode`); `None` for k3s.
    stand_in: Option<PathBuf>,
}

fn other(c: &ConversationId) -> HolderView {
    HolderView { kind: "other", id: c.id8().to_string(), cli: None, terminal: None, workspace: None }
}

/// A server that answers every request with a page naming its `Host` header, as the pod of the k3s run does.
async fn host_echo() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let host = text.lines().find_map(|l| l.strip_prefix("Host: ").or_else(|| l.strip_prefix("host: "))).unwrap_or("").trim().to_string();
                let body = format!("<html><head><title>Panel</title></head><body><p>Host: {host}</p></body></html>");
                let _ = c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
            });
        }
    });
    port
}

#[test]
fn a_panel_inside_a_cluster_through_a_stand_in_port_forward() {
    if let Err(e) = partnerit_web::find_browser(None) {
        println!("SKIP: no browser: {e}");
        return;
    }
    if Command::new("python3").arg("--version").output().is_err() {
        println!("SKIP: no python3 for the port-forward stand-in");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(3).enable_all().build().unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let backend = host_echo().await;
        let pf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/kube-forward/fake_port_forward.py");
        let state = dir.path().join("state");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(home.join(".kube")).unwrap();
        // Discovery reads the file with `config view`, which the stand-in fails: the file is unreadable then, and the
        // binding stays as it was recorded (`follow_files` leaves a binding of an unreadable file alone).
        std::fs::write(home.join(".kube/config"), "fake: not read\n").unwrap();
        let program = dir.path().join("bin/kubectl");
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        let script = format!("#!/bin/sh\ncase \" $* \" in *\" port-forward \"*) exec python3 -I '{}' '{}' 127.0.0.1:{backend} \"$@\";; esac\nexit 1\n", pf.display(), state.display());
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        run(Cluster { program, home, server: "https://k3s.example.test:6443".into(), stand_in: Some(state) }).await;
    });
}

/// A container this test made, removed by it.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-fv", &self.0]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

fn docker(args: &[&str]) -> std::process::Output {
    Command::new("docker").args(args).stdin(Stdio::null()).output().expect("docker")
}

const K3S_IMAGE: &str = "rancher/k3s:v1.37.3-k3s1";
const PAUSE_IMAGE: &str = "partnerit-kps7-pause:test";
const OBJECTS: &str = r#"
apiVersion: v1
kind: Namespace
metadata: {name: monitoring}
---
apiVersion: v1
kind: Pod
metadata: {name: grafana, namespace: monitoring, labels: {app: grafana}}
spec:
  containers:
  - name: web
    image: docker.io/library/python:3-alpine
    imagePullPolicy: Never
    command: ["python3", "-c", "import http.server as h\nclass H(h.BaseHTTPRequestHandler):\n  def do_GET(s):\n    b=('<html><body><p>Host: %s</p></body></html>' % s.headers.get('Host')).encode()\n    s.send_response(200); s.send_header('Content-Type','text/html'); s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)\nh.HTTPServer(('',3000),H).serve_forever()"]
    ports: [{containerPort: 3000}]
---
apiVersion: v1
kind: Service
metadata: {name: grafana, namespace: monitoring}
spec:
  selector: {app: grafana}
  ports: [{port: 3000, targetPort: 3000}]
"#;

#[test]
#[ignore = "starts a privileged k3s container of about 2 GiB; run with --ignored"]
fn a_panel_inside_a_real_k3s_cluster() {
    if let Err(e) = partnerit_web::find_browser(None) {
        println!("SKIP: no browser: {e}");
        return;
    }
    if Command::new("docker").args(["version", "--format", "{{.Server.Version}}"]).output().map(|o| !o.status.success()).unwrap_or(true) {
        println!("SKIP: docker is not available");
        return;
    }
    for image in [K3S_IMAGE, "python:3-alpine", "alpine:latest"] {
        if !docker(&["image", "inspect", image]).status.success() {
            println!("SKIP: the image {image} is not here (the test downloads nothing)");
            return;
        }
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("Dockerfile"), "FROM alpine:latest\nENTRYPOINT [\"sleep\", \"2147483647\"]\n").unwrap();
    let out = docker(&["build", "-q", "-t", PAUSE_IMAGE, dir.path().to_str().unwrap()]);
    assert!(out.status.success(), "the pause image: {}", String::from_utf8_lossy(&out.stderr));
    let name = format!("partnerit-k3s-kps7-test-{}", std::process::id());
    // Privileged, because the node runs a pod; the eviction limits are off, so a full disk of the workstation does not
    // taint the node. The API is published on 127.0.0.1 only.
    let out = docker(&[
        "run", "-d", "--name", &name, "--privileged", "--memory", "2g", "--memory-swap", "2g", "-p", "127.0.0.1::6443", K3S_IMAGE,
        "server", "--disable", "traefik,metrics-server,servicelb,local-storage,coredns", "--pause-image", "docker.io/library/partnerit-kps7-pause:test",
        "--tls-san", "127.0.0.1", "--kubelet-arg=eviction-hard=imagefs.available<1%,nodefs.available<1%", "--kubelet-arg=image-gc-high-threshold=100", "--kubelet-arg=image-gc-low-threshold=99",
    ]);
    assert!(out.status.success(), "docker run: {}", String::from_utf8_lossy(&out.stderr));
    let container = Container(name.clone());
    let admin = |args: &[&str]| {
        let mut all = vec!["exec", name.as_str(), "kubectl"];
        all.extend_from_slice(args);
        docker(&all)
    };
    let until = Instant::now() + Duration::from_secs(120);
    while !String::from_utf8_lossy(&admin(&["get", "nodes"]).stdout).contains(" Ready ") {
        assert!(Instant::now() < until, "the k3s node did not become ready");
        std::thread::sleep(Duration::from_secs(2));
    }
    // The images of the pod, from this side: nothing is downloaded.
    let save = Command::new("docker").args(["save", PAUSE_IMAGE, "python:3-alpine"]).stdout(Stdio::piped()).spawn().unwrap();
    let st = Command::new("docker").args(["exec", "-i", &name, "ctr", "-n", "k8s.io", "images", "import", "-"]).stdin(save.stdout.unwrap()).stdout(Stdio::null()).status().unwrap();
    assert!(st.success(), "importing the images");
    // The API server answers before it accepts every object (the default service account comes a moment later).
    let until = Instant::now() + Duration::from_secs(90);
    loop {
        let mut apply = Command::new("docker").args(["exec", "-i", &name, "kubectl", "apply", "-f", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        std::io::Write::write_all(apply.stdin.as_mut().unwrap(), OBJECTS.as_bytes()).unwrap();
        drop(apply.stdin.take());
        let out = apply.wait_with_output().unwrap();
        if out.status.success() {
            break;
        }
        assert!(Instant::now() < until, "the objects: {}", String::from_utf8_lossy(&out.stderr));
        std::thread::sleep(Duration::from_secs(2));
    }
    let until = Instant::now() + Duration::from_secs(120);
    while !String::from_utf8_lossy(&admin(&["-n", "monitoring", "get", "pod", "grafana", "-o", "jsonpath={.status.phase}"]).stdout).contains("Running") {
        assert!(Instant::now() < until, "the pod did not start: {}", String::from_utf8_lossy(&admin(&["-n", "monitoring", "describe", "pod", "grafana"]).stdout));
        std::thread::sleep(Duration::from_secs(2));
    }
    // k3s's own kubectl on this side: the binary is a multi-call program that is kubectl by its name.
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    assert!(docker(&["cp", &format!("{name}:/bin/k3s"), bin.join("k3s").to_str().unwrap()]).status.success());
    std::os::unix::fs::symlink(bin.join("k3s"), bin.join("kubectl")).unwrap();
    let port = String::from_utf8_lossy(&docker(&["port", &name, "6443/tcp"]).stdout).lines().find_map(|l| l.strip_prefix("127.0.0.1:").map(|p| p.trim().to_string())).expect("the API port");
    let server = format!("https://127.0.0.1:{port}");
    let config = String::from_utf8_lossy(&docker(&["exec", &name, "cat", "/etc/rancher/k3s/k3s.yaml"]).stdout).replace("https://127.0.0.1:6443", &server).replace(": default\n", ": k3s-demo\n");
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".kube")).unwrap();
    std::fs::write(home.join(".kube/config"), config).unwrap();
    println!("container {name}: k3s with the service monitoring/grafana:3000, API at {server}");
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(3).enable_all().build().unwrap();
    rt.block_on(run(Cluster { program: bin.join("kubectl"), home, server, stand_in: None }));
    drop(container);
}

/// The body both clusters run.
async fn run(c: Cluster) {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let data = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("registry")).unwrap();
    let systems = Arc::new(Registry::open(&data.path().join("registry")).unwrap());
    let kb = Arc::new(Kb::open(&data.path().join("kb")).unwrap());
    let host = partnerit_mcp::Host::new(partnerit_mcp::HostConfig { app_version: "test".into(), user_id: Some("user-test".into()) }, fx.audit.clone());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), None, fx.audit.clone(), Arc::new(Nobody), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let file = c.home.join(".kube/config");
    let env = partnerit_feed::partnerit_kb::kubernetes::KUBECTL_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
    layer.set_kube(KubeSetup { program: LocalProgram { program: c.program.clone().into(), env, directory: Some(c.home.clone()) }, files: vec![file.clone()], home: Some(c.home.clone()), default_file: Some(file) });
    // The cluster and this core's linked context, as a link by the person leaves them.
    let cluster = systems.create_cluster(&ClusterEvidence::new(&c.server, Some("00000000-0000-4000-8000-00000000c5a7"), None).unwrap(), "k3s-demo", None).unwrap();
    kb.record_binding(&cluster.id, &BindingInput { protocol: "k8s".into(), core: CORE.into(), config: "~/.kube/config".into(), name: "k3s-demo".into(), server: Some(c.server.clone()), state: Some("ok".into()), command: "kubectl --context <context> version".into(), ..BindingInput::default() }, None).unwrap();
    assert_eq!(layer.linked_contexts().len(), 1, "the context is linked");

    let tmp = tempfile::tempdir().unwrap();
    let st = crate::web::settings(&tmp.path().join("run"), &tmp.path().join("data"), Some("user-test".into()));
    let (web, asked) = crate::web_prompts::allowing_tunnel_ends(fx.audit.clone(), st);
    assert!(web.mgr.set_kube_tunnels(crate::web_kube::forwards(&layer, &crate::tunnel_watch::TunnelWatch::on(&fx.audit))));
    partnerit_web_tools::register_tools(host.registry(), &web.mgr).unwrap();
    let who = ConversationId::native("test-web-kube-a").unwrap();
    let call = |tool: &'static str, args: serde_json::Value| {
        let (host, who) = (&host, &who);
        async move { host.call_tool_direct(who, partnerit_mcp::CliKind::Claude, tool, args.as_object().cloned()).await }
    };
    let kube = json!({"context": "k3s-demo", "namespace": "monitoring", "service": "grafana", "port": 3000});

    // 1. Refusals before anything runs: a context that is not linked, `via` with `kubernetes`, a malformed namespace.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the cluster's dashboard", "name": "ai-grafana", "kubernetes": {"context": "nope", "namespace": "monitoring", "service": "grafana", "port": 3000}})).await;
    assert!(is_error && text.contains("Nothing was opened") && text.contains("kb_targets"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "kubernetes": kube, "via": {"target": "tester@bastion.example.test"}})).await;
    assert!(is_error && text.contains("`via`, `kubernetes`, `aws_ssm`, `gcp_iap` and `azure_bastion`"), "{text}");
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "x", "kubernetes": {"context": "k3s-demo", "namespace": "-n", "service": "grafana", "port": 3000}})).await;
    assert!(is_error && text.contains("namespace"), "{text}");
    assert!(web.mgr.list().is_empty() && fx.audit_records("kube_forward_opened").is_empty(), "nothing was opened");

    // 2. The panel by an ingress name that resolves nowhere but inside the cluster: the forward carries it, the page sees
    //    the name the agent gave.
    let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the cluster's dashboard", "name": "ai-grafana", "kubernetes": kube})).await;
    assert!(!is_error, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"text": text}));
    assert_eq!((&v["tunnel"]["kind"], &v["tunnel"]["context"], &v["tunnel"]["forward"]), (&json!("kubernetes"), &json!("k3s-demo"), &json!("monitoring/service/grafana:3000")), "{text}");
    assert_eq!(*asked.lock().unwrap(), [v["tunnel"]["forward"].as_str().unwrap()], "the person was asked where the address leads, once and not for the opens that failed");
    let (text, is_error) = call("tmux_web_snapshot", json!({"session": "ai-grafana"})).await;
    assert!(!is_error && text.contains("Host: grafana.shop.example.test"), "the page saw the name the agent gave: {text}");

    // 3. The sessions panel: the web row names the forward, and the forward has its own tunnel row with the session's name.
    let rows = web_rows_with(&web.mgr, other);
    let page = rows.iter().find(|r| r.name == "ai-grafana").and_then(|r| r.web.clone()).expect("the web row");
    assert_eq!((page.kubernetes.as_deref(), page.kubernetes_forward.as_deref(), page.via.as_deref()), (Some("k3s-demo"), Some("monitoring/service/grafana:3000"), None));
    let tunnels = kube_tunnel_rows(&web.mgr);
    assert_eq!(tunnels.len(), 1, "{tunnels:?}");
    let t = tunnels[0].tunnel.clone().unwrap();
    assert_eq!((tunnels[0].name.as_str(), tunnels[0].target.as_str(), t.kind, t.remote.as_str()), ("ai-grafana", "k3s-demo", "kubernetes", "monitoring/service/grafana:3000"));
    assert_eq!((tunnels[0].host.as_str(), tunnels[0].phase, tunnels[0].state), ("grafana:3000", "ready", "OPEN"), "titled with what it reaches (job-r56o)");
    let local: u16 = t.local.strip_prefix("127.0.0.1:").and_then(|p| p.parse().ok()).expect("a TCP local end");

    // 4. The knowledge base: the session's host is the cluster, its way in a web entry of the cluster's record that names
    //    what the core forwards to.
    let src = crate::kb_sources::WebSource(Arc::downgrade(&web.mgr));
    assert!(matches!(src.far_end("ai-grafana"), Some(FarEnd::Record { record, .. }) if record == cluster.id));
    let way = src.connection("ai-grafana").expect("the way in");
    assert_eq!((way.url.as_deref(), way.kubernetes.as_deref(), way.via.as_deref()), (Some("http://grafana.shop.example.test"), Some("monitoring/service/grafana:3000"), None));
    layer.record_connection(&cluster, "web", &way).unwrap();
    let entry = kb.access_entries(&cluster.id, &cluster.systems, false).into_iter().find(|e| e.protocol == "web").expect("a web entry on the cluster");
    assert_eq!(entry.kubernetes.as_deref(), Some("monitoring/service/grafana:3000"));

    // 5. The agent closes the session: the forward goes with it.
    let (text, is_error) = call("tmux_web_close", json!({"session": "ai-grafana"})).await;
    assert!(!is_error, "{text}");
    assert!(kube_tunnel_rows(&web.mgr).is_empty(), "the forward's row went");
    assert!(std::net::TcpStream::connect(("127.0.0.1", local)).is_err(), "nothing listens on the forward's port");

    // 6. The person's own session through the same forward, ended by Disconnect.
    let attempt = partnerit_tool_common::attempt::Attempt::new(|_| {});
    let k = partnerit_web_tools::WebKube { context: "k3s-demo".into(), namespace: "monitoring".into(), service: Some("grafana".into()), port: 3000, ..Default::default() };
    let opened = web
        .mgr
        .open_person(partnerit_web_tools::PersonOpen { url: URL.into(), by: "user-test".into(), attempt: attempt.clone(), kubernetes: Some(k), ..Default::default() })
        .await
        .unwrap_or_else(|f| panic!("open_person: {} {}", f.kind, f.message));
    let until = Instant::now() + Duration::from_secs(30);
    while attempt.state() == partnerit_tool_common::attempt::AttemptState::Running && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(attempt.state(), partnerit_tool_common::attempt::AttemptState::Succeeded, "the person's page loaded through the forward");
    assert_eq!(kube_tunnel_rows(&web.mgr).len(), 1);
    assert!(web.mgr.disconnect_by_user(&opened.session, "user-test").await);
    assert!(kube_tunnel_rows(&web.mgr).is_empty(), "Disconnect closed the person's forward");

    // 6b. Stand-in only (job-r56o): a forward that is still being opened has its row, titled with what it reaches, and the
    //     person's Disconnect stops it.
    if let Some(state) = &c.stand_in {
        std::fs::write(state.join("pf-mode"), "silent").unwrap();
        std::fs::remove_file(state.join("pf-pid")).unwrap();
        let person = async {
            let until = Instant::now() + Duration::from_secs(20);
            while !state.join("pf-pid").exists() || std::fs::read_to_string(state.join("pf-pid")).unwrap().is_empty() {
                assert!(Instant::now() < until, "kubectl was not started");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let rows = kube_tunnel_rows(&web.mgr);
            assert!(web.mgr.list().is_empty() && rows.len() == 1, "{rows:?}");
            let t = rows[0].tunnel.clone().unwrap();
            assert_eq!((rows[0].name.as_str(), rows[0].host.as_str(), rows[0].target.as_str(), rows[0].phase, rows[0].state), ("ai-slow", "grafana:3000", "k3s-demo", "connecting", "CONNECTING"));
            assert_eq!((t.kind, t.remote.as_str(), t.local.as_str()), ("kubernetes", "monitoring/service/grafana:3000", ""));
            assert!(!web.mgr.disconnect_by_user("ai-other", "user-test").await);
            assert!(web.mgr.disconnect_by_user("ai-slow", "user-test").await);
        };
        let start = Instant::now();
        let ((text, is_error), ()) = tokio::join!(call("tmux_web_open", json!({"url": URL, "purpose": "read the cluster's dashboard", "name": "ai-slow", "kubernetes": kube})), person);
        assert!(is_error && text.contains("The user stopped this session"), "{text}");
        assert!(start.elapsed() < Duration::from_secs(25), "not after the forward's own limit");
        assert!(kube_tunnel_rows(&web.mgr).is_empty() && web.mgr.list().is_empty());
        let pid: i32 = std::fs::read_to_string(state.join("pf-pid")).unwrap().trim().parse().unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while Path::new(&format!("/proc/{pid}/cmdline")).exists() && !std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default().is_empty() {
            assert!(Instant::now() < until, "kubectl still runs");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(fx.audit_records("web_disconnect").iter().any(|l| l["data"]["session"] == "ai-slow" && l["data"]["opening"] == true));
        std::fs::remove_file(state.join("pf-mode")).unwrap();
    }

    // 7. Stand-in only: a forward that dies and cannot be started again ends its session.
    if let Some(state) = &c.stand_in {
        let (text, is_error) = call("tmux_web_open", json!({"url": URL, "purpose": "read the cluster's dashboard", "name": "ai-grafana-2", "kubernetes": kube})).await;
        assert!(!is_error, "{text}");
        let state_of = |name: &str| {
            let rows = web_rows_with(&web.mgr, other);
            let row = rows.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("the row of {name}: {rows:?}"));
            (row.state, row.phase, row.target.clone(), row.web.clone().unwrap().tunnel_state.expect("a tunnelled session's row"))
        };
        let (row, _, _, t) = state_of("ai-grafana-2");
        assert_eq!((row, t.state, t.restarts, t.restart_limit, t.restart_reason, t.reason), ("READY", "open", 0, None, None, None));
        let kill = || {
            let pid: i32 = std::fs::read_to_string(state.join("pf-pid")).unwrap().trim().parse().unwrap();
            unsafe { libc::kill(pid, libc::SIGKILL) };
            pid
        };
        // It ends once and is started again: the row counts it (job-kti1).
        let first = kill();
        let until = Instant::now() + Duration::from_secs(20);
        while state_of("ai-grafana-2").3.restarts == 0 || std::fs::read_to_string(state.join("pf-pid")).unwrap().trim().parse::<i32>().is_ok_and(|p| p == first) {
            assert!(Instant::now() < until, "the restart is not in the row");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (row, _, _, t) = state_of("ai-grafana-2");
        assert_eq!((row, t.state, t.restarts, t.restart_limit, t.restart_window_secs, t.restart_reason.as_deref(), t.restarted_at_ms.is_some()), ("READY", "open", 1, Some(3), Some(120), Some("failed"), true));
        // Until it forwards again: a kill before that would be the restart's own failure.
        tokio::time::sleep(Duration::from_secs(1)).await;
        std::fs::write(state.join("pf-mode"), "expired").unwrap();
        kill();
        let until = Instant::now() + Duration::from_secs(30);
        // Until the session's end is recorded: the browser shows ENDED a moment before the record is written.
        while !fx.audit_records("web_ended").iter().any(|l| l["data"]["session"] == "ai-grafana-2") {
            assert!(Instant::now() < until, "the session did not end with its forward");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        // The session is gone, its row says why in codes until the person takes it away (job-kti1).
        assert!(web.mgr.list().is_empty() && kube_tunnel_rows(&web.mgr).is_empty());
        let (row, phase, target, t) = state_of("ai-grafana-2");
        assert_eq!((row, phase, target.as_str()), ("ENDED", "closed", "http://grafana.shop.example.test"));
        assert_eq!((t.state, t.restarts, t.reason.as_deref(), t.cause.as_deref(), t.ended_at_ms.is_some()), ("ended", 2, Some("restart_failed"), Some("login_expired"), true), "why kubectl could not be started again, not why it had ended");
        let page = web_rows_with(&web.mgr, other).into_iter().find(|r| r.name == "ai-grafana-2").and_then(|r| r.web).unwrap();
        assert_eq!((page.title.as_str(), page.url.as_str()), ("Panel", URL), "the page it was on last");
        assert!(web.mgr.disconnect_by_user("ai-grafana-2", "user-test").await);
        assert!(web_rows_with(&web.mgr, other).is_empty() && !web.mgr.disconnect_by_user("ai-grafana-2", "user-test").await);
        // One that cannot be opened has a row with the code of its record; the agent's result has no field for it. A
        // session of the same name that opens takes its place.
        std::fs::write(state.join("pf-mode"), "notfound").unwrap();
        let args = json!({"url": URL, "purpose": "read the cluster's dashboard", "name": "ai-grafana-3", "kubernetes": kube});
        let (text, is_error) = call("tmux_web_open", args.clone()).await;
        assert!(is_error && !text.contains("tunnel_failure"), "{text}");
        let (row, phase, target, t) = state_of("ai-grafana-3");
        assert_eq!((row, phase, target.as_str(), t.state, t.restarts, t.reason.as_deref()), ("ENDED", "closed", "http://grafana.shop.example.test", "failed", 0, Some("failed")));
        // While it is tried again the ended row is gone, which would hide the forward's own; Disconnect stops the retry and
        // leaves nothing.
        std::fs::write(state.join("pf-mode"), "silent").unwrap();
        let person = async {
            let until = Instant::now() + Duration::from_secs(20);
            while kube_tunnel_rows(&web.mgr).is_empty() {
                assert!(Instant::now() < until, "the retry has no row");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let (kept, rows) = (web_rows_with(&web.mgr, other), kube_tunnel_rows(&web.mgr));
            assert!(web.mgr.disconnect_by_user("ai-grafana-3", "user-test").await);
            (kept, rows)
        };
        let ((text, is_error), (kept, rows)) = tokio::join!(call("tmux_web_open", args.clone()), person);
        assert!(is_error && text.contains("The user stopped this session"), "{text}");
        assert!(kept.is_empty(), "the ended row hides the retry: {kept:?}");
        assert_eq!(rows.iter().map(|r| (r.name.as_str(), r.state)).collect::<Vec<_>>(), [("ai-grafana-3", "CONNECTING")]);
        assert!(web_rows_with(&web.mgr, other).is_empty() && kube_tunnel_rows(&web.mgr).is_empty());
        std::fs::remove_file(state.join("pf-mode")).unwrap();
        let (text, is_error) = call("tmux_web_open", args).await;
        assert!(!is_error, "{text}");
        assert_eq!((web_rows_with(&web.mgr, other).len(), state_of("ai-grafana-3").3.state), (1, "open"));
        // Closed by the agent: no row stays.
        let (text, is_error) = call("tmux_web_close", json!({"session": "ai-grafana-3"})).await;
        assert!(!is_error, "{text}");
        assert!(web_rows_with(&web.mgr, other).is_empty());
    }
    web.end("core_stopped", "the test ended").await;

    // 8. The audit log: the forwards' opening and closing, the session's record names the forward, the agent's calls.
    let opened = fx.audit_records("kube_forward_opened");
    let want = if c.stand_in.is_some() { 4 } else { 2 };
    assert_eq!(opened.len(), want, "{opened:?}");
    assert!(opened.iter().all(|o| o["host"] == json!(cluster.id) && o["data"]["command"].as_str().unwrap().contains("--context k3s-demo -n monitoring port-forward --address 127.0.0.1 service/grafana :3000")), "{opened:?}");
    assert!(opened.iter().any(|o| o["data"]["by"] == "person") && opened.iter().any(|o| o["data"]["by"] == "agent" && o["conversation"] == json!(who.as_str())));
    let closed = fx.audit_records("kube_forward_closed");
    assert_eq!(closed.len(), want, "{closed:?}");
    let web_opened = fx.audit_records("web_opened");
    assert!(web_opened.iter().any(|l| l["data"]["tunnel"] == "kubernetes" && l["data"]["context"] == "k3s-demo" && l["data"]["forward"] == "monitoring/service/grafana:3000"), "{web_opened:?}");
    let calls: Vec<String> = fx.audit_records("tool_call_finished").iter().map(|l| l.to_string()).filter(|l| l.contains("tmux_web_open")).collect();
    assert!(calls.len() >= 4, "the opens are recorded as the agent's calls: {calls:?}");
    let ended = fx.audit_records("web_ended");
    assert!(ended.iter().all(|l| l["data"]["tunnelled"] == true), "{ended:?}");
    if c.stand_in.is_some() {
        assert!(closed.iter().any(|l| l["data"]["reason"].as_str().is_some_and(|r| r.contains("could not be started again"))), "{closed:?}");
        assert!(ended.iter().any(|l| l["data"]["code"] == "forward_closed" && l.to_string().contains("the kubectl port-forward ended")), "the session's end names its forward: {ended:?}");
    }
}
