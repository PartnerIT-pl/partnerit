//! A core with a fake `kubectl`, shared by `kube.rs` and `targets.rs`: a shell script that answers with recorded texts. All
//! names, addresses and identifiers are fake. Nothing here reads the files of the account that runs the tests.
#![allow(dead_code)]

use crate::common::*;
use partnerit_kb::Kb;
use partnerit_kb_tools::local::LocalProgram;
use partnerit_kb_tools::{register_tools_with, Asker, Caller, KnowledgeLayer, KubeSetup, LinkRequest, Linked, LinkedContext, Options, Refusal, Settings};
use partnerit_mcp::{CliKind, Host, HostConfig};
use partnerit_secrets::{Incident, IncidentSink};
use partnerit_systems::{CoreRef, Registry};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const UID_A: &str = "aaaaaaaa-0000-4000-8000-000000000001";
pub const UID_B: &str = "bbbbbbbb-0000-4000-8000-000000000002";
pub const A: &str = "https://a.example.test:6443";
pub const B: &str = "https://b.example.test:6443";

/// `clusters/<host>/uid|ca|...` is what a cluster answers, `trusted` the authority in the person's file when it is another one; `contexts/<name>` is a failure of the context itself.
pub const KUBECTL: &str = r#"#!/bin/sh
F=@DIR@
echo "$*" >> "$F/log"
[ "$KUBERC" = off ] || exit 9
[ "$1" = config ] && [ "$5" = --context ] && { s=$(awk -F'\t' -v c="$6" '$1=="c" && $2==c {n=$3} $1=="s" && $2==n {print $3}' "$4" | sed 's|https://||; s|:.*||'); a="$F/clusters/$s/trusted"; [ -f "$a" ] || a="$F/clusters/$s/ca"; [ -f "$a" ] && printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(cat "$a")" | base64 -w0; exit 0; }
[ "$1" = config ] && { grep -q '^broken' "$4" && { echo 'error: error loading config file: FAKE-CONTENT' >&2; exit 1; }; cat "$4"; exit 0; }
config=$2; context=$4; shift 5
cluster=$(awk -F'\t' -v c="$context" '$1=="c" && $2==c {print $3}' "$config")
server=$(awk -F'\t' -v c="$cluster" '$1=="s" && $2==c {print $3}' "$config" | sed 's|https://||; s|:.*||')
C="$F/clusters/$server"
forbidden() { echo "Error from server (Forbidden): User \"viewer\" cannot read it" >&2; exit 1; }
case $(cat "$F/contexts/$context" 2>/dev/null) in
  expired) echo '{"clientVersion":{"gitVersion":"v1.34.1"}}'; echo 'error: You must be logged in to the server (Unauthorized)' >&2; exit 1 ;;
  hang) echo 'open https://login.example.test and enter FAKE-CODE' >&2; sleep 60 ;;
esac
[ -d "$C" ] || { echo "The connection to the server $server:6443 was refused - did you specify the right host or port?" >&2; exit 1; }
case "$*" in
  version*) printf '{"clientVersion":{"gitVersion":"v1.34.1"},"serverVersion":{"gitVersion":"v1.37.3+k3s1"}}' ;;
  "get namespace kube-system"*) [ -f "$C/uid" ] && cat "$C/uid" || forbidden ;;
  "get configmap kube-root-ca.crt"*) [ -f "$C/ca" ] && printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(cat "$C/ca")" || forbidden ;;
  "auth whoami"*) printf 'ops@example.test' ;;
  "auth can-i --list"*) printf 'pods   []   []   [get list watch]\ndeployments.apps   []   []   [get list patch]\n' ;;
  "auth can-i"*) echo no; exit 1 ;;
  api-resources*) printf 'applications   app   argoproj.io/v1alpha1   true   Application\npods   po   v1   true   Pod\n' ;;
  "get namespaces"*) [ -f "$C/closed" ] && forbidden; printf 'namespace/shop\nnamespace/mail\nnamespace/private-other\n' ;;
  "get storageclasses"*|"get ingressclasses"*|"get ingresses"*) echo "end 0" ;;
  "get deployments.apps"*) ns=$4; n=0
    for w in $(cat "$C/$ns" 2>/dev/null); do printf '"Deployment"\t"%s"\t"c",\t"registry.example.test/%s:1",\t%s\t\t\t\t\t\t%s\n' "$w" "$w" "$(cat "$C/argo-$w" 2>/dev/null)" "$(cat "$C/helm-$w" 2>/dev/null)"; n=$((n+1)); done; echo "end $n" ;;
  *) echo "error: unknown command" >&2; exit 1 ;;
esac
"#;

#[derive(Default)]
pub struct Recorded(pub Mutex<Vec<Incident>>);

impl IncidentSink for Recorded {
    fn record(&self, incident: Incident) {
        self.0.lock().unwrap().push(incident);
    }
}

pub struct World {
    pub fx: Fx,
    pub dir: tempfile::TempDir,
    pub kb: Arc<Kb>,
    pub systems: Arc<Registry>,
    pub host: Arc<Host>,
    pub layer: Arc<KnowledgeLayer>,
    pub incidents: Arc<Recorded>,
}

pub async fn world() -> World {
    world_with(None).await
}

/// With `bd`, the tool `bd` is registered too and the layer reads the open issues.
pub async fn world_with(bd: Option<partnerit_beads::VerifiedBd>) -> World {
    let fx = Fx::new(Script::new(), |_| {}).await;
    let dir = tempfile::tempdir().unwrap();
    for d in ["kb", "registry", "home/.kube", "clusters", "contexts"] {
        std::fs::create_dir_all(dir.path().join(d)).unwrap();
    }
    let kb = Arc::new(Kb::open(&dir.path().join("kb")).unwrap());
    let systems = Arc::new(Registry::open(&dir.path().join("registry")).unwrap());
    let host = Host::new(HostConfig { app_version: "test".into(), user_id: Some("partnerit-test-user".into()) }, fx.audit.clone());
    let incidents = Arc::new(Recorded::default());
    let settings = Settings::new(kb.root().join(partnerit_kb_tools::SETTINGS_FILE));
    let beads = bd.map(|bd| partnerit_beads::Beads::new(partnerit_beads::Config::new(dir.path().join("beads"), "app-test"), bd).unwrap());
    if let Some(b) = &beads {
        partnerit_beads::tool::register_tools(host.registry(), b.clone(), partnerit_systems::AgentRegistry::new(systems.clone()), fx.audit.clone(), Some("partnerit-test-user".into())).unwrap();
    }
    let layer = register_tools_with(host.registry(), kb.clone(), fx.mgr(), partnerit_systems::AgentRegistry::new(systems.clone()), beads, fx.audit.clone(), incidents.clone(), settings, Options::default()).unwrap();
    layer.set_core(CoreRef { instance: format!("core-{:032x}", 7), host: "ws.example.test".into(), account: "ops".into() });
    let program = dir.path().join("kubectl");
    crate::common::executable::write_executable(&program, &KUBECTL.replace("@DIR@", &dir.path().display().to_string()));
    let w = World { fx, dir, kb, systems, host, layer, incidents };
    w.cluster("a", Some(UID_A), Some("ZmFrZS1h"));
    w.cluster("b", Some(UID_B), Some("ZmFrZS1i"));
    w
}

impl World {
    pub fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    /// Gives the layer its `kubectl`; not part of [`world`], so a test can say what happens without it.
    pub fn start(&self) {
        self.start_with(self.path("kubectl"));
    }

    pub fn start_with(&self, program: PathBuf) {
        let home = self.path("home");
        let file = home.join(".kube/config");
        let env = partnerit_kb::kubernetes::KUBECTL_ENV.iter().map(|(k, v)| (k.into(), v.into())).collect();
        self.layer.set_kube(KubeSetup { program: LocalProgram { program: program.into(), env, directory: Some(home.clone()) }, files: vec![file.clone()], home: Some(home), default_file: Some(file) });
    }

    pub fn cluster(&self, name: &str, uid: Option<&str>, ca: Option<&str>) {
        let d = self.path("clusters").join(format!("{name}.example.test"));
        std::fs::create_dir_all(&d).unwrap();
        for (file, text) in [("uid", uid), ("ca", ca)] {
            match text {
                Some(t) => std::fs::write(d.join(file), t).unwrap(),
                None => drop(std::fs::remove_file(d.join(file))),
            }
        }
    }

    /// The contexts of a file: (name, server).
    pub fn config(&self, file: &str, contexts: &[(&str, &str)]) {
        let mut t: String = contexts.iter().map(|(n, s)| format!("c\t{n}\tcl-{n}\t\ns\tcl-{n}\t{s}\n")).collect();
        t.push_str("u\tsomething\n");
        std::fs::write(self.path(file), t).unwrap();
    }

    pub fn fails(&self, context: &str, how: Option<&str>) {
        std::fs::write(self.path("contexts").join(context), how.unwrap_or("")).unwrap();
    }

    /// The `kubectl` commands since the last call.
    pub fn commands(&self) -> Vec<String> {
        let log = std::fs::read_to_string(self.path("log")).unwrap_or_default();
        let _ = std::fs::remove_file(self.path("log"));
        log.lines().map(|l| l.replace(&self.dir.path().display().to_string(), "")).collect()
    }

    pub async fn link(&self, context: &str) -> Result<Linked, Refusal> {
        self.layer.link_context(Asker::Person, &LinkRequest { context, ..LinkRequest::default() }).await
    }

    pub fn context(&self, name: &str) -> Option<LinkedContext> {
        self.layer.linked_contexts().into_iter().find(|l| l.context == name)
    }

    pub fn state(&self, name: &str) -> Option<String> {
        self.context(name).and_then(|l| l.state)
    }

    pub async fn check(&self, record: &str) -> Vec<(String, &'static str)> {
        let h = self.systems.host(record).unwrap();
        self.layer.ensure_checked(Asker::Agent(&caller()), &h).await.into_iter().map(|c| (c.context, c.state)).collect()
    }

    /// A tool call as an MCP client makes it.
    pub async fn call(&self, tool: &str, args: serde_json::Value) -> (serde_json::Value, bool) {
        let (text, is_error) = self.host.call_tool_direct(&conv(81), CliKind::Claude, tool, args.as_object().cloned()).await;
        (serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text)), is_error)
    }

    pub async fn ok(&self, tool: &str, args: serde_json::Value) -> serde_json::Value {
        let (v, e) = self.call(tool, args).await;
        assert!(!e, "{tool}: {v}");
        v
    }

    /// The text of a refusal with this code.
    pub async fn refused(&self, tool: &str, args: serde_json::Value, code: &str) -> String {
        let (v, e) = self.call(tool, args).await;
        let text = v.as_str().unwrap_or_default().to_string();
        assert!(e && text.starts_with(&format!("{code}: ")), "{tool}: expected {code}, got {v}");
        text
    }

    pub fn audit(&self, kind: &str) -> Vec<serde_json::Value> {
        self.fx.audit_records(kind)
    }
}

pub fn caller() -> Caller {
    Caller { conversation: conv(81), cli: "claude".into(), call_id: "call-1".into(), scope: Default::default() }
}

pub const FILE: &str = "home/.kube/config";
