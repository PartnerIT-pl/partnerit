//! Commands of the cluster and cloud tools that open a tunnel to a port: the same thing as `ssh -L`, which the agent's own shell may
//! not run. The hook of the agent's shell refuses them and points to `tmux_web_open`, whose tunnel the core runs and supervises, asks the
//! person about, and closes with the session (job-xsm5, owner's decision 2026-12-27). In an SSH session they stay free: the forward is
//! there on the server's side.

use super::{basename, full_options, tool_and_args, CloudTool, Parsed, AWS_VALUES, KUBECTL_SHORTS, KUBECTL_VALUES};

/// The commands by their label, with the argument of `tmux_web_open` that does the same.
pub const TUNNELS: [(&str, &str); 4] = [
    ("kubectl port-forward", "kubernetes"),
    ("aws ssm start-session (port forwarding)", "aws_ssm"),
    ("gcloud compute start-iap-tunnel", "gcp_iap"),
    ("az network bastion tunnel", "azure_bastion"),
];

/// A matcher for [`crate::detect_in`]: the label of the tunnel that `words` (one simple command from its command word on) opens.
/// A plain Session Manager shell and the help of these commands open none.
pub fn tunnel_launch(words: &[&str]) -> Option<String> {
    let name = basename(words.first()?);
    let name = name.strip_suffix(".exe").or(name.strip_suffix(".cmd")).unwrap_or(name);
    let named: Vec<&str> = std::iter::once(name).chain(words[1..].iter().copied()).collect();
    let (tool, args) = tool_and_args(&named)?;
    let found = |n: usize| Some(TUNNELS[n].0.to_string());
    let args = full_options(tool, args, false);
    let args: Vec<&str> = args.iter().map(|a| &**a).collect();
    // A variable in front of the verb may stand for options, or for nothing.
    fn verbs<'a>(p: &Parsed<'a>) -> Vec<&'a str> {
        p.positional.iter().map(|(_, w)| *w).skip_while(|w| w.starts_with('$')).collect()
    }
    match tool {
        CloudTool::Kubectl => {
            let values: Vec<&str> = KUBECTL_VALUES.iter().copied().chain(["address", "pod-running-timeout"]).collect();
            let p = Parsed::new(&args, &values, &KUBECTL_SHORTS);
            (!p.help() && verbs(&p).first() == Some(&"port-forward")).then(|| found(0))?
        }
        CloudTool::Aws => {
            let p = Parsed::new(&args, &AWS_VALUES, &[]);
            let verbs = verbs(&p);
            // The documents of the port forwards name it (`AWS-StartPortForwardingSession…`); every other document that reaches a port,
            // also one of the account's own, takes the port as `portNumber`.
            let request = args.join(" ").to_ascii_lowercase();
            let port = request.contains("portforwarding") || request.contains("portnumber");
            (verbs.starts_with(&["ssm", "start-session"]) && !verbs.contains(&"help") && port).then(|| found(1))?
        }
        CloudTool::Gcloud | CloudTool::Az => {
            let p = Parsed::new(&args, &[], &[('h', "help", false)]);
            let verbs = verbs(&p);
            let (command, n): (&[&str], usize) = if tool == CloudTool::Az { (&["network", "bastion", "tunnel"], 3) } else { (&["compute", "start-iap-tunnel"], 2) };
            // The value of an option in front of the command stands among these words (`gcloud --project shop compute …`).
            (!p.help() && verbs.first() != Some(&"help") && verbs.windows(command.len()).any(|w| w == command)).then(|| found(n))?
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{detect_in, Detection, Dialect};

    #[test]
    fn tunnels_are_found_and_their_neighbours_are_not() {
        let deny = [
            ("kubectl port-forward svc/grafana 3000:80", 0),
            ("kubectl --context prod -n monitoring port-forward svc/grafana 3000:80 &", 0),
            ("kubectl --address 0.0.0.0 port-forward pod/x 1:1", 0),
            ("kubectl $OPTS port-forward pod/x 1:1", 0),
            ("oc port-forward pod/x 8080", 0),
            ("k3s kubectl port-forward pod/x 8080", 0),
            ("nohup /usr/local/bin/kubectl port-forward pod/x 8080 >/dev/null 2>&1 &", 0),
            ("bash -c 'cd /srv && kubectl port-forward pod/x 8080'", 0),
            ("aws ssm start-session --target i-0 --document-name AWS-StartPortForwardingSession --parameters portNumber=80,localPortNumber=8080", 1),
            ("aws --profile shop --region eu-west-1 ssm start-session --document-name=AWS-StartPortForwardingSessionToRemoteHost --target i-0", 1),
            ("aws ssm start-session --target i-0 --document-name Own-Forward --parameters '{\"portNumber\":[\"80\"]}'", 1),
            ("gcloud compute start-iap-tunnel vm-1 443 --local-host-port=localhost:8443", 2),
            ("gcloud --project shop beta compute start-iap-tunnel vm-1 443", 2),
            ("az network bastion tunnel --name b --resource-group g --target-resource-id x --resource-port 443 --port 8443", 3),
            ("az --subscription s network bastion tunnel -n b", 3),
        ];
        for (line, n) in deny {
            assert_eq!(detect_in(line, Dialect::Posix, &tunnel_launch), Detection::Runs(vec![TUNNELS[n].0.into()]), "{line}");
        }
        for line in ["kubectl.exe port-forward svc/x 1:80", r"& 'C:\Program Files\k8s\kubectl.exe' port-forward svc/x 1:80", "Start-Process kubectl -ArgumentList 'port-forward','svc/x','1:80'"] {
            assert_eq!(detect_in(line, Dialect::Windows, &tunnel_launch), Detection::Runs(vec![TUNNELS[0].0.into()]), "{line}");
        }
        for line in [
            "kubectl get pods",
            "kubectl get pod port-forward",
            "kubectl port-forward --help",
            "kubectl help port-forward",
            "kubectl exec web-0 -- kubectl port-forward x 1",
            "echo kubectl port-forward x 1",
            "grep -rn 'kubectl port-forward' docs",
            "aws ssm start-session --target i-0",
            "aws ssm start-session help",
            "aws ssm describe-sessions --state Active --filters key=Target,value=portNumber",
            "gcloud compute instances list",
            "gcloud help compute start-iap-tunnel",
            "gcloud compute start-iap-tunnel --help",
            "az network bastion list",
            "az network bastion tunnel -h",
        ] {
            assert_eq!(detect_in(line, Dialect::Posix, &tunnel_launch), Detection::No, "{line}");
        }
    }
}
