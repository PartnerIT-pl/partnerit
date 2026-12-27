//! Commands of the cloud tools that log in to a machine over SSH, and `kubectl proxy`, which puts the interface of the cluster on a
//! local port (job-nx1l). From the agent's own shell they go round the visible session, the lease and the approval, exactly as `ssh`
//! and `scp` do, which the hook refuses there; it refuses these too and names the tool of the application. In an SSH session they stay
//! free, like the tunnels ([`super::tunnels`]).
//!
//! Only commands the application has a way of its own for are here. `tmux_ssh_connect` reaches a machine by its address, so a login
//! that only the provider's relay can make is left alone: `gcloud compute ssh --tunnel-through-iap`, `az network bastion ssh` and
//! `rdp`, `az ssh vm` to an Azure Arc server, `aws ec2-instance-connect ssh` through an Instance Connect Endpoint, and the shell of
//! `aws ssm start-session` (its port forwards are [`super::tunnels`]).
//!
//! Left alone for the same reason (job-j4ol):
//! - `aws ec2-instance-connect open-tunnel` goes only through an Instance Connect Endpoint, also with `--local-port`;
//! - `az ssh arc` is for Azure Arc servers, which the provider's relay reaches;
//! - `gcloud workstations ssh` and `start-tcp-tunnel`: a Cloud Workstation is reached through the tunnel of the service, and
//!   `tmux_web_open` has no argument for it;
//! - `gcloud cloud-shell ssh`, `scp` and `get-mount-command`: Cloud Shell is not a machine of the user with a known address. The client
//!   starts it and sets up its key (`~/.ssh/google_compute_engine` by default), and `tmux_ssh_connect` has no way to do that.
//!
//! A TPU VM has an address like any Compute Engine instance (`--internal-ip` chooses the internal one), so its `ssh` and `scp` are refused, also through `queued-resources`.

use super::{basename, full_options, tool_and_args, CloudTool, Parsed, AWS_VALUES, KUBECTL_SHORTS, KUBECTL_VALUES};

/// The label of `kubectl proxy` (and `oc proxy`).
pub const PROXY: &str = "kubectl proxy";

/// The labels of the logins.
pub const LOGINS: [&str; 8] = [
    "gcloud compute ssh",
    "gcloud compute scp",
    "az ssh vm",
    "aws ec2-instance-connect ssh",
    "gcloud compute tpus tpu-vm ssh",
    "gcloud compute tpus tpu-vm scp",
    "gcloud compute tpus queued-resources ssh",
    "gcloud compute tpus queued-resources scp",
];

/// A matcher for [`crate::detect_in`]: the label ([`LOGINS`], [`PROXY`]) of what `words` (one simple command from its command word on)
/// does. Help, and a `gcloud` command that only prints what it would run, do nothing.
pub fn login_launch(words: &[&str]) -> Option<String> {
    let name = basename(words.first()?);
    let name = name.strip_suffix(".exe").or(name.strip_suffix(".cmd")).unwrap_or(name);
    let named: Vec<&str> = std::iter::once(name).chain(words[1..].iter().copied()).collect();
    let (tool, args) = tool_and_args(&named)?;
    let args = full_options(tool, args, false);
    let args: Vec<&str> = args.iter().map(|a| &**a).collect();
    // A variable in front of the verb may stand for options, or for nothing.
    fn verbs<'a>(p: &Parsed<'a>) -> Vec<&'a str> {
        p.positional.iter().map(|(_, w)| *w).skip_while(|w| w.starts_with('$')).collect()
    }
    // The value of an option in front of the command stands among the words (`gcloud --project shop compute …`).
    let runs = |verbs: &[&str], command: &[&str]| verbs.first() != Some(&"help") && verbs.windows(command.len()).any(|w| w == command);
    // Whether an option is given, also by the beginning of its name (from `at_least` on).
    let given = |p: &Parsed, name: &str, at_least: usize| p.options.iter().any(|(n, _)| n.len() >= at_least && name.starts_with(n.as_str()));
    // Whether the relay carries the login. The last of the two forms counts, and a value may switch it off.
    let iap = |p: &Parsed| {
        let one = |(n, v): &(String, Option<&str>)| match n.as_str() {
            n if n.len() >= 2 && "tunnel-through-iap".starts_with(n) => Some(!v.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "false" | "no" | "n" | "f" | "0"))),
            n if n.len() >= 5 && "no-tunnel-through-iap".starts_with(n) => Some(false),
            _ => None,
        };
        p.options.iter().rev().find_map(one).unwrap_or(false)
    };
    let label = match tool {
        CloudTool::Kubectl => {
            let values: Vec<&str> = KUBECTL_VALUES.iter().copied().chain(["port", "address", "api-prefix", "unix-socket", "www", "www-prefix", "accept-hosts", "accept-paths", "reject-methods", "reject-paths", "keepalive"]).collect();
            let shorts: Vec<(char, &str, bool)> = KUBECTL_SHORTS.iter().copied().filter(|(c, _, _)| !matches!(c, 'p')).chain([('p', "port", true), ('w', "www", true), ('P', "www-prefix", true), ('u', "unix-socket", true)]).collect();
            let p = Parsed::new(&args, &values, &shorts);
            (!p.help() && verbs(&p).first() == Some(&"proxy")).then_some(PROXY)?
        }
        CloudTool::Gcloud => {
            let p = Parsed::new(&args, &[], &[('h', "help", false)]);
            let verbs = verbs(&p);
            if p.help() || p.on("dry-run") || iap(&p) {
                return None;
            }
            let commands: [(&[&str], usize); 6] = [
                (&["compute", "ssh"], 0),
                (&["compute", "scp"], 1),
                (&["compute", "tpus", "tpu-vm", "ssh"], 4),
                (&["compute", "tpus", "tpu-vm", "scp"], 5),
                (&["compute", "tpus", "queued-resources", "ssh"], 6),
                (&["compute", "tpus", "queued-resources", "scp"], 7),
            ];
            LOGINS[commands.iter().find(|(c, _)| runs(&verbs, c))?.1]
        }
        CloudTool::Az => {
            let p = Parsed::new(&args, &[], &[('h', "help", false)]);
            // A server of Azure Arc has no address of its own: the provider's relay carries the login.
            let arc = args.iter().any(|a| a.to_ascii_lowercase().contains("hybridcompute"));
            (!p.help() && !arc && runs(&verbs(&p), &["ssh", "vm"])).then_some(LOGINS[2])?
        }
        CloudTool::Aws => {
            let p = Parsed::new(&args, &AWS_VALUES, &[]);
            let verbs = verbs(&p);
            // An Instance Connect Endpoint: `--connection-type eice`, `--eice-options`, `--instance-connect-endpoint-id`.
            let endpoint = given(&p, "eice-options", 2) || given(&p, "instance-connect-endpoint-id", 10) || args.iter().any(|a| *a == "eice" || a.ends_with("=eice"));
            (verbs.starts_with(&["ec2-instance-connect", "ssh"]) && !verbs.contains(&"help") && !endpoint).then_some(LOGINS[3])?
        }
        _ => return None,
    };
    Some(label.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{detect_in, Detection, Dialect};

    #[test]
    fn logins_and_the_proxy_are_found_and_their_neighbours_are_not() {
        let deny = [
            ("gcloud compute ssh vm-1 --zone europe-west1-b", LOGINS[0]),
            ("gcloud beta compute ssh op@vm-1 --command 'uptime'", LOGINS[0]),
            ("gcloud --project shop alpha compute ssh vm-1 -- -L 8080:localhost:80", LOGINS[0]),
            ("gcloud compute ssh vm-1 --internal-ip", LOGINS[0]),
            ("gcloud compute ssh vm-1 --no-tunnel-through-iap", LOGINS[0]),
            ("gcloud compute ssh vm-1 --tunnel-through-iap=false", LOGINS[0]),
            ("gcloud compute ssh vm-1 --tunnel-through-iap=False", LOGINS[0]),
            ("gcloud compute ssh vm-1 --tunnel-through-iap --no-tunnel-through-iap", LOGINS[0]),
            ("bash -c 'gcloud compute ssh vm-1'", LOGINS[0]),
            ("gcloud compute scp ./x vm-1:/tmp/x", LOGINS[1]),
            ("CLOUDSDK_CORE_PROJECT=shop gcloud beta compute scp --recurse vm-1:/etc .", LOGINS[1]),
            ("gcloud compute tpus tpu-vm ssh my-tpu --zone us-central1-a", LOGINS[4]),
            ("gcloud alpha compute tpus tpu-vm ssh op@my-tpu --internal-ip --command 'uptime'", LOGINS[4]),
            ("gcloud --project shop compute tpus tpu-vm ssh my-tpu --worker=all", LOGINS[4]),
            ("gcloud compute tpus tpu-vm scp ./x my-tpu:/tmp/x --zone z", LOGINS[5]),
            ("gcloud alpha compute tpus queued-resources ssh my-qr --zone z", LOGINS[6]),
            ("gcloud alpha compute tpus queued-resources scp ./x my-qr:/tmp/x --zone z", LOGINS[7]),
            ("az ssh vm -g rg -n vm-1", LOGINS[2]),
            ("az --subscription s ssh vm --ip 10.0.0.4", LOGINS[2]),
            ("aws ec2-instance-connect ssh --instance-id i-0", LOGINS[3]),
            ("aws --profile shop --region eu-west-1 ec2-instance-connect ssh --instance-id i-0 --connection-type direct", LOGINS[3]),
            ("kubectl proxy", PROXY),
            ("kubectl proxy --port=8001 &", PROXY),
            ("kubectl --context prod proxy -p 0", PROXY),
            ("kubectl --port 8001 proxy", PROXY),
            ("kubectl $OPTS proxy --unix-socket=/tmp/k.sock", PROXY),
            ("oc proxy", PROXY),
            ("nohup k3s kubectl proxy >/dev/null 2>&1 &", PROXY),
        ];
        for (line, label) in deny {
            assert_eq!(detect_in(line, Dialect::Posix, &login_launch), Detection::Runs(vec![label.into()]), "{line}");
        }
        for (line, label) in [("gcloud.cmd compute ssh vm-1", LOGINS[0]), ("kubectl.exe proxy", PROXY), ("Start-Process az.cmd -ArgumentList 'ssh','vm','--ip','10.0.0.4'", LOGINS[2])] {
            assert_eq!(detect_in(line, Dialect::Windows, &login_launch), Detection::Runs(vec![label.into()]), "{line}");
        }
        for line in [
            // Only the provider's relay reaches the machine: the application has no way of its own.
            "gcloud compute ssh vm-1 --tunnel-through-iap",
            "gcloud compute scp x vm-1:/tmp --tunnel-through-iap",
            "gcloud compute ssh vm-1 --tunnel-through-iap=true",
            "az network bastion ssh --name b -g rg --target-resource-id x --auth-type password --username op",
            "az network bastion rdp --name b -g rg --target-resource-id x",
            "az ssh vm --resource-type Microsoft.HybridCompute/machines -g rg -n arc-1",
            "az ssh arc -g rg -n arc-1",
            "aws ssm start-session --target i-0",
            "aws ec2-instance-connect ssh --instance-id i-0 --connection-type eice",
            "aws ec2-instance-connect ssh --instance-id i-0 --eice-options maxTunnelDuration=60",
            "aws ec2-instance-connect open-tunnel --instance-id i-0",
            "aws ec2-instance-connect open-tunnel --instance-id i-0 --remote-port 3389 --local-port 13389",
            "gcloud workstations ssh ws-1 --cluster c --config k --region r",
            "gcloud beta workstations start-tcp-tunnel ws-1 22 --local-host-port=localhost:2222",
            "gcloud cloud-shell ssh --command=ls",
            "gcloud cloud-shell scp localhost:x cloudshell:x",
            "gcloud cloud-shell get-mount-command /mnt/shell",
            // No login.
            "aws ec2-instance-connect open-tunnel help",
            "az ssh arc --help",
            "gcloud compute tpus tpu-vm ssh --help",
            "gcloud help compute tpus tpu-vm scp",
            "gcloud compute tpus tpu-vm ssh my-tpu --dry-run",
            "gcloud compute tpus tpu-vm describe ssh",
            "gcloud compute tpus tpu-vm list",
            "gcloud compute tpus queued-resources describe ssh",
            "gcloud compute tpus tpu-vm start scp",
            "gcloud cloud-shell ssh --help",
            "gcloud workstations ssh --help",
            "gcloud workstations list",
            "gcloud workstations describe ssh --cluster c --config k --region r",
            "gcloud compute ssh --help",
            "gcloud help compute ssh",
            "gcloud compute ssh vm-1 --dry-run",
            "gcloud compute ssh-keys list",
            "gcloud compute instances describe ssh",
            "az ssh vm -h",
            "az ssh config --ip 10.0.0.4 --file x",
            "az vm list",
            "aws ec2-instance-connect ssh help",
            "aws ec2-instance-connect send-ssh-public-key --instance-id i-0",
            "kubectl proxy --help",
            "kubectl get pod proxy",
            "kubectl exec web-0 -- kubectl proxy",
            "kubectl exec -it web-0 -- sh",
            "oc adm proxy",
            "echo gcloud compute ssh vm-1",
        ] {
            assert_eq!(detect_in(line, Dialect::Posix, &login_launch), Detection::No, "{line}");
        }
    }
}
