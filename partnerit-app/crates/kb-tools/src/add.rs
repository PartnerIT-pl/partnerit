//! `kb_add_system` and `kb_add_host`: an agent that found a system adds it and its hosts to the registry by itself, without
//! a connection, and can write notes, facts and issues for them in the same conversation (job-68v7).
//!
//! Nobody is asked: the owner wants it so, and the person can undo it in the window. Instead every creation is recorded
//! (`kb_system_added`, `kb_host_added`, `kb_host_placed`, with the conversation and the reason) and announced
//! ([`KnowledgeLayer::on_new_system`], [`KnowledgeLayer::on_new_host`]), and the record keeps the agent and the reason.
//! There is no tool to rename, delete, merge or take a host out of a system: those stay the person's. Like `kb_note` the
//! tools write only to the application's own data, so they pass no approval gate and no session's pause applies to them.
//!
//! The registry does the checks and the matching in one step ([`Registry::create_system_by_agent`],
//! [`Registry::add_host_by_agent`]); whatever could be a record that exists already is returned as a refusal with the
//! candidates, never chosen. A host's first connection gives the record its fingerprints (`partnerit_systems`, rule 3).
//!
//! [`Registry::create_system_by_agent`]: partnerit_systems::Registry::create_system_by_agent
//! [`Registry::add_host_by_agent`]: partnerit_systems::Registry::add_host_by_agent

use partnerit_audit::{Context, Event};
use partnerit_kb::Target;
use partnerit_mcp::{CallContext, ToolError, ToolOutput};
use partnerit_systems::{Error as RegistryError, Evidence, Host, HostAddition, Standing, System, SystemAddition, View};
use serde_json::{json, Map, Value};

use crate::layer::{clean, host_label, KnowledgeLayer};
use crate::reader::{granted, granted_refusal, granted_text};
use crate::tools::{author_of, fail, output, str_arg, system_list};

/// Most systems and hosts one conversation may add. A conversation explores one system or a few, so ten leaves room for
/// an inventory of a small company; a hypervisor or a monitoring panel lists dozens of machines, and fifty is also the
/// number of hosts `kb_system` shows of one system. A loop is stopped while a person can still clean up by hand. The
/// registry counts the records that name the conversation, so neither a restart nor a new session of the same
/// conversation starts again at zero.
pub const MAX_SYSTEMS_PER_CONVERSATION: usize = 10;
pub const MAX_HOSTS_PER_CONVERSATION: usize = 50;

/// Most candidates a refusal lists.
const CANDIDATES_SHOWN: usize = 20;

fn bool_arg(a: &Map<String, Value>, k: &str) -> bool {
    a.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// `name (short id) at address, in system x` of each host, for a refusal.
fn candidates(layer: &KnowledgeLayer, view: &View, hosts: &[Host]) -> String {
    let mut out: Vec<String> = hosts
        .iter()
        .take(CANDIDATES_SHOWN)
        .map(|h| {
            let addresses = h.addresses.iter().map(|a| clean(&a.address)).collect::<Vec<_>>().join(" and ");
            let systems = layer.systems_of(h, view);
            let place = if granted(view, &h.id) { "not in your workspace".to_string() } else if systems.is_empty() { "in no system".to_string() } else { format!("in {}", system_list(&systems)) };
            format!("{} [{}] at {addresses}, {place}", host_label(h), h.id)
        })
        .collect();
    if hosts.len() > CANDIDATES_SHOWN {
        out.push(format!("and {} more", hosts.len() - CANDIDATES_SHOWN));
    }
    out.join("; ")
}

impl KnowledgeLayer {
    pub(crate) fn audit_addition(&self, ctx: &CallContext, kind: &str, system: Option<&str>, host: Option<&str>, data: Value) {
        let audit_ctx = Context {
            user_id: self.ssh().and_then(|m| m.settings().user_id.clone()),
            conversation: Some(ctx.conversation.clone()),
            system_id: system.map(str::to_string),
            host_id: host.map(str::to_string),
            ..Context::default()
        };
        let _ = self.audit.append(&audit_ctx, Event::Unknown { kind: kind.into(), data });
    }

    /// The text arguments of a call, refused when one holds a secret. Before anything else looks at or echoes them.
    pub(crate) fn refuse_secrets(&self, ctx: &CallContext, tool: &str, a: &Map<String, Value>) -> Result<(), ToolError> {
        for (k, v) in a {
            if let Some(e) = v.as_str().and_then(|s| self.refuse_secret(ctx, tool, k, s)) {
                return Err(e);
            }
        }
        Ok(())
    }

    pub(crate) async fn tool_add_system(&self, ctx: CallContext, a: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        self.refuse_secrets(&ctx, "kb_add_system", &a)?;
        let name = str_arg(&a, "name").ok_or_else(|| fail("usage", "parameter `name` is required: the system's name for people, for example \"Web shop\""))?;
        let prefix = str_arg(&a, "prefix").ok_or_else(|| fail("usage", "parameter `prefix` is required: 2 to 12 lower-case letters and digits, starting with a letter; it starts the identifiers of the system's issues"))?;
        let why = str_arg(&a, "why").ok_or_else(|| fail("usage", "parameter `why` is required: what the system is and how you found it, one line"))?;
        let another = bool_arg(&a, "another_system");
        let agent = author_of(&ctx);
        let view = self.view(&ctx);
        // A system of this workspace in a group with systems of another one would close the group's notes and issues to both. The
        // answer is the same for a group that does not exist.
        if let Some(g) = str_arg(&a, "area").filter(|g| !view.has_area(g)) {
            return Err(fail("unknown_area", format!("There is no group {:?} that is wholly in your workspace. Nothing was created. Leave `area` out; the user groups systems in the window.", clean(&g.chars().take(80).collect::<String>()))));
        }
        let added = view.create_system(name, prefix, str_arg(&a, "area"), &agent, why, another, MAX_SYSTEMS_PER_CONVERSATION).map_err(|e| match e {
            RegistryError::DuplicatePrefix(p) => {
                // A holder outside the workspace is not named: only that the prefix is not free.
                let Some(holder) = view.find_system(&p).map(|s| system_list(&[s])) else {
                    return fail("prefix_taken", "The prefix is taken. Choose another. Nothing was created.");
                };
                fail("prefix_taken", format!("The prefix {p:?} belongs to the system {holder}. Nothing was created. If that is the system you mean, use it; otherwise choose another prefix."))
            }
            RegistryError::Invalid { .. } => fail("invalid_argument", format!("{e}. Nothing was created.")),
            e => fail("registry_error", e.to_string()),
        })?;
        let s = match added {
            SystemAddition::Created(s) => s,
            SystemAddition::Similar(list) => {
                return Err(fail(
                    "similar_system",
                    format!(
                        "Nothing was created: systems with the same or a similar name exist: {}. Read them with kb_system. If one of them is the system you mean, use its prefix. If yours is a different system, repeat the call with `another_system` true. When you cannot tell, ask the user.",
                        system_list(&list[..list.len().min(CANDIDATES_SHOWN)])
                    ),
                ))
            }
            SystemAddition::LimitReached => {
                return Err(fail(
                    "limit_reached",
                    format!("This conversation has added {MAX_SYSTEMS_PER_CONVERSATION} systems, the most one conversation may add. Nothing was created. Do not retry: tell the user which systems are still missing and why they are separate systems."),
                ))
            }
        };
        let _ = self.kb.write_document(&Target::System(s.id.clone()), &self.catalog());
        self.audit_addition(&ctx, "kb_system_added", Some(&s.id), None, json!({"name": clean(&s.name), "prefix": s.prefix, "area": s.area, "why": why, "another_system": another, "agent": agent, "call_id": ctx.call_id}));
        let announce = self.new_system.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(f) = announce {
            f(s.clone());
        }
        Ok(output(&json!({
            "created": true,
            "system": KnowledgeLayer::system_json(&s),
            "area": s.area,
            "added_by": agent,
            "message": "The system exists now; every tool knows it at once. The user is notified and can rename or delete it.",
            "next": next_calls(&s, None),
        })))
    }

    pub(crate) async fn tool_add_host(&self, ctx: CallContext, a: Map<String, Value>) -> Result<ToolOutput, ToolError> {
        self.refuse_secrets(&ctx, "kb_add_host", &a)?;
        let view = self.view(&ctx);
        let how = str_arg(&a, "how").ok_or_else(|| fail("usage", "parameter `how` is required: where you found the host, or how you know that it belongs to the system, one line"))?;
        let another = bool_arg(&a, "another_host");
        // The system first: an unknown one must not leave a host behind.
        let system = match str_arg(&a, "system") {
            None => None,
            Some(s) => Some(view.find_system(s).ok_or_else(|| self.unknown_system(&ctx.conversation, &view, s))?),
        };
        let agent = author_of(&ctx);
        let (host, added) = match (str_arg(&a, "host"), str_arg(&a, "address")) {
            (Some(h), None) => {
                if system.is_none() {
                    return Err(fail("usage", "`host` names a host of the registry, so the call must say where it goes: give `system`. A new host is added with `address` and `port`."));
                }
                let record = self.find_host(&view, h).ok_or_else(|| self.unknown_host(&ctx.conversation, &view, h))?;
                if granted(&view, &record.id) {
                    return Err(granted_refusal(&record));
                }
                // A cluster or an account belongs to a system with a scope, which this tool cannot say: without one the
                // system would see every namespace or region of it.
                if !record.is_host() {
                    let how = if record.kind == partnerit_systems::RecordKind::Cluster { "Use kb_set_scope, which takes the namespaces that belong to the system." } else { "Ask the user to place it." };
                    return Err(fail("not_a_host", format!("{} is a {}, not a host: this tool cannot place it in a system. Nothing was changed. {how}", host_label(&record), record.kind.label())));
                }
                (record, false)
            }
            (None, Some(address)) => {
                let port = a.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0).ok_or_else(|| fail("usage", "`port` is required with `address`: the port the host is connected to, from 1 to 65535 (SSH usually 22, RDP 3389)"))?;
                let name = str_arg(&a, "machine_name");
                let refused = |code: &str, text: String| Err(fail(code, format!("Nothing was added. {text}")));
                match view.add_host(address, port, name, &agent, how, another, MAX_HOSTS_PER_CONVERSATION).map_err(|e| match e {
                    RegistryError::Invalid { .. } => fail("invalid_argument", format!("{e}. Nothing was added.")),
                    e => fail("registry_error", e.to_string()),
                })? {
                    HostAddition::Created(h) => (h, true),
                    // The address is of a host the agent is only allowed to use: it cannot be placed here either.
                    HostAddition::Known(h) if system.is_some() && granted(&view, &h.id) => return Err(granted_refusal(&h)),
                    HostAddition::Known(h) => (h, false),
                    HostAddition::NameDiffers(h) => {
                        return refused("address_in_use", format!("The address belongs to a host recorded under another machine name: {}. If it is the same machine, repeat the call with `host` set to its id. If another machine answers there now, connect to it: the connection tells the two apart.", candidates(self, &view, &[h])))
                    }
                    HostAddition::SameAddress(list) => {
                        return refused("host_ambiguous", format!("Several hosts have this address: {}. Name the one you mean with `host`; when you cannot tell, ask the user.", candidates(self, &view, &list)))
                    }
                    HostAddition::Similar(list) => {
                        return refused("similar_host", format!("These hosts have the same host name or IP address at another port, or the same machine name: {}. If one of them is the machine you mean, use its id (with `host` and `system` this tool places it; another port is a way in, which kb_fact records under `access.<protocol>[<port>].port`). If yours is a different machine, repeat the call with `another_host` true. When you cannot tell, ask the user.", candidates(self, &view, &list)))
                    }
                    HostAddition::LimitReached => {
                        return refused("limit_reached", format!("This conversation has added {MAX_HOSTS_PER_CONVERSATION} hosts, the most one conversation may add. Do not retry: tell the user which hosts are still missing. A host is also recorded by its first connection."))
                    }
                }
            }
            _ => return Err(fail("usage", "give either `address` and `port` (a host you found) or `host` (a host of the registry to place in a system)")),
        };
        if added {
            self.audit_addition(&ctx, "kb_host_added", system.as_ref().map(|s| s.id.as_str()), Some(&host.id), json!({"address": host.addresses.first().map(|r| clean(&r.address)), "machine_name": host.machine_name.as_deref().map(clean), "how": how, "another_host": another, "agent": agent, "call_id": ctx.call_id}));
        }
        let mut placed = false;
        if let Some(s) = system.as_ref().filter(|s| !host.systems.contains(&s.id)) {
            view.assign(&host.id, &s.id).map_err(|e| fail("registry_error", format!("the host {} is in the registry, but it could not be placed in the system: {e}", host_label(&host))))?;
            placed = true;
            self.audit_addition(&ctx, "kb_host_placed", Some(&s.id), Some(&host.id), json!({"system": s.prefix, "how": how, "agent": agent, "call_id": ctx.call_id}));
        }
        let host = view.host(&host.id).unwrap_or(host);
        if placed {
            // The first placement takes the notes written while the host had no system (as the window's assignment does).
            self.sync_placement(&host);
        }
        if added || placed {
            self.write_documents(&host);
        }
        if added {
            self.announce_host(&host);
        }
        let systems = self.systems_of(&host, &view);
        let mut v = json!({
            "added": added,
            "placed": placed,
            "host": host.id,
            "host_label": host_label(&host),
            "addresses": host.addresses.iter().map(|r| clean(&r.address)).collect::<Vec<_>>(),
            "systems": systems.iter().map(KnowledgeLayer::system_json).collect::<Vec<_>>(),
        });
        self.add_connection_state(&mut v, &host);
        v["message"] = json!(match (added, placed) {
            (true, _) => "The host is in the registry; every tool knows it at once. The user is notified. Its first connection to exactly this address completes this record; that connection still asks the user about the host key or certificate.",
            (false, true) => "The host was in the registry already; it is in the system now. No second record was made.",
            (false, false) => "The host was in the registry already. Nothing changed.",
        });
        let s = system.as_ref().or(if let [only] = systems.as_slice() { Some(only) } else { None });
        v["next"] = match s {
            Some(s) => next_calls(s, Some(&host)),
            None if granted(&view, &host.id) => json!([granted_text(host.kind)]),
            None => json!([format!("kb_add_host {{\"host\": \"{}\", \"system\": \"<prefix>\", \"how\": \"...\"}} places it in a system", host.short_id())]),
        };
        Ok(output(&v))
    }

    /// `connected`, and for a host that was added by its address who did it and when (of an agent also why: its words, as data).
    pub(crate) fn add_connection_state(&self, v: &mut Value, host: &Host) {
        v["connected"] = json!(!host.not_connected_yet());
        if host.not_connected_yet() {
            v["connection_note"] = json!(if host.is_host() {
                "not connected yet: the record rests on what was found about the host, no connection has confirmed it".to_string()
            } else {
                format!("not confirmed yet: the identity of this {} was not read, the record rests on what was found about it", host.kind.label())
            });
        }
        if let Some(a) = &host.added_by_agent {
            v["added_by"] = json!({"agent": clean(&a.agent), "at": a.at, "how_found": clean(&a.why)});
        } else if let Some(p) = &host.added_by_person {
            v["added_by"] = json!({"person": true, "at": p.at});
        }
    }

    /// Tells the window of a record: the whole one, whatever an agent sees of it.
    pub(crate) fn announce_host(&self, host: &Host) {
        let f = self.new_host.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(f) = f {
            f(self.stored(&host.id).unwrap_or_else(|| host.clone()));
        }
    }

    /// Writes the host's document and those of its systems again; a failure is not the caller's (they are written again
    /// at the next connect or collection).
    /// The documents are the person's: every system of the record, with everything in it.
    pub(crate) fn write_documents(&self, host: &Host) {
        let catalog = self.catalog();
        let _ = self.kb.write_document(&Target::Host(host.id.clone()), &catalog);
        for s in &self.stored(&host.id).map_or_else(|| host.systems.clone(), |h| h.systems) {
            let _ = self.kb.write_document(&Target::System(s.clone()), &catalog);
        }
    }

    /// A known host was reached at an address for which an agent or a person had added a record: the record was about this machine, so
    /// its notes, facts and placements go to the known host and it disappears. Returns the host as it is then.
    /// For an agent in a workspace both records must be in it: an address alone does not join two workspaces, and a record that
    /// is only added there would disappear from the other one. The person can join them in the window.
    pub(crate) fn join_added(&self, host: Host, evidence: &Evidence, view: &View) -> Host {
        let mut kept = host;
        // person(): the join is the application's own work, limited to records of the view.
        let registry = self.systems.person();
        let own = |id: &str| view.standing(id) == Some(Standing::InScope);
        for gone in registry.added_duplicates(&kept.id, &evidence.address).into_iter().filter(|g| own(&g.id) && own(&kept.id)).collect::<Vec<_>>() {
            // The knowledge base first: its merge can be repeated after a crash, the registry's removes the record.
            let joined = registry.check_merge(&kept.id, &gone.id).map_err(|e| e.to_string()).and_then(|()| self.kb.merge_host(&kept.id, &gone.id).map_err(|e| e.to_string())).and_then(|moved| registry.merge_hosts(&kept.id, &gone.id).map(|h| (moved, h)).map_err(|e| e.to_string()));
            match joined {
                Ok((moved, h)) => {
                    let ctx = Context { user_id: self.ssh().and_then(|m| m.settings().user_id.clone()), host_id: Some(h.id.clone()), ..Context::default() };
                    let data = json!({"kept": h.id, "absorbed": gone.id, "facts": moved.facts, "agent_facts": moved.agent_facts, "notes": moved.notes, "evidence": "address-of-added-host"});
                    let _ = self.audit.append(&ctx, Event::Unknown { kind: "kb_host_merged".into(), data });
                    self.sync_placement(&h);
                    self.write_documents(&h);
                    kept = view.host(&h.id).unwrap_or(h);
                }
                Err(e) => eprintln!("[PartnerIT] the added record of host {} could not be joined: {e}", kept.short_id()),
            }
        }
        kept
    }

    /// For the connect of `host`: the records that were added for one of its addresses and did not become it, because the
    /// machine has another name than the one written down.
    pub(crate) fn not_joined(&self, host: &Host, view: &View) -> Option<String> {
        let waiting: Vec<Host> =
            view.hosts().into_iter().filter(|h| h.is_host() && h.id != host.id && h.awaits_identity() && h.addresses.iter().any(|a| host.addresses.iter().any(|b| b.address == a.address))).collect();
        (!waiting.is_empty()).then(|| {
            format!(
                "A host had been added for this address, before anyone connected, under another machine name, and this machine is not it: {}. That record was left as it is. Tell the user, who decides whether its notes are about this machine.",
                candidates(self, view, &waiting)
            )
        })
    }
}

/// The calls that work at once for a new system, or for a host in it.
fn next_calls(s: &System, host: Option<&Host>) -> Value {
    let p = &s.prefix;
    match host {
        None => json!([
            format!("kb_add_host {{\"address\": \"...\", \"port\": 22, \"system\": \"{p}\", \"how\": \"...\"}} adds each host you found"),
            format!("kb_note {{\"system\": \"{p}\", \"kind\": \"observation\", \"text\": \"...\", \"basis\": \"...\"}}"),
            format!("bd {{\"system\": \"{p}\", \"args\": [\"create\", \"--title=...\", \"--type=task\", \"--description=...\"]}}"),
        ]),
        Some(h) => {
            let id = h.short_id();
            json!([
                format!("kb_fact {{\"host\": \"{id}\", \"subject\": \"role\", \"value\": \"...\", \"basis\": \"...\", \"protocol\": \"other\"}}"),
                format!("kb_note {{\"host\": \"{id}\", \"system\": \"{p}\", \"kind\": \"observation\", \"text\": \"...\", \"basis\": \"...\"}}"),
                format!("bd {{\"system\": \"{p}\", \"host\": \"{id}\", \"args\": [\"create\", \"--title=...\", \"--type=task\", \"--description=...\"]}} creates an issue about this host"),
            ])
        }
    }
}
