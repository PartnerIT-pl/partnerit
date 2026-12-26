//! The PowerShell measurement: a read-only script for the remote desktop's worker, built from the
//! extracted argument values of the risky statements, and the reader of its output. Port of
//! `psValue`, `psList`, `PS_PRELUDE`, `REG_ROOTS`, `psMeasureFor`, `psMeasureScript` and
//! `readPsMeasure` of blast-radius (`blast-radius.mjs:1480-1690`, `1788-1836`).
//!
//! Deliberate difference: the texts inside the script are English. The original's first line
//! `# blast-radius: pomiar zasięgu, tylko odczyt` is `# partnerit-gate: impact measurement, read-only`,
//! the markers `blad` and `brak-modulu` are `error` and `no-module`, and the labels of the
//! Active Directory and disk lines are English. The differential test translates the original's
//! script with a fixed table and then requires equality.

use partnerit_classify::powershell::{ps_other_computers, ps_args, ps_cmd, ps_cmd_index, ps_param, stage_text, PsArgs, PsRisk, PsToken, PsWord, Quote};
use partnerit_classify::shell::is_js_space;
use partnerit_patterns::powershell::DestructiveKind;
use partnerit_patterns::ps_lex::{is_dash, is_plain_value, quoted};

use crate::limits::Limits;
use crate::report::{Note, Outcome, PsService, PsSkip};

/// The first line of the script; it shows in the worker's log and the audit log.
pub const PS_HEADER: &str = "# partnerit-gate: impact measurement, read-only";

const PS_LISTERS: [&str; 6] = ["get-childitem", "gci", "ls", "dir", "get-item", "gi"];

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `/^[A-Za-z_]\w*$/`.
fn is_ident(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(is_ident_start) && c.all(is_word_char)
}

/// `psValue(tok)`: the value of an argument as a PowerShell expression, or `None` when the
/// argument would run something. Allowed: a literal, `$name`, `${name}` inside a string,
/// `$env:NAME`; not `$( )`, `@( )`, brackets, blocks or a backtick.
///
/// The script runs before the person decides, so every value of the command gets into it through this function or
/// [`partnerit_patterns::ps_lex::quoted`], and only as data.
///
/// Deliberate difference: the original doubles the ASCII quote and looks at no other character. Here a value with a
/// typographic quote (PowerShell takes it for a quote), a line end or another control character is not measured. Neither is a
/// word that PowerShell does not read as one value ([`PsWord::unclear`]).
pub fn ps_value(tok: &PsWord) -> Option<String> {
    if tok.unclear {
        return None;
    }
    if tok.q == Quote::Single {
        return quoted(&tok.w);
    }
    let w = &tok.w;
    if !is_plain_value(w) {
        return None;
    }
    if w.chars().any(|c| "`(){}@;|".contains(c)) {
        return None;
    }
    // `/\$(?!(env:)?[A-Za-z_]\w*)/`: the optional `env:` can always be skipped, so every `$`
    // must be followed by a letter or `_`.
    let chars: Vec<char> = w.chars().collect();
    if chars.iter().enumerate().any(|(i, &c)| c == '$' && !chars.get(i + 1).is_some_and(|&n| is_ident_start(n))) {
        return None;
    }
    // `/^\$(env:)?[A-Za-z_]\w*$/` for an unquoted word.
    if tok.q == Quote::None {
        if let Some(rest) = w.strip_prefix('$') {
            if is_ident(rest) || rest.strip_prefix("env:").is_some_and(is_ident) {
                return Some(w.clone());
            }
        }
    }
    Some(format!("\"{}\"", w.replace('"', "`\"")))
}

/// `psList(tokens)`: `@(v1, v2)`, or `None` when there are no values or one is an expression.
pub fn ps_list(tokens: Option<&[PsWord]>) -> Option<String> {
    let tokens = tokens.unwrap_or(&[]);
    if tokens.is_empty() {
        return None;
    }
    let vals: Option<Vec<String>> = tokens.iter().map(ps_value).collect();
    vals.map(|v| format!("@({})", v.join(", ")))
}

/// `PS_PRELUDE`: the counting function shared by the removal measurements, limited by
/// `Select-Object -First`.
///
/// Deliberate difference (job-59cw): the original ignores every error, so a path that the account cannot read was reported as one
/// that does not exist. Here the errors are kept (`$errs`), and one of another category than `ObjectNotFound` (`__brDenied`) makes
/// the answer `error <type>` when nothing was found, and a sixth number 1 (part of it was not seen) otherwise.
pub fn ps_prelude(limits: &Limits) -> String {
    PS_PRELUDE_TEMPLATE
        .replace("{COUNT_MAX_PLUS_ONE}", &(limits.count_max + 1).to_string())
        .replace("{COUNT_MAX}", &limits.count_max.to_string())
        .replace("{LIST_MAX}", &limits.list_max.to_string())
}

const PS_PRELUDE_TEMPLATE: &str = r#"function __brDenied($errs) { foreach ($x in @($errs)) { if ($x -is [System.Management.Automation.ErrorRecord] -and $x.CategoryInfo.Category -ne 'ObjectNotFound') { return $x.Exception.GetType().Name } } }
function __brItems($i, $items, $deep, $errs) {
  $found = 0; $files = 0; $other = 0; $bytes = [long]0; $list = @(); $cut = 0
  foreach ($it in @($items)) {
    if ($null -eq $it) { continue }
    $found++
    $all = @($it)
    if ($deep -and $it.PSIsContainer) { $all += @(Get-ChildItem -LiteralPath $it.PSPath -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable +errs | Select-Object -First {COUNT_MAX_PLUS_ONE}) }
    foreach ($x in $all) {
      if ($x.PSIsContainer) { $other++ } else { $files++; if ($x.Length -is [long] -or $x.Length -is [int]) { $bytes += $x.Length } }
      if ($list.Count -lt {LIST_MAX} -and -not $x.PSIsContainer) { if ($x.FullName) { $list += $x.FullName } else { $list += [string]$x.PSPath } }
    }
    if ($all.Count -gt {COUNT_MAX}) { $cut = 1; break }
  }
  $no = __brDenied $errs; if ($found -eq 0 -and $no) { '__BR' + $i + '__ error ' + $no; return }
  '__BR' + $i + '__ ' + $found + ' ' + $files + ' ' + $bytes + ' ' + $other + ' ' + $cut + ' ' + [int][bool]$no
  foreach ($l in $list) { '__BR' + $i + 'L__ ' + $l }
}"#;

/// The parameters that keep the errors of a reading cmdlet, for [`counted`] and [`unless_denied`].
const KEPT: &str = "-ErrorAction SilentlyContinue -ErrorVariable +__brE";

/// `__brItems` for what `items` gives, which reads with [`KEPT`].
fn counted(i: usize, items: &str, deep: bool) -> String {
    format!("$__brE = @(); __brItems {i} @({items}) ${deep} $__brE")
}

/// `read`, which reads with [`KEPT`], then `code`; when `nothing` holds because the account may not read it, `error <type>`.
fn unless_denied(i: usize, read: &str, nothing: &str, code: &str) -> String {
    format!("$__brE = @(); {read}\n$no = __brDenied $__brE; if ({nothing} -and $no) {{ '__BR{i}__ error ' + $no }} else {{\n{code}\n}}")
}

/// `REG_ROOTS`.
fn reg_root(short: &str) -> Option<&'static str> {
    Some(match short {
        "hklm" => "HKEY_LOCAL_MACHINE",
        "hkcu" => "HKEY_CURRENT_USER",
        "hkcr" => "HKEY_CLASSES_ROOT",
        "hku" => "HKEY_USERS",
        "hkcc" => "HKEY_CURRENT_CONFIG",
        _ => return None,
    })
}

/// The measurement of one risk: a script fragment, or the reason it is not measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsPart {
    pub risk: PsRisk,
    pub code: Option<String>,
    pub skip: Option<PsSkip>,
    /// A remark about the measurement (an ignored filter).
    pub note: Option<Note>,
}

fn part(risk: &PsRisk, code: String) -> PsPart {
    PsPart { risk: risk.clone(), code: Some(code), skip: None, note: None }
}

fn skip(risk: &PsRisk, why: PsSkip) -> PsPart {
    PsPart { risk: risk.clone(), code: None, skip: Some(why), note: None }
}

fn positional(args: &PsArgs, n: usize) -> Option<&[PsWord]> {
    args.positional.get(n).map(Vec::as_slice)
}

/// `/^-[A-Za-z]\w*(:\$(true|false))?$/`: a switch on the left side of a pipe.
fn is_switch(w: &str) -> bool {
    let Some(rest) = w.strip_prefix('-') else {
        return false;
    };
    let (name, value) = match rest.find(':') {
        Some(at) => (&rest[..at], Some(&rest[at + 1..])),
        None => (rest, None),
    };
    let mut c = name.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic()) && c.all(is_word_char) && value.is_none_or(|v| v == "$true" || v == "$false")
}

/// `psMeasureFor(i, risk)`.
pub fn ps_measure_for(i: usize, risk: &PsRisk, limits: &Limits) -> PsPart {
    if matches!(risk, PsRisk::Cloud(_)) {
        // Its section comes from `measure::cloud_body`.
        return skip(risk, PsSkip::NoRule);
    }
    let stage = risk.stage();
    let args = ps_args(stage);
    let cmd = ps_cmd(stage);
    let first = limits.count_max + 1;
    let kind = match risk {
        PsRisk::Remove { .. } | PsRisk::Cloud(_) => None,
        PsRisk::Destructive { kind, .. } => Some(*kind),
    };
    match kind {
        None => measure_remove(i, risk, &args, limits),
        Some(DestructiveKind::Service) => {
            let mut names = ps_param(&args, &["name"]).or(positional(&args, 0));
            let mut by = "-Name";
            if let Some(d) = ps_param(&args, &["displayname"]) {
                names = Some(d);
                by = "-DisplayName";
            }
            let left_args;
            if names.is_none() {
                if let Some(left) = risk.left() {
                    if ["get-service", "gsv"].contains(&ps_cmd(left).as_str()) {
                        left_args = ps_args(left);
                        // Deliberate difference: the original described the service of the same name on this computer.
                        if let Some(target) = ps_param(&left_args, &["computername", "cn"]) {
                            return skip(risk, PsSkip::OtherComputer { computers: target.iter().map(|t| t.w.clone()).collect() });
                        }
                        names = ps_param(&left_args, &["name"]).or(positional(&left_args, 0));
                    }
                }
            }
            let Some(list) = ps_list(names) else {
                return skip(risk, PsSkip::ServiceNameExpression);
            };
            part(
                risk,
                unless_denied(i, &format!("$s = @(Get-Service {by} {list} {KEPT})"), "$s.Count -eq 0", &format!(
                    "foreach ($x in $s) {{ $dep = @($x.DependentServices | Where-Object {{ $_.Status -eq 'Running' }} | ForEach-Object {{ $_.Name }}) -join ','; '__BR{i}S__ ' + $x.Name + '|' + $x.DisplayName + '|' + $x.Status + '|' + $x.StartType + '|' + $dep }}\n'__BR{i}__ ' + $s.Count"
                )),
            )
        }
        Some(DestructiveKind::Computer) => {
            // Deliberate difference: the original knew only the named parameter, but the names may also stand alone or come through
            // the pipe.
            let restart = cmd.ends_with("-computer");
            // `shutdown /m \\web01 /r`
            let machine = stage.iter().position(|t| matches!(t, PsToken::Word(w) if !restart && matches!(w.w.to_ascii_lowercase().as_str(), "/m" | "-m")));
            if let Some(at) = machine {
                let computers = stage.get(at + 1).into_iter().filter_map(|t| if let PsToken::Word(w) = t { Some(w.w.clone()) } else { None }).collect();
                return skip(risk, PsSkip::OtherComputer { computers });
            }
            if let Some(target) = ps_param(&args, &["computername", "cn"]).or(positional(&args, 0).filter(|_| restart)) {
                return skip(risk, PsSkip::OtherComputer { computers: target.iter().map(|t| t.w.clone()).collect() });
            }
            if restart && risk.left().is_some() {
                return skip(risk, PsSkip::OtherComputer { computers: vec!["from the pipe".into()] });
            }
            part(
                risk,
                format!(
                    "$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Ignore\n'__BR{i}H__ ' + $env:COMPUTERNAME + '|' + $os.LastBootUpTime\nforeach ($l in @(quser 2>$null | Select-Object -Skip 1)) {{ '__BR{i}L__ ' + ([string]$l).Trim() }}\n'__BR{i}__ 1'"
                ),
            )
        }
        Some(DestructiveKind::Registry) => measure_registry(i, risk, &args, &cmd),
        Some(DestructiveKind::Ad) => {
            let Some(id) = ps_list(ps_param(&args, &["identity", "name"]).or(positional(&args, 0))) else {
                return skip(risk, PsSkip::IdentityExpression);
            };
            if cmd == "remove-localuser" {
                return part(
                    risk,
                    format!("foreach ($u in @(Get-LocalUser -Name {id} -ErrorAction Ignore)) {{ '__BR{i}L__ ' + $u.Name + ' (enabled: ' + $u.Enabled + ', last logon: ' + $u.LastLogon + ')' }}\n'__BR{i}__ 1'"),
                );
            }
            let getter = match cmd.as_str() {
                "remove-aduser" => "Get-ADUser",
                "remove-adcomputer" => "Get-ADComputer",
                "remove-adgroup" | "remove-adgroupmember" => "Get-ADGroup",
                "remove-adorganizationalunit" => "Get-ADOrganizationalUnit",
                "disable-adaccount" | "set-adaccountpassword" | "remove-adobject" => "Get-ADObject",
                _ => return skip(risk, PsSkip::NoRule),
            };
            let by_identity = if getter == "Get-ADObject" { "-Filter { SamAccountName -eq $v -or DistinguishedName -eq $v -or Name -eq $v }" } else { "-Identity $v" };
            let members = if getter == "Get-ADGroup" { format!("'__BR{i}L__   members: ' + @(Get-ADGroupMember -Identity $o -ErrorAction Ignore).Count") } else { String::new() };
            let in_ou = if getter == "Get-ADOrganizationalUnit" {
                format!("'__BR{i}L__   objects in OU: ' + @(Get-ADObject -SearchBase $o.DistinguishedName -Filter * -ResultSetSize {first} -ErrorAction Ignore).Count")
            } else {
                String::new()
            };
            part(
                risk,
                format!(
                    "Import-Module ActiveDirectory -ErrorAction Ignore
if (-not (Get-Command {getter} -ErrorAction Ignore)) {{ '__BR{i}__ no-module' }} else {{
  foreach ($v in {id}) {{
    $o = $null; try {{ $o = {getter} {by_identity} -Properties MemberOf, Enabled, LastLogonDate -ErrorAction Ignore | Select-Object -First 1 }} catch {{ }}
    if ($null -eq $o) {{ '__BR{i}L__ ' + $v + ': not found'; continue }}
    '__BR{i}L__ ' + $o.DistinguishedName
    if ($o.Enabled -ne $null) {{ '__BR{i}L__   enabled: ' + $o.Enabled + ', last logon: ' + $o.LastLogonDate }}
    if ($o.MemberOf) {{ '__BR{i}L__   member of groups: ' + @($o.MemberOf).Count }}
    {members}
    {in_ou}
  }}
  '__BR{i}__ 1'
}}"
                ),
            )
        }
        Some(DestructiveKind::Disk) => {
            if let Some(letter) = ps_list(ps_param(&args, &["driveletter"])) {
                return part(
                    risk,
                    format!("foreach ($v in @(Get-Volume -DriveLetter {letter} -ErrorAction Ignore)) {{ '__BR{i}L__ ' + $v.DriveLetter + ': ' + $v.FileSystemLabel + ' ' + $v.FileSystem + ', ' + [math]::Round($v.Size/1GB,1) + ' GB, free ' + [math]::Round($v.SizeRemaining/1GB,1) + ' GB' }}\n'__BR{i}__ 1'"),
                );
            }
            if let Some(number) = ps_list(ps_param(&args, &["number", "disknumber"])) {
                return part(
                    risk,
                    format!("foreach ($d in @(Get-Disk -Number {number} -ErrorAction Ignore)) {{ '__BR{i}L__ disk ' + $d.Number + ': ' + $d.FriendlyName + ', ' + [math]::Round($d.Size/1GB,1) + ' GB, partitions: ' + $d.NumberOfPartitions + ', system: ' + $d.IsSystem }}\n'__BR{i}__ 1'"),
                );
            }
            skip(risk, PsSkip::NoDiskGiven)
        }
        Some(DestructiveKind::Other) => skip(risk, PsSkip::NoRule),
    }
}

fn measure_remove(i: usize, risk: &PsRisk, args: &PsArgs, limits: &Limits) -> PsPart {
    let first = limits.count_max + 1;
    let deep = ps_param(args, &["recurse"]).is_some() || risk.left().is_some();
    if let Some(left) = risk.left() {
        let left_cmd = ps_cmd(left);
        if !PS_LISTERS.contains(&left_cmd.as_str()) {
            return skip(risk, PsSkip::PipedFrom { command: left_cmd });
        }
        let start = ps_cmd_index(left).map(|x| x + 1).unwrap_or(0);
        let mut parts = Vec::new();
        for t in &left[start..] {
            match t {
                PsToken::Comma => parts.push(",".to_string()),
                PsToken::Word(w) if w.q == Quote::None && is_switch(&w.w) => parts.push(w.w.clone()),
                // A parameter written with another dash would become a value here.
                PsToken::Word(w) if w.q == Quote::None && !w.w.starts_with('-') && w.w.starts_with(is_dash) => return skip(risk, PsSkip::LeftSideExpression),
                PsToken::Word(w) => match ps_value(w) {
                    Some(v) => parts.push(v),
                    None => return skip(risk, PsSkip::LeftSideExpression),
                },
                // A stage holds only words and commas.
                PsToken::Sep(_) => {}
            }
        }
        let lister = if left_cmd == "get-item" || left_cmd == "gi" { "Get-Item" } else { "Get-ChildItem" };
        return part(risk, counted(i, &format!("{lister} {} {KEPT} | Select-Object -First {first}", parts.join(" ")), deep));
    }
    let literal_param = ps_param(args, &["literalpath", "lp", "pspath"]);
    let paths = literal_param.or(ps_param(args, &["path"])).or(positional(args, 0));
    let Some(list) = ps_list(paths) else {
        return skip(risk, PsSkip::PathExpression);
    };
    let filters: Vec<String> = ["include", "exclude", "filter"].iter().filter(|n| ps_param(args, &[n]).is_some()).map(|n| n.to_string()).collect();
    PsPart {
        risk: risk.clone(),
        // A pattern in a directory that cannot be read matches nothing, without an error: the directory is asked too.
        code: Some(counted(i, &match literal_param {
            Some(_) => format!("foreach ($p in {list}) {{ Get-Item -LiteralPath $p -Force {KEPT} }}"),
            None => format!("foreach ($p in {list}) {{ Get-Item -Path $p -Force {KEPT}; if ($p -match '[*?\\[]' -and (Split-Path -Path $p)) {{ $null = Get-ChildItem -LiteralPath (Split-Path -Path $p) -Force {KEPT} | Select-Object -First 1 }} }}"),
        }, deep)),
        skip: None,
        note: (!filters.is_empty()).then_some(Note::PsFilterIgnored { filters }),
    }
}

/// `/^(hklm|hkcu|hkcr|hku|hkcc)(\\.*)?$/i`: the root and the rest (`\…`, no line terminator).
fn reg_key(w: &str) -> Option<(String, String)> {
    for root in ["hklm", "hkcu", "hkcr", "hku", "hkcc"] {
        if w.len() >= root.len() && w.is_char_boundary(root.len()) && w[..root.len()].eq_ignore_ascii_case(root) {
            let rest = &w[root.len()..];
            if rest.is_empty() || (rest.starts_with('\\') && !rest.chars().any(partnerit_classify::shell::is_js_line_terminator)) {
                return Some((root.to_string(), rest.to_string()));
            }
        }
    }
    None
}

fn measure_registry(i: usize, risk: &PsRisk, args: &PsArgs, cmd: &str) -> PsPart {
    if cmd == "reg" {
        let pos: Vec<&PsWord> = args.positional.iter().filter_map(|v| v.first()).collect();
        let key_tok = pos.get(1);
        let m = key_tok.and_then(|t| reg_key(&t.w));
        let Some((root, rest)) = m.filter(|_| !key_tok.unwrap().w.chars().any(|c| "`$(){}@;|\"".contains(c))) else {
            return skip(risk, PsSkip::RegistryKeyUnknown);
        };
        let Some(key) = quoted(&format!("Registry::{}{rest}", reg_root(&root).unwrap_or_default())) else {
            return skip(risk, PsSkip::RegistryKeyUnknown);
        };
        let text: Vec<char> = stage_text(risk.stage()).chars().collect();
        // `/\s\/v\s/i`
        let has_v = text.windows(4).any(|w| is_js_space(w[0]) && w[1] == '/' && (w[2] == 'v' || w[2] == 'V') && is_js_space(w[3]));
        if ps_param(args, &["v"]).is_some() || has_v {
            let vi = pos.iter().position(|t| t.w.eq_ignore_ascii_case("/v"));
            let name = vi.and_then(|vi| pos.get(vi + 1));
            let Some(nv) = name.and_then(|n| ps_value(n)) else {
                return skip(risk, PsSkip::RegistryValueNameUnknown);
            };
            return part(risk, unless_denied(i, &format!("$k = Get-Item -LiteralPath {key} {KEPT}"), "$null -eq $k", &format!("'__BR{i}V__ ' + [int]($null -ne $k -and $k.GetValueNames() -contains {nv})\n'__BR{i}__ 1'")));
        }
        return part(risk, counted(i, &format!("Get-Item -LiteralPath {key} {KEPT}"), true));
    }
    if cmd == "remove-itemproperty" || cmd == "rp" {
        let path = ps_list(ps_param(args, &["path", "literalpath"]).or(positional(args, 0)));
        let name = ps_list(ps_param(args, &["name"]).or(positional(args, 1)));
        let (Some(path), Some(name)) = (path, name) else {
            return skip(risk, PsSkip::PathOrNameExpression);
        };
        return part(
            risk,
            unless_denied(i, &format!("$n = 0; foreach ($p in {path}) {{ $k = Get-Item -Path $p {KEPT}; if ($k) {{ foreach ($v in {name}) {{ if ($k.GetValueNames() -contains $v) {{ $n++ }} }} }} }}"), "$true", &format!("'__BR{i}V__ ' + $n\n'__BR{i}__ 1'")),
        );
    }
    skip(risk, PsSkip::NoRule)
}

/// The measurement script for the worker and the part for each risk (`script` is `None` when
/// nothing can be measured).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsMeasurePlan {
    pub parts: Vec<PsPart>,
    pub script: Option<String>,
}

/// [`ps_measure_script`] for the risks of `command`: one in the block of an `Invoke-Command` for another computer is not measured.
///
/// Deliberate difference (job-59cw): the original described this computer, whose files, services and sessions the command does
/// not touch.
pub fn ps_measure_command(command: &str, risks: &[PsRisk], limits: &Limits) -> PsMeasurePlan {
    let part = |(i, (risk, other)): (usize, (&PsRisk, Option<Vec<String>>))| match other {
        Some(computers) if !matches!(risk, PsRisk::Cloud(_)) => skip(risk, PsSkip::OtherComputer { computers }),
        _ => ps_measure_for(i, risk, limits),
    };
    script_of(risks.iter().zip(ps_other_computers(command, risks)).enumerate().map(part).collect(), limits)
}

/// `psMeasureScript(risks)`. Every fragment is in its own `try`/`catch`, so a terminating error of
/// one (which `-ErrorAction` does not catch) does not stop the others.
pub fn ps_measure_script(risks: &[PsRisk], limits: &Limits) -> PsMeasurePlan {
    script_of(risks.iter().enumerate().map(|(i, r)| ps_measure_for(i, r, limits)).collect(), limits)
}

fn script_of(parts: Vec<PsPart>, limits: &Limits) -> PsMeasurePlan {
    let code: Vec<String> = parts
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            p.code.as_ref().map(|c| format!("  try {{\n    {}\n  }} catch {{ '__BR{i}__ error ' + $_.Exception.GetType().Name }}", c.replace('\n', "\n    ")))
        })
        .collect();
    if code.is_empty() {
        return PsMeasurePlan { parts, script: None };
    }
    let script = format!(
        "{PS_HEADER}
& {{
  $__brLec = $global:LASTEXITCODE
  $__brErr = $global:Error.Count
  $ErrorActionPreference = 'SilentlyContinue'
  {}
{}
  $global:LASTEXITCODE = $__brLec
  while ($global:Error.Count -gt $__brErr) {{ $global:Error.RemoveAt(0) }}
}}",
        ps_prelude(limits).replace('\n', "\n  "),
        code.join("\n")
    );
    PsMeasurePlan { parts, script: Some(script) }
}

/// What [`read_ps_measure`] found for one risk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsReading {
    pub outcome: Outcome,
    pub items: Vec<String>,
    pub more: u64,
    pub notes: Vec<Note>,
}

/// `Number(x)` for the counters: a non-number counts as 0 (the original would carry `NaN`, which
/// it treats as "nothing" in the first field and prints as `NaN` elsewhere).
fn num(s: Option<&str>) -> u64 {
    s.and_then(|x| x.trim().parse::<u64>().ok()).unwrap_or(0)
}

/// `readPsMeasure(i, risk, stdout, note)`: reads the `__BR<i>…__` markers. `note` is the part's own
/// remark, kept where the original keeps it.
///
/// Deliberate difference: a list of more than `list_max` lines (logged-on sessions, Active
/// Directory lines) is cut to `list_max` with the rest counted in `more`; the original listed them
/// all.
pub fn read_ps_measure(i: usize, risk: &PsRisk, stdout: &str, note: Option<Note>, limits: &Limits) -> PsReading {
    let lines: Vec<&str> = stdout.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let tag = |t: &str| -> Vec<String> {
        let prefix = format!("__BR{i}{t}__ ");
        lines.iter().filter_map(|l| l.strip_prefix(prefix.as_str())).map(String::from).collect()
    };
    let label = risk.label();
    let kind = risk.kind();
    let notes: Vec<Note> = note.into_iter().collect();
    let bounded = |mut items: Vec<String>, more: u64| -> (Vec<String>, u64) {
        let extra = items.len().saturating_sub(limits.list_max) as u64;
        items.truncate(limits.list_max);
        (items, more + extra)
    };
    let items = tag("L");
    let Some(head) = tag("").into_iter().next() else {
        return PsReading { outcome: Outcome::PsNoResult { label }, items: vec![], more: 0, notes: vec![Note::PsNoResult] };
    };
    if let Some(rest) = head.strip_prefix("error") {
        let name: String = rest.chars().skip(1).collect();
        let (items, more) = bounded(items, 0);
        return PsReading { outcome: Outcome::PsFailed { label }, items, more, notes: vec![Note::PsError { error: if name.is_empty() { "?".into() } else { name } }] };
    }
    if head == "no-module" {
        return PsReading { outcome: Outcome::PsRisk { label }, items: vec![], more: 0, notes: vec![Note::PsNoAdModule] };
    }
    let values = tag("V");
    if kind == "ps-remove" || (kind == "ps-reg" && values.is_empty()) {
        let f: Vec<&str> = head.split(' ').collect();
        let (found, files, bytes, other, cut) = (num(f.first().copied()), num(f.get(1).copied()), num(f.get(2).copied()), num(f.get(3).copied()), num(f.get(4).copied()));
        if found == 0 {
            return PsReading { outcome: Outcome::PsRemoveNothing, items: vec![], more: 0, notes };
        }
        let capped = cut != 0;
        let more = if capped { 0 } else { files.saturating_sub(items.len() as u64) };
        let (items, more) = bounded(items, more);
        let mut notes = notes;
        if num(f.get(5).copied()) != 0 {
            notes.push(Note::CountIncomplete);
        }
        return PsReading { outcome: Outcome::PsRemove { files, bytes, directories: other, capped_at: capped.then_some(limits.count_max) }, items, more, notes };
    }
    if kind == "ps-reg" {
        return PsReading { outcome: Outcome::PsRegistryValues { values: num(values.first().map(String::as_str)) }, items: vec![], more: 0, notes };
    }
    if kind == "ps-service" {
        let services: Vec<PsService> = tag("S")
            .iter()
            .map(|l| {
                let s: Vec<&str> = l.split('|').collect();
                let field = |n: usize| s.get(n).copied().unwrap_or("").to_string();
                PsService {
                    name: field(0),
                    display_name: field(1),
                    status: field(2),
                    start_type: field(3),
                    running_dependents: s.get(4).filter(|d| !d.is_empty()).map(|d| d.split(',').map(String::from).collect()).unwrap_or_default(),
                }
            })
            .collect();
        if services.is_empty() {
            return PsReading { outcome: Outcome::PsServiceNotFound, items: vec![], more: 0, notes };
        }
        return PsReading { outcome: Outcome::PsServices { label, services }, items: vec![], more: 0, notes };
    }
    if kind == "ps-computer" {
        let h = tag("H").into_iter().next().unwrap_or_else(|| "|".into());
        let mut hp = h.split('|');
        let name = hp.next().unwrap_or("").to_string();
        let boot = hp.next().filter(|b| !b.is_empty()).map(String::from);
        let sessions = items.len() as u64;
        let (items, more) = bounded(items, 0);
        return PsReading { outcome: Outcome::PsComputer { label, name, boot, sessions }, items, more, notes };
    }
    let (items, more) = bounded(items, 0);
    PsReading { outcome: Outcome::PsRisk { label }, items, more, notes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use partnerit_classify::powershell::ps_classify;

    fn w(w: &str, q: Quote) -> PsWord {
        PsWord { w: w.into(), q, unclear: false }
    }

    // Ported from blast-radius.test.ts, "rdp: skrypt pomiaru — tylko odczyt, argumenty jako dane,
    // wyrażenia pomijane".
    #[test]
    fn script_is_read_only_and_takes_arguments_as_data() {
        let plan = ps_measure_script(&ps_classify("Remove-Item $env:TEMP\\x -Recurse; Remove-Item (Get-Foo) -Recurse; Stop-Service -Name W3SVC,WAS"), &Limits::default());
        let s = plan.script.unwrap();
        assert!(s.starts_with("# partnerit-gate: impact measurement, read-only\n& {"));
        for bad in ["Remove-Item", "Stop-Service", "Set-Location", "cd "] {
            assert!(!s.contains(bad), "{bad}");
        }
        assert!(s.contains("\"$env:TEMP\\x\""));
        assert!(s.contains("Get-Service -Name @(\"W3SVC\", \"WAS\")"));
        assert_eq!(plan.parts[1].skip, Some(PsSkip::PathExpression));
        assert_eq!(ps_value(&w("a'b", Quote::Single)).as_deref(), Some("'a''b'"));
        assert_eq!(ps_value(&w("$(Remove-Item x)", Quote::Double)), None);
        assert_eq!(ps_value(&w("$x.Delete()", Quote::None)), None);
    }

    #[test]
    fn values() {
        assert_eq!(ps_value(&w("$env:TEMP", Quote::None)).as_deref(), Some("$env:TEMP"));
        assert_eq!(ps_value(&w("$x", Quote::None)).as_deref(), Some("$x"));
        assert_eq!(ps_value(&w("$env:", Quote::None)).as_deref(), Some("\"$env:\""));
        assert_eq!(ps_value(&w("a\"b", Quote::Double)).as_deref(), Some("\"a`\"b\""));
        assert_eq!(ps_value(&w("$ENV:x", Quote::None)).as_deref(), Some("\"$ENV:x\""));
        assert_eq!(ps_list(None), None);
        assert_eq!(ps_list(Some(&[])), None);
    }

    // Ported from blast-radius.test.ts, "rdp exec --force: pomiar przez worker", the reading part.
    #[test]
    fn reads_services() {
        let risk = &ps_classify("Stop-Service W3SVC -Force")[0];
        let r = read_ps_measure(0, risk, "__BR0S__ W3SVC|World Wide Web Publishing Service|Running|Automatic|\n__BR0__ 1\n", None, &Limits::default());
        assert_eq!(r.outcome.summary_en(), "Stop-Service: W3SVC (Running)");
    }

    #[test]
    fn reads_markers() {
        let l = Limits::default();
        let rm = &ps_classify("Remove-Item .\\old -Recurse")[0];
        let r = read_ps_measure(0, rm, "__BR0__ 1 3 3072 1 0\r\n__BR0L__ C:\\old\\a\r\n", None, &l);
        assert_eq!(r.outcome.summary_en(), "delete 3 files (about 3.0 KB) and 1 directory");
        assert_eq!(r.items, ["C:\\old\\a"]);
        assert_eq!(r.more, 2);
        assert_eq!(read_ps_measure(0, rm, "", None, &l).notes, [Note::PsNoResult]);
        assert_eq!(read_ps_measure(0, rm, "__BR0__ error ItemNotFoundException", None, &l).notes, [Note::PsError { error: "ItemNotFoundException".into() }]);
        assert_eq!(read_ps_measure(0, rm, "__BR0__ error", None, &l).notes, [Note::PsError { error: "?".into() }]);
        assert_eq!(read_ps_measure(0, rm, "__BR0__ 0 0 0 0 0", None, &l).outcome, Outcome::PsRemoveNothing);
        let pc = &ps_classify("Restart-Computer -Force")[0];
        let many: String = (0..15).map(|k| format!("__BR0L__ user{k}\n")).collect();
        let r = read_ps_measure(0, pc, &format!("__BR0H__ DC01|2026-12-01\n{many}__BR0__ 1"), None, &l);
        assert_eq!(r.outcome, Outcome::PsComputer { label: pc.label(), name: "DC01".into(), boot: Some("2026-12-01".into()), sessions: 15 });
        assert_eq!((r.items.len(), r.more), (10, 5));
    }

    /// job-59cw: a command in the block of an `Invoke-Command` for another computer.
    #[test]
    fn a_block_for_another_computer_is_not_measured_here() {
        let skips = |command: &str| -> Vec<Option<PsSkip>> { ps_measure_command(command, &ps_classify(command), &Limits::default()).parts.into_iter().map(|p| p.skip).collect() };
        let on = |c: &str| Some(PsSkip::OtherComputer { computers: vec![c.into()] });
        for line in [
            "Invoke-Command -ComputerName web01 { Restart-Computer }",
            "Invoke-Command -ComputerName web01 -ScriptBlock { Restart-Computer -Force }",
            "icm web01 { Stop-Service W3SVC -Force }",
            "Invoke-Command -ScriptBlock { Remove-Item C:\\x -Recurse } -ComputerName web01",
            "Invoke-Command { Remove-Item C:\\x -Recurse } -HostName web01",
            "$r = Invoke-Command -Session web01 { if ($true) { Remove-Item C:\\x -Recurse } }",
            "$b = { Restart-Computer }; icm web01 $b",
        ] {
            assert_eq!(skips(line), [on("web01")], "{line}");
        }
        for line in ["Invoke-Command { Remove-Item C:\\x -Recurse }", "Invoke-Command -ScriptBlock { Restart-Computer }", "if ($true) { Remove-Item C:\\x -Recurse }", "Restart-Computer"] {
            assert_eq!(skips(line), [None], "{line}");
        }
        assert_eq!(skips("Remove-Item C:\\x -Recurse; icm web01 { Restart-Computer }"), [None, on("web01")]);
        assert_eq!(skips("Restart-Computer; icm web01 { Restart-Computer }"), [on("web01"), on("web01")]);
    }

    /// job-59cw: what may not be read is not "nothing", and a part of it is said to be missing.
    #[test]
    fn an_unreadable_path_is_an_error() {
        let rm = &ps_classify("Remove-Item C:\\x -Recurse")[0];
        let read = |text: &str| read_ps_measure(0, rm, text, None, &Limits::default());
        assert!(matches!(&read("__BR0__ error UnauthorizedAccessException").notes[..], [Note::PsError { .. }]));
        assert!(read("__BR0__ 1 2 30 0 0 1").notes.contains(&Note::CountIncomplete));
        assert!(!read("__BR0__ 1 2 30 0 0 0").notes.contains(&Note::CountIncomplete));
    }
}
