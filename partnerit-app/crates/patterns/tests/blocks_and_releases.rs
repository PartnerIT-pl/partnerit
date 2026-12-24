//! Commands in the blocks of a pipeline, words behind a block, and which commands `-WhatIf` releases (job-z2lw).

use partnerit_patterns::powershell::exec_destructive_hit;

fn check(held: &[&str], passed: &[&str]) {
    let mut wrong: Vec<String> = held.iter().filter(|text| exec_destructive_hit(text).is_none()).map(|text| format!("not held: {text:?}")).collect();
    wrong.extend(passed.iter().filter_map(|text| Some(format!("held: {text:?} {:?}", exec_destructive_hit(text)?))));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The block of `ForEach-Object` gets what the pipeline finds, like a command behind the `|`.
#[test]
fn removals_for_each_object() {
    check(
        &[
            "Get-ChildItem C:\\x -File | ForEach-Object { Remove-Item $_.FullName }",
            "gci C:\\x | % { Remove-Item $_ }",
            "gci C:\\x | foreach { ri $_ }",
            "gci C:\\x | ForEach-Object -Process { Remove-Item $_.FullName }",
            "gci C:\\x | % { if ($_.Length -gt 1) { Remove-Item $_.FullName } }",
            "gci C:\\x | % { $n = $_.Name; Remove-Item \"C:\\x\\$n\" }",
        ],
        &[
            "Get-ChildItem C:\\x | ForEach-Object { $_.FullName }",
            "Get-Service | ForEach-Object { \"$($_.Name) $($_.Status)\" }",
            "gci C:\\x | % { Remove-Item $_.FullName -WhatIf }",
            "gci C:\\x | % { $_.Name }; Remove-Item C:\\x\\$name",
            "gci C:\\x | Where-Object { $_.Length -gt 1 }",
            "if (Test-Path $f) { Remove-Item $f }",
        ],
    );
}

/// Words behind a block belong to the command in front of it.
#[test]
fn words_behind_a_block() {
    check(
        &["Remove-Item C:\\build -Exclude {a;b} -Recurse -Force", "Remove-Item C:\\build -Exclude { a } -Recurse"],
        &["Get-ChildItem C:\\x | Where-Object { $_.Name } | Sort-Object Name", "Invoke-Command -ScriptBlock { Get-Service } -ComputerName web1", "Remove-Item C:\\build -Exclude {a;b} -Recurse -WhatIf"],
    );
}

/// `-WhatIf` is a parameter of PowerShell's commands. A program gets it as an argument.
#[test]
fn commands_that_a_release_counts_for() {
    check(
        &["psql -c \"DROP DATABASE prod\" -L -WhatIf", "shutdown /r /c -WhatIf", "C:\\Windows\\System32\\shutdown.exe /r -WhatIf", "diskpart /s x.txt -WhatIf"],
        &[
            "Remove-Item C:\\x -Recurse -WhatIf",
            "ri C:\\x -Recurse -WhatIf",
            "Microsoft.PowerShell.Management\\Remove-Item C:\\x -Recurse -WhatIf",
            "Stop-Computer -WhatIf",
            "spsv W3SVC -WhatIf",
            "powershell -Command \"Remove-Item C:\\x -Recurse -WhatIf\"",
            "shutdown /a",
        ],
    );
}

/// When the ends of the strings are not certain, a release counts for nothing.
#[test]
fn texts_with_two_readings() {
    let deep = format!("whoami \"${}'\"'{}\\\"; Remove-Item C:\\data -Recurse -Force; whoami ' -WhatIf \"'", "(".repeat(65), ")".repeat(65));
    check(
        &[
            "whoami \"$(${x'})\"; Remove-Item C:\\data -Recurse -Force; whoami ')\" -WhatIf '",
            &deep,
            "whoami -WhatIf \u{FEFF}''#\"\\\"; Remove-Item C:\\data -Recurse -Force; whoami \"x\"",
            "$x=1+$y#'\nRemove-Item C:\\data -Recurse -Force\nwhoami #' -WhatIf",
            "$x='a'# '\nwhoami -WhatIf x'b'#; Remove-Item C:\\data -Recurse -Force\nwhoami #' -WhatIf",
            "$x = 'b' -eq@'\n'\n'@; Remove-Item C:\\data -Recurse -Force; whoami ' -WhatIf '",
            "whoami -WhatIf --% ' \"|\"\nRemove-Item C:\\data -Recurse -Force\nwhoami #'\" -WhatIf",
            "echo -WhatIf ^\" & rd /s /q C:\\data & echo ^\"",
        ],
        &["Remove-Item 'C:\\my data' -Recurse -WhatIf # only a look", "Remove-Item \"C:\\x\\$name\" -Recurse -WhatIf", "Remove-Item \"${env:TEMP}\\x\" -Recurse -WhatIf"],
    );
}

/// Texts for another PowerShell behind options with a value, and in one word with its option.
#[test]
fn options_with_a_text() {
    // `Stop-Service x` in Base64.
    let encoded = "UwB0AG8AcAAtAFMAZQByAHYAaQBjAGUAIAB4AA==";
    check(&[&format!("powershell -ea AAAA -EncodedCommand {encoded}"), &format!("powershell -EncodedArguments AAAA -enc {encoded}"), "iex -Command:'Stop-Service x'"], &["iex -Command:'Get-Service x'"]);
}

/// The work grows with the length of the text.
#[test]
fn long_texts_take_bounded_work() {
    let started = std::time::Instant::now();
    for part in ["{ ", "a { b } c ", "x | % { ", "${x'", "${", "<#", "a@'", "{a;b} -WhatIf ", "\u{2018}", "a#'", "$("] {
        let _ = exec_destructive_hit(&format!("{} -WhatIf", part.repeat(40_000 / part.len())));
    }
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
}
