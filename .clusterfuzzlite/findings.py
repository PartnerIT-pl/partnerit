#!/usr/bin/env python3
"""Makes the report of what the fuzzer found: findings.py <workspace> <file.sarif>.

For code scanning, whose alerts only people with write access to the repository can read. An alert holds the fuzzer's message, the
stack and the input in base64, which is all that is needed to repeat the crash (partnerit-app/fuzz/README.md).
Prints nothing about the findings themselves: the log of a run is public.
"""
import base64
import hashlib
import json
import pathlib
import re
import sys

# GitHub takes a file of 10 MB. Longer parts are cut, and say so.
MAX_INPUT = 64 * 1024
MAX_STACK = 16 * 1024

workspace, report = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])


def essence(log):
    """The part of the fuzzer's log about the crash: from the panic or the sanitizer's report on."""
    start = re.search(r"^thread .* panicked at|^=+\s*$|^==\d+==\s*ERROR", log, flags=re.M)
    return log[start.start() if start else max(0, len(log) - MAX_STACK):][:MAX_STACK]


runs = []
for directory in sorted((workspace / "out/artifacts").glob("*/")):
    target, results = directory.name, []
    for summary in sorted(directory.rglob("*.summary")):
        crash = summary.with_suffix("")
        data, log = crash.read_bytes(), essence(summary.read_text(errors="replace"))
        cut = "" if len(data) <= MAX_INPUT else f" (the first {MAX_INPUT} of {len(data)} bytes)"
        kind = crash.name.split("-")[0]
        # The same place in the code is the same finding, whatever the input.
        place = re.search(r"panicked at (\S+)|^SUMMARY: (.*)$", log, flags=re.M)
        results.append({
            "ruleId": "fuzzing",
            "level": "error",
            "message": {"text": f"{target}: {kind} ({crash.name})\n\n{log}\n\nInput in base64{cut}:\n{base64.b64encode(data[:MAX_INPUT]).decode()}\n"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f"partnerit-app/fuzz/fuzz_targets/{target}.rs"}, "region": {"startLine": 1}}}],
            "partialFingerprints": {"place/v1": hashlib.sha256((place.group(0) if place else crash.name).encode()).hexdigest()},
        })
    if results:
        # A category for each target: a finding in one does not close the alert of another.
        runs.append({
            "tool": {"driver": {"name": "Fuzzing", "informationUri": "https://google.github.io/clusterfuzzlite/", "rules": [{
                "id": "fuzzing", "shortDescription": {"text": "The fuzzer found an input that breaks a fuzz target"},
                "help": {"text": "partnerit-app/fuzz/README.md says how to repeat it."},
                "properties": {"tags": ["security"], "security-severity": "7.0"}}]}},
            "automationDetails": {"id": f"fuzzing-{target}/"},
            "results": results,
        })

report.write_text(json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": runs}))
print(f"targets with findings: {len(runs)}")
