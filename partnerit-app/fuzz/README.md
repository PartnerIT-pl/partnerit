# Fuzzing

Coverage-guided fuzzing (cargo-fuzz, libFuzzer, AddressSanitizer) of the code that reads what a remote machine or an agent sends.
Each target checks a promise of the code, not only that it does not crash; the promises are at the top of each file in
`fuzz_targets/`.

| Target | What it feeds | What must hold |
|---|---|---|
| `secret_redaction` | text with secrets | the search for trigger words loses no match; only the secrets are replaced; a stream is redacted like the whole text |
| `command_guard` | command lines of every shell | `force` never clears a refusal it may not clear; an added harmless command never makes a command look harmless |
| `guard_patterns` | text, and short expressions | both ways to match an expression of the guards agree |
| `terminal_screen` | terminal output | the guards' picture of the screen does not depend on how the output is cut; remote output cannot pose as a tab marker |
| `osc_bound` | terminal output with endless titles | the bound changes nothing on the screen and holds |
| `telnet` | a telnet server's bytes | replies are whole, bounded and independent of the cut; typed bytes arrive unchanged |
| `picture_encoder` | desktop changes | the encoded picture, decoded, is the desktop within the tolerance of its quality |
| `vnc_session` | a whole VNC server | the session ends with the server's bytes, updates lie inside the desktop, the password is never sent in clear |

This directory is a workspace of its own, so the application's builds and releases do not see it. Every secret in the first inputs
(`seeds.py`) is fake.

## Running it

In the image that GitHub Actions uses, from the root of the repository:

```sh
mkdir -p /tmp/partnerit-fuzz
docker build -t partnerit-fuzz -f .clusterfuzzlite/Dockerfile .
docker run --rm -v /tmp/partnerit-fuzz:/out -e FUZZING_LANGUAGE=rust -e SANITIZER=address partnerit-fuzz compile
docker run --rm -v /tmp/partnerit-fuzz:/out partnerit-fuzz \
  sh -c 'mkdir /tmp/seeds /tmp/new && python3 -m zipfile -e /out/telnet_seed_corpus.zip /tmp/seeds && /out/telnet -max_total_time=60 /tmp/new /tmp/seeds'
```

With a nightly Rust and cargo-fuzz installed, `cargo fuzz run telnet` in this directory's parent does the same without the seeds.

To repeat a finding, give the file of the input to the target: `/out/telnet crash-…`. From an alert, put the input back first with
`base64 -d`.

## A finding

A finding may be a vulnerability. Do not open a public issue or pull request with it; report it as
[SECURITY.md](../../SECURITY.md) says. After the fix, its input becomes a test of the crate.

## In GitHub Actions

`.github/workflows/fuzzing.yml` runs the targets with [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/): shortly for a
change, longer every night. The logs say only which target found something. The details are code scanning alerts, which people
with write access to the repository can read.

## OSS-Fuzz

`oss-fuzz/` holds the files for `projects/partnerit/` of [google/oss-fuzz](https://github.com/google/oss-fuzz). They are not sent:
before that, `primary_contact` needs the address of a maintainer with a Google account. Both services build with `build.sh` here.
