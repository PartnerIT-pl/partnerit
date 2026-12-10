// Results of the original blast-radius measurement functions over the gate's differential corpus,
// as JSON.
//
// Imports `_test` from <harness>/mods/claude/blast-radius/hooks/blast-radius.mjs (read-only) and
// records, for the corpus in tests/fixtures/diff-corpus.json:
//   shq, base64          shq(s), base64(s) for every string
//   remote_runner        REMOTE_RUNNER
//   rm_script            RM_SCRIPT
//   remote_scripts       `set -- ${[dir, ...argv].map(shq).join(" ")}\n${REMOTE_RUNNER}` (remoteExec)
//   ps_value             psValue({w, q})
//   ps_measure           psMeasureScript(psClassify(text)): the script and each part
//   ps_read              readPsMeasure(i, psClassify(text)[i], stdout, null)
//
// Usage: node scripts/differential.mjs [--harness <dir>] [--out <file>]
//   default harness: $PARTNERIT_HARNESS_DIR or ~/Projekty/GIT/harness; default output: stdout.

import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const crate = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const harness = opt("--harness") ?? process.env.PARTNERIT_HARNESS_DIR ?? join(homedir(), "Projekty", "GIT", "harness");
const out = opt("--out");

const { _test: t } = await import(pathToFileURL(join(harness, "mods", "claude", "blast-radius", "hooks", "blast-radius.mjs")).href);
const corpus = JSON.parse(readFileSync(join(crate, "tests", "fixtures", "diff-corpus.json"), "utf8"));

const result = {
  harness_commit: "unknown",
  shq: corpus.strings.map((s) => t.shq(s)),
  base64: corpus.strings.map((s) => t.base64(s)),
  remote_runner: t.REMOTE_RUNNER,
  rm_script: t.RM_SCRIPT,
  remote_scripts: corpus.remote.map(([dir, ...argv]) => `set -- ${[dir, ...argv].map(t.shq).join(" ")}\n${t.REMOTE_RUNNER}`),
  ps_value: corpus.ps_values.map(([w, q]) => t.psValue({ w, q })),
  ps_measure: corpus.ps_measure.map((text) => {
    const s = t.psMeasureScript(t.psClassify(text));
    return {
      script: s.script,
      parts: s.parts.map((p) => ({ kind: p.risk.kind, label: p.risk.label, code: p.code ?? null, skip: p.skip ?? null, note: p.note ?? null })),
    };
  }),
  ps_read: corpus.ps_read.map(([text, i, stdout]) => {
    const r = t.readPsMeasure(i, t.psClassify(text)[i], stdout, null);
    return { summary: r.summary, lines: r.lines, more: r.more ?? 0, note: r.note ?? null };
  }),
};

try {
  result.harness_commit = execFileSync("git", ["-C", harness, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
} catch {
  // not a git checkout
}
const text = JSON.stringify(result, null, 1) + "\n";
if (out) {
  writeFileSync(out, text);
  console.error(`differential: ${corpus.strings.length} strings, ${corpus.ps_measure.length} PowerShell texts, ${corpus.ps_read.length} outputs`);
} else {
  process.stdout.write(text);
}
