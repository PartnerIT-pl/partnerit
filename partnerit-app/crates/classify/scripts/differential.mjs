// Results of the original blast-radius functions over the differential corpus, as JSON.
//
// Imports `_test` from <harness>/mods/claude/blast-radius/hooks/blast-radius.mjs (read-only) and
// runs, for every text of the corpus (the pattern corpus of partnerit-patterns plus
// tests/fixtures/diff-corpus.json):
//   scan, scan_code      shellScan(text), shellScan(text, false)
//   segs                 segments(shellScan(text))
//   risks, risks_code    classifySegs(segments(shellScan(text[, false])))
//   classify             classify(text)
//   tmux_blocks          tmuxDriverBlocks for run/start without and with force ("0101")
//   ps_statements        psStatements(text)
//   ps_args              psArgs of every stage
//   ps_risks             psClassify(text)
//   rdp                  rdpDriverBlocks(text, false), rdpDriverBlocks(text, true), rdpDestructive(text)
//   driver_calls         parseLine(text).calls.map(c => c.kind)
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

/** The corpus in the order the Rust test reads it. */
export function corpus() {
  const fixtures = join(crate, "..", "patterns", "tests", "fixtures");
  const original = JSON.parse(readFileSync(join(fixtures, "corpus-original.json"), "utf8"));
  const extended = JSON.parse(readFileSync(join(fixtures, "corpus-extended.json"), "utf8"));
  const diff = JSON.parse(readFileSync(join(crate, "tests", "fixtures", "diff-corpus.json"), "utf8"));
  return [...original.corpus, ...original.measure_rdp, original.measure_tmux, ...Object.values(extended.groups).flat(), ...Object.values(diff.groups).flat()];
}

const bit = (b) => (b ? "1" : "0");
const rows = corpus().map((text) => {
  const statements = t.psStatements(text);
  return {
    text,
    scan: t.shellScan(text),
    scan_code: t.shellScan(text, false),
    segs: t.segments(t.shellScan(text)),
    risks: t.classifySegs(t.segments(t.shellScan(text))),
    risks_code: t.classifySegs(t.segments(t.shellScan(text, false))),
    classify: t.classify(text),
    tmux_blocks: [t.tmuxDriverBlocks("run", text, false), t.tmuxDriverBlocks("run", text, true), t.tmuxDriverBlocks("start", text, false), t.tmuxDriverBlocks("start", text, true)].map(bit).join(""),
    ps_statements: statements,
    ps_args: statements.map((st) => st.map((stage) => t.psArgs(stage))),
    ps_risks: t.psClassify(text),
    rdp: [t.rdpDriverBlocks(text, false), t.rdpDriverBlocks(text, true), t.rdpDestructive(text)].map(bit).join(""),
    driver_calls: t.parseLine(text).calls.map((c) => c.kind),
  };
});

let commit = "unknown";
try {
  commit = execFileSync("git", ["-C", harness, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
} catch {
  // not a git checkout
}
const text = `{\n "harness_commit": ${JSON.stringify(commit)},\n "rows": [\n${rows.map((r) => `  ${JSON.stringify(r)}`).join(",\n")}\n ]\n}\n`;
if (out) {
  writeFileSync(out, text);
  console.error(`differential: ${rows.length} texts`);
} else {
  process.stdout.write(text);
}
