// Copies the corpus of the harness pattern-conformance test into tests/fixtures/corpus-original.json.
//
// Source (read-only): <harness>/mods/claude/blast-radius/tests/zgodnosc-wzorcow.mjs.
// - `CORPUS`: the texts every set is checked on;
// - the measurement scripts: blast-radius builds them with `psMeasureScript(psClassify(case))`
//   for the `measureCases` and one tmux measurement line; the original test checks that the
//   drivers' guards do not block them, and so do our tests.
// The test module cannot be imported (it runs grep and exits), so the two array literals are cut
// out of its source and evaluated; the measurement scripts come from blast-radius' `_test` exports.
//
// Usage: node scripts/import-corpus.mjs [harness_dir]   (default $PARTNERIT_HARNESS_DIR or ~/Projekty/GIT/harness)

import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const crate = join(dirname(fileURLToPath(import.meta.url)), "..");
const harness = process.argv[2] ?? process.env.PARTNERIT_HARNESS_DIR ?? join(homedir(), "Projekty", "GIT", "harness");
const testFile = join(harness, "mods", "claude", "blast-radius", "tests", "zgodnosc-wzorcow.mjs");
const source = readFileSync(testFile, "utf8");

function arrayLiteral(name) {
  const start = source.indexOf(`const ${name} = [`);
  if (start < 0) {
    throw new Error(`${name} not found in ${testFile}`);
  }
  const open = source.indexOf("[", start);
  const close = source.indexOf("\n];", open);
  return new Function(`return ${source.slice(open, close + 2)};`)();
}

const corpus = arrayLiteral("CORPUS");
const measureCases = arrayLiteral("measureCases");
const { _test: t } = await import(pathToFileURL(join(harness, "mods", "claude", "blast-radius", "hooks", "blast-radius.mjs")).href);
const rdpScripts = measureCases.map((c) => t.psMeasureScript(t.psClassify(c)).script).filter(Boolean);
// The same line the original test builds.
const tmuxLine = `: blast-radius pomiar zasiegu, tylko odczyt; printf %s '${t.base64("set -- '' rm -rf build\n" + t.REMOTE_RUNNER)}' | base64 -d | bash -s`;

let commit = "unknown";
try {
  commit = execFileSync("git", ["-C", harness, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
} catch {
  // not a git checkout
}

const out = {
  note: "Copied from the harness by scripts/import-corpus.mjs; do not edit by hand. Credentials in these texts are made up.",
  harness_commit: commit,
  corpus,
  measure_rdp: rdpScripts,
  measure_tmux: tmuxLine,
};
writeFileSync(join(crate, "tests", "fixtures", "corpus-original.json"), JSON.stringify(out, null, 1) + "\n");
console.log(`corpus: ${corpus.length} texts, ${rdpScripts.length} rdp measurement scripts, 1 tmux measurement line`);
