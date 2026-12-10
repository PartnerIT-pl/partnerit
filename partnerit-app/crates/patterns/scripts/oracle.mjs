// Answers of real GNU grep for every expression of a pattern file over the corpus texts.
//
// Each text is split into the lines grep would see in `printf '%s' "$text" | grep` (none for an
// empty text; a final newline ends the last line), all lines go into one file, and each
// expression is run once with the driver's flags (`-E` or `-Ei`, see `caseOf`). A text matches an
// expression when one of its lines does. Output (JSON on stdout or into --out):
//   { patterns_commit, grep, locale, expressions: [[set, expression], ...],
//     rows: [{ text, bits, sets }] }
// bits: one character per expression, in the pattern file's order;
// sets: seven characters, the guards' answers computed from those bits the way the drivers combine
//       them: tmux secret, tmux destructive, login shell, rdp secret, rdp destructive
//       (allow list, then removal, then expressions), destructive label, dangerous keys.
//
// --cross-check <harness_dir>: also feeds the texts to the harness's own zgodnosc-wzorcow.sh
// (one `printf | grep` per text and expression, as the drivers do) and reports every text where
// its six answers differ from ours. That script checks the tmux secret set case-sensitively
// (`any q`), while tmux.sh's guard() uses `grep -Eqi`; the first answer is therefore compared
// only on texts without letters whose case would matter.
//
// Usage: node scripts/oracle.mjs --patterns <tsv> --corpus <json>... [--out <file>] [--cross-check <harness>]

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gnuGrep, grepEnv, LOCALE } from "./grep-env.mjs";

export const SET_BITS = ["tmux_secret", "tmux_destructive", "login_shell", "rdp_secret", "rdp_destructive", "label", "keys"];

export function caseOf(set) {
  return set === "tmux.destructive" || set === "tmux.login_shell" ? "-E" : "-Ei";
}

export function parsePatterns(tsv) {
  const commit = (/^# harness-commit: (\S+)/m.exec(tsv) ?? [])[1] ?? "unknown";
  const expressions = tsv
    .split("\n")
    .filter((l) => l !== "" && !l.startsWith("#"))
    .map((l) => {
      const tab = l.indexOf("\t");
      return [l.slice(0, tab), l.slice(tab + 1)];
    });
  return { commit, expressions };
}

/** Every text of a corpus file: original (corpus + measurement scripts) or extended (groups). */
export function corpusTexts(json) {
  if (json.corpus) {
    return [...json.corpus, ...json.measure_rdp, json.measure_tmux];
  }
  return Object.values(json.groups).flat();
}

export function grepLines(text) {
  if (text === "") {
    return [];
  }
  const body = text.endsWith("\n") ? text.slice(0, -1) : text;
  return body.split("\n");
}

export function oracle(expressions, texts) {
  const grep = gnuGrep();
  const work = mkdtempSync(join(tmpdir(), "partnerit-oracle-"));
  const owner = [];
  const lines = [];
  texts.forEach((t, i) => {
    for (const l of grepLines(t)) {
      lines.push(l);
      owner.push(i);
    }
  });
  const file = join(work, "lines.txt");
  writeFileSync(file, lines.map((l) => l + "\n").join(""));
  const bits = texts.map(() => []);
  for (const [set, expr] of expressions) {
    const r = spawnSync(grep.path, [caseOf(set), "-a", "-n", "--", expr, file], { encoding: "utf8", env: grepEnv(), maxBuffer: 1 << 28 });
    if (r.status !== 0 && r.status !== 1) {
      throw new Error(`grep failed for ${set} /${expr}/: ${r.stderr}`);
    }
    const hit = new Set();
    for (const out of r.stdout.split("\n")) {
      if (out !== "") {
        hit.add(owner[Number(out.slice(0, out.indexOf(":"))) - 1]);
      }
    }
    texts.forEach((_, i) => bits[i].push(hit.has(i) ? "1" : "0"));
  }
  rmSync(work, { recursive: true, force: true });
  const index = (set) => expressions.map(([s], k) => (s === set ? k : -1)).filter((k) => k >= 0);
  const rows = texts.map((text, i) => {
    const b = bits[i];
    const any = (set) => index(set).some((k) => b[k] === "1");
    const remove = any("rdp.remove_pipe") || (any("rdp.remove_cmd") && any("rdp.remove_flag") && any("rdp.remove_target"));
    const rdpDestructive = !any("rdp.allow") && (remove || any("rdp.destructive"));
    const sets = [any("tmux.secret"), any("tmux.destructive"), any("tmux.login_shell"), any("rdp.secret"), rdpDestructive, any("rdp.label"), any("rdp.keys")];
    return { text, bits: b.join(""), sets: sets.map((x) => (x ? "1" : "0")).join("") };
  });
  return { grep: grep.version, rows };
}

function crossCheck(harness, rows) {
  const script = join(harness, "mods", "claude", "blast-radius", "tests", "zgodnosc-wzorcow.sh");
  const tmux = join(harness, "skills", "tmux", "tmux.sh");
  const rdp = join(harness, "skills", "win-rdp", "rdp.sh");
  // `read -d ''` cannot carry a NUL; the corpus has none.
  const r = spawnSync("bash", [script, tmux, rdp], { input: rows.map((x) => x.text).join("\0") + "\0", encoding: "utf8", env: grepEnv(), maxBuffer: 1 << 26 });
  if (r.status !== 0) {
    throw new Error(`zgodnosc-wzorcow.sh failed: ${r.stderr}`);
  }
  const theirs = r.stdout.split("\n").filter((l) => l !== "");
  if (theirs.length !== rows.length) {
    throw new Error(`zgodnosc-wzorcow.sh gave ${theirs.length} rows for ${rows.length} texts`);
  }
  const diffs = [];
  rows.forEach((row, i) => {
    const ours = row.sets.slice(0, 6);
    const caseFree = row.text.toLowerCase() === row.text.toUpperCase();
    for (let k = 0; k < 6; k += 1) {
      if (k === 0 && !caseFree) {
        continue;
      }
      if (ours[k] !== theirs[i][k]) {
        diffs.push(`${JSON.stringify(row.text)}: ${SET_BITS[k]} oracle ${ours[k]}, zgodnosc-wzorcow.sh ${theirs[i][k]}`);
      }
    }
  });
  return { diffs, theirs };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  let patterns = null;
  let out = null;
  let harness = null;
  const corpora = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--patterns") {
      patterns = args[++i];
    } else if (args[i] === "--out") {
      out = args[++i];
    } else if (args[i] === "--cross-check") {
      harness = args[++i];
    } else if (args[i] === "--corpus") {
      while (i + 1 < args.length && !args[i + 1].startsWith("--")) {
        corpora.push(args[++i]);
      }
    } else {
      throw new Error(`unknown argument ${args[i]}`);
    }
  }
  const { commit, expressions } = parsePatterns(readFileSync(patterns, "utf8"));
  const texts = corpora.flatMap((f) => corpusTexts(JSON.parse(readFileSync(f, "utf8"))));
  const result = oracle(expressions, texts);
  const doc = { patterns_commit: commit, grep: result.grep, locale: LOCALE, set_bits: SET_BITS, expressions, rows: result.rows };
  const text = "{\n" + Object.entries(doc).map(([k, v]) => (k === "rows" || k === "expressions" ? ` ${JSON.stringify(k)}: [\n${v.map((x) => `  ${JSON.stringify(x)}`).join(",\n")}\n ]` : ` ${JSON.stringify(k)}: ${JSON.stringify(v)}`)).join(",\n") + "\n}\n";
  if (out) {
    writeFileSync(out, text);
  } else {
    process.stdout.write(text);
  }
  if (harness) {
    const { diffs } = crossCheck(harness, result.rows);
    if (diffs.length > 0) {
      console.error(`cross-check: ${diffs.length} differences from zgodnosc-wzorcow.sh:\n${diffs.join("\n")}`);
      process.exit(1);
    }
    console.error(`cross-check: ${texts.length} texts agree with zgodnosc-wzorcow.sh`);
  }
  console.error(`oracle: ${texts.length} texts x ${expressions.length} expressions`);
}
