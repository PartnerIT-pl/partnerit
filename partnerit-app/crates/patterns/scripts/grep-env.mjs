// Shared helpers for the fixture scripts: find GNU grep and pin the locale.
//
// The drivers run `grep` from PATH in the user's locale. The fixtures are produced with GNU grep
// in `C.UTF-8`: a UTF-8 locale gives the multibyte semantics the drivers have on a normal
// workstation (`pl_PL.UTF-8` and `C.UTF-8` gave identical answers on every probe), and `C.UTF-8`
// exists on every current glibc system, so the fixtures do not depend on who regenerates them.

import { spawnSync } from "node:child_process";

export const LOCALE = "C.UTF-8";

/** Absolute path of GNU grep, or throws with the reason. */
export function gnuGrep() {
  const found = spawnSync("bash", ["-c", "type -P grep"], { encoding: "utf8" });
  const path = found.stdout.trim();
  if (found.status !== 0 || path === "") {
    throw new Error("grep not found in PATH");
  }
  const version = spawnSync(path, ["--version"], { encoding: "utf8" });
  const first = (version.stdout ?? "").split("\n")[0];
  if (!/GNU grep/.test(first)) {
    throw new Error(`${path} is not GNU grep (${first})`);
  }
  const probe = spawnSync(path, ["-Eqi", "^usuń$"], { input: "USUŃ\n", encoding: "utf8", env: grepEnv() });
  if (probe.status !== 0) {
    throw new Error(`locale ${LOCALE} is not available (GNU grep cannot fold non-ASCII case)`);
  }
  return { path, version: first };
}

export function grepEnv() {
  const env = { ...process.env, LC_ALL: LOCALE, LANG: LOCALE };
  delete env.GREP_OPTIONS;
  delete env.GREP_COLOR;
  delete env.GREP_COLORS;
  return env;
}

/** glibc version string, for the headers of generated files. */
export function glibcVersion() {
  const r = spawnSync("ldd", ["--version"], { encoding: "utf8" });
  return (r.stdout ?? "").split("\n")[0].trim() || "unknown";
}
