#!/usr/bin/env python3
"""Converts Kingfisher's rule catalog (YAML) into the compact catalog this crate embeds. Python standard library only.

    kingfisher_catalog.py convert <kingfisher-rules crate> <catalog.json> <revision> <commit>
    kingfisher_catalog.py compare <old vendor directory> <new vendor directory> <exclusions file>
    kingfisher_catalog.py notices <vendor directory> <THIRD_PARTY_NOTICES>

Run by scripts/kingfisher-rules.sh. `convert` keeps the fields that decide what a rule detects and leaves out the rest
(validation and revocation requests, references, and the examples, which look like live credentials). `compare` prints what an
update changes. `notices` writes the vendored notices, word for word, into the file that goes into the packages. The output depends only on the input, so a second run on one release writes the same bytes.

The YAML reader covers the subset Kingfisher's generator writes (block mappings and sequences, one-line scalars, literal
blocks) and stops at anything else: a wrong guess would silently change a detection rule.
"""

import json
import re
import sys
from pathlib import Path

FORMAT = 1


class YamlError(Exception):
    pass


class Yaml:
    """A reader of the YAML subset described above."""

    KEY = re.compile(r"""('(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[A-Za-z_][A-Za-z0-9_.+-]*):(?: (.*))?$""")

    def __init__(self, text, name):
        self.lines = text.split("\n")
        self.name = name
        self.i = 0

    def fail(self, why):
        raise YamlError(f"{self.name}:{self.i + 1}: {why}; the YAML reader in kingfisher_catalog.py does not cover this")

    def peek(self):
        """(indent, content) of the next line that is neither blank nor a comment, or None at the end."""
        while self.i < len(self.lines):
            line = self.lines[self.i]
            body = line.lstrip(" ")
            if body and not body.startswith("#"):
                return len(line) - len(body), body
            self.i += 1
        return None

    def document(self):
        top = self.peek()
        value = self.node(top[0]) if top else None
        if self.peek():
            self.fail("text after the document")
        return value

    def node(self, indent):
        body = self.peek()[1]
        if body == "-" or body.startswith("- "):
            return self.sequence(indent)
        if not self.KEY.match(body):
            self.fail("neither a mapping nor a sequence")
        return self.mapping(indent)

    def sequence(self, indent):
        out = []
        while (p := self.peek()) and p[0] == indent and (p[1] == "-" or p[1].startswith("- ")):
            rest = p[1][2:]
            if not rest:
                self.fail("an empty sequence entry")
            if rest.startswith("- ") or self.KEY.match(rest):
                # A collection that starts on the dash's line: read it as a node two columns further in.
                self.lines[self.i] = " " * (indent + 2) + rest
                out.append(self.node(indent + 2))
            else:
                out.append(self.scalar(rest, indent))
        return out

    def mapping(self, indent):
        out = {}
        while (p := self.peek()) and p[0] == indent:
            m = self.KEY.match(p[1])
            if not m:
                if p[1].startswith("- "):
                    break
                self.fail("not a mapping entry")
            key = self.quoted(m[1]) if m[1][0] in "'\"" else m[1]
            if key in out:
                self.fail(f"the key {key} twice")
            if m[2] is not None:
                out[key] = self.scalar(m[2], indent)
                continue
            self.i += 1
            q = self.peek()
            if q and (q[0] > indent or (q[0] == indent and q[1].startswith("- "))):
                out[key] = self.node(q[0])
            else:
                out[key] = None
        if (p := self.peek()) and p[0] > indent:
            self.fail("unexpected indentation")
        return out

    def scalar(self, s, indent):
        if s[0] == "|":
            return self.literal(s[1:], indent)
        self.i += 1
        if s[0] in "'\"":
            return self.quoted(s)
        if s in ("[]", "{}"):
            return [] if s == "[]" else {}
        if s[0] in "[{&*!>%@`," or " #" in s or ": " in s or s != s.strip():
            self.i -= 1
            self.fail("a scalar form it does not know")
        if s in ("null", "~"):
            return None
        if s in ("true", "false"):
            return s == "true"
        if re.fullmatch(r"-?(0|[1-9][0-9]*)", s):
            return int(s)
        if re.fullmatch(r"-?[0-9]+\.[0-9]+", s):
            return float(s)
        return s

    def quoted(self, s):
        if s[0] == "'":
            if not re.fullmatch(r"'(?:[^']|'')*'", s):
                self.i -= 1
                self.fail("a quoted scalar over several lines")
            return s[1:-1].replace("''", "'")
        if not re.fullmatch(r'"(?:[^"\\]|\\.)*"', s):
            self.i -= 1
            self.fail("a quoted scalar over several lines")
        simple = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v", "\\": "\\", '"': '"', "/": "/"}

        def escape(m):
            c = m[1]
            if c[0] in "xuU":
                return chr(int(c[1:], 16))
            if c not in simple:
                self.fail(f"the escape \\{c}")
            return simple[c]

        return re.sub(r"\\(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)", escape, s[1:-1])

    def literal(self, flags, indent):
        if flags not in ("", "-", "+"):
            self.fail("a block scalar header it does not know")
        self.i += 1
        block = []
        width = None
        while self.i < len(self.lines):
            line = self.lines[self.i]
            lead = len(line) - len(line.lstrip(" "))
            if line.strip(" "):
                if lead <= indent:
                    break
                width = lead if width is None else width
                if lead < width:
                    self.fail("a block scalar with a line before its indentation")
            block.append(line)
            self.i += 1
        if self.i == len(self.lines) and block and block[-1] == "":
            block.pop()  # what follows the last newline of the file is not a line
        text = "".join(line[width or 0:] + "\n" for line in block)
        if flags == "+":
            return text
        text = text.rstrip("\n")
        return text if flags == "-" or not text else text + "\n"


# The filter of a rule is Kingfisher's syntax tree of an expression, one mapping per node. It is stored as nested arrays
# `[operation, operands…]`; numbers, strings, booleans and null stand for themselves. `src/catalog/filter.rs` reads it.
def expression(n):
    kind = n["kind"]
    sub = expression
    if kind == "nil":
        return None
    if kind in ("string", "bool", "integer"):
        return n["value"]
    if kind == "float":
        return float(n["value"])
    if kind == "identifier":
        return ["var", n["value"]]
    if kind == "pointer":
        return ["var", n["name"]]
    if kind == "unary":
        return ["op1", n["operator"], sub(n["node"])]
    if kind == "binary":
        return ["op2", n["operator"], sub(n["left"]), sub(n["right"])]
    if kind == "chain" or kind == "predicate":
        return sub(n["node"])
    if kind == "member":
        if n.get("method"):
            raise YamlError("a method that is not called")
        return ["get", sub(n["node"]), sub(n["property"])]
    if kind == "slice":
        return ["slice", sub(n["node"]), sub(n["from"]), sub(n["to"])]
    if kind == "call":
        callee, arguments = n["callee"], [sub(a) for a in n.get("arguments") or []]
        if callee["kind"] == "identifier":
            return ["call", callee["value"], *arguments]
        if callee["kind"] == "member" and callee.get("method") and callee["property"]["kind"] == "string":
            return ["call", callee["property"]["value"], sub(callee["node"]), *arguments]
        raise YamlError("a call of something that is not a name")
    if kind == "builtin":
        return ["call", n["name"], *(sub(a) for a in n.get("arguments") or [])]
    if kind == "conditional":
        return ["if", sub(n["cond"]), sub(n["exp1"]), sub(n["exp2"])]
    if kind == "variable_declarator":
        return ["let", n["name"], sub(n["value"]), sub(n["expr"])]
    if kind == "array":
        return ["list", *(sub(a) for a in n.get("nodes") or [])]
    raise YamlError(f"the filter node {kind} is not known: add it here and in src/catalog/filter.rs")


SOURCES = {
    "betterleaks": ("Betterleaks", "betterleaks"),
    "veles": ("Veles (OSV-SCALIBR)", "veles"),
    "kingfisher": ("Kingfisher", "kingfisher"),
}

# Every field of a rule: kept, or known to be irrelevant to detection. An unknown one stops the conversion.
KEPT = ("id", "name", "pattern", "keywords", "confidence", "min_entropy", "betterleaks_secret_group", "visible", "depends_on_rule",
        "pattern_requirements", "betterleaks_filter", "path", "specificity", "validation")
DROPPED = ("references", "examples", "negative_examples", "revocation", "tags", "tls_mode")
REQUIREMENTS = ("min_digits", "min_uppercase", "min_lowercase", "min_special_chars", "special_chars", "ignore_if_contains", "checksum")
CASK = "{% if MATCH.size == 32 %}true{% else %}{{ MATCH | microsoft_cask_checksum_valid }}{% endif %}"


def convert_rule(r, source, filters):
    unknown = [k for k in r if k not in KEPT and k not in DROPPED]
    if unknown:
        raise YamlError(f"rule {r.get('id')}: unknown fields {unknown}: decide in kingfisher_catalog.py whether they affect detection")
    out = {"id": r["id"], "source": source, "name": r["name"], "pattern": r["pattern"]}
    if r.get("keywords"):
        out["keywords"] = r["keywords"]
    if r.get("confidence", "medium") != "medium":
        out["confidence"] = r["confidence"]
    if r.get("min_entropy"):
        out["min_entropy"] = float(r["min_entropy"])
    if r.get("betterleaks_secret_group"):
        out["group"] = r["betterleaks_secret_group"]
    if r.get("visible") is False:
        out["helper"] = True
    if r.get("depends_on_rule"):
        out["needs"] = [
            {"rule": d["rule_id"], "within": d.get("within") or "0"}
            for d in r["depends_on_rule"]
            # An optional companion never decides whether a finding counts. Without `within` it is one that only the
            # validation uses.
            if not d.get("optional") and d.get("within") is not None
        ]
        if not out["needs"]:
            del out["needs"]
    req = r.get("pattern_requirements")
    if req:
        if any(k not in REQUIREMENTS for k in req):
            raise YamlError(f"rule {r['id']}: unknown pattern requirement")
        req = dict(req)
        if "checksum" in req:
            if req["checksum"] != {"actual": {"template": "true"}, "expected": CASK}:
                raise YamlError(f"rule {r['id']}: a checksum other than the Azure one: add it to src/catalog/checksum.rs")
            req["checksum"] = "azure"
        out["requirements"] = req
    if r.get("betterleaks_filter"):
        key = json.dumps(expression(r["betterleaks_filter"]), ensure_ascii=False)
        out["filter"] = filters.setdefault(key, len(filters))
    if r.get("path"):
        out["path"] = r["path"]
    if r.get("specificity"):
        out["specificity"] = r["specificity"]
    # Only whether a validation exists: Kingfisher keeps the rule that has one when two sources report one span.
    if r.get("validation"):
        out["validated"] = True
    return out


# Some filters list well-known example tokens. Repository scanners take them for leaks, so the second character of such a
# token is written as a JSON escape; a JSON reader gets the same string.
TOKEN_START = re.compile(r"(?<![A-Za-z0-9])(?:AIza(?=[A-Za-z])|A[KS]IA(?=[A-Z0-9])|gh[pousr]_(?=[A-Za-z0-9])|glpat-(?=[A-Za-z0-9])|xox[a-z]-(?=[0-9A-Za-z])|[sr]k_(?:live|test)_(?=[A-Za-z0-9])|eyJ(?=[A-Za-z0-9]))")


def dump(value):
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return TOKEN_START.sub(lambda m: f"{m[0][0]}\\u{ord(m[0][1]):04x}{m[0][2:]}", text)


def convert(crate, target, revision, commit):
    generated = crate / "generated"
    provenance = json.loads((generated / "provenance.json").read_text(encoding="utf-8"))
    filters, rules, seen = {}, [], set()
    files = sorted((generated / "rules").glob("*.yml"))
    if sorted(f.stem for f in files) != sorted(SOURCES):
        raise YamlError(f"the rule files are {[f.name for f in files]}: a source was added or removed, see SOURCES")
    for f in files:
        document = Yaml(f.read_text(encoding="utf-8"), f.name).document()
        # betterleaks_prefilter skips files by their path; a text has none.
        if extra := set(document) - {"rules", "betterleaks_prefilter"}:
            raise YamlError(f"{f.name}: unknown sections {sorted(extra)}")
        for r in document["rules"]:
            if r["id"] in seen:
                raise YamlError(f"rule {r['id']} twice")
            seen.add(r["id"])
            if not r["id"].startswith(f.stem + "."):
                raise YamlError(f"rule {r['id']} in {f.name}")
            origin = provenance["rules"].get(r["id"])
            if origin is None or Path(origin["generated_file"]).stem != f.stem:
                raise YamlError(f"rule {r['id']} has no matching entry in provenance.json")
            rules.append(convert_rule(r, f.stem, filters))
    sources = {}
    for key, (name, section) in SOURCES.items():
        p = provenance[section]
        sources[key] = {"name": name, "license": p["license"], "repository": p.get("repository", "https://github.com/mongodb/kingfisher"),
                        "revision": p.get("revision", commit)}
    head = {
        "format": FORMAT,
        "about": "Converted by PartnerIT (scripts/kingfisher-rules.sh) from the rule catalog of Kingfisher: the fields that decide "
                 "what a rule detects, in another notation; modified, not the original files. The source of each rule is in its "
                 "field source. Licences and attributions: NOTICES.txt, provenance.json, LICENSE; origin: SOURCE.",
        "kingfisher": {"revision": revision, "commit": commit},
        "sources": sources,
    }
    with open(target, "w", encoding="utf-8", newline="\n") as out:
        out.write("{\n")
        for k, v in head.items():
            out.write(f"{json.dumps(k)}:{dump(v)},\n")
        out.write('"filters":[\n' + ",\n".join(dump(json.loads(f)) for f in filters) + "\n],\n")
        out.write('"rules":[\n' + ",\n".join(dump(r) for r in rules) + "\n]\n}\n")
    # What a reader gets must be exactly what was converted: a character lost in a pattern makes a rule silently blind.
    with open(target, encoding="utf-8") as written:
        if json.load(written) != {**head, "filters": [json.loads(f) for f in filters], "rules": rules}:
            raise YamlError(f"{target} does not read back as it was converted")


def load_rules(root):
    p = root / "catalog.json"
    if not p.is_file():
        return {}
    c = json.loads(p.read_text(encoding="utf-8"))
    # The filter itself rather than its number, which shifts when another filter comes or goes.
    return {r["id"]: {**r, "filter": c["filters"][r["filter"]] if "filter" in r else None} for r in c["rules"]}


def notices(root):
    p = root / "NOTICES.txt"
    return set(re.findall(r"^===== (.+?) =====$", p.read_text(encoding="utf-8"), re.M)) if p.is_file() else set()


def licences(root):
    p = root / "provenance.json"
    if not p.is_file():
        return set()
    p = json.loads(p.read_text(encoding="utf-8"))
    parts = {k: v for k, v in p.items() if isinstance(v, dict) and isinstance(v.get("license"), str)}
    # A rule names its licence only when it differs in origin from the rest of its file; those are shown by provider.
    own = {(r["provider"], r["license"]) for r in p["rules"].values() if "license" in r}
    return {f"{k}: {v['license']}" for k, v in parts.items()} | {f"rules of {a}: {b}" for a, b in own}


def exclusions(path):
    lines = (line for line in path.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#"))
    return [line.split("\t")[0] for line in lines]


def listing(sign, names):
    for n in sorted(names):
        print(f"    {sign} {n}")


def compare(old, new, excluded):
    o, n = load_rules(old), load_rules(new)
    added, removed = set(n) - set(o), set(o) - set(n)
    changed = {k for k in set(o) & set(n) if o[k] != n[k]}
    print(f"  rules: {len(o)} before, {len(n)} after (+{len(added)} -{len(removed)} ~{len(changed)})")
    if o:
        listing("+", added)
        listing("-", removed)
        for k in sorted(changed):
            fields = sorted(f for f in set(o[k]) | set(n[k]) if o[k].get(f) != n[k].get(f))
            print(f"    ~ {k} ({', '.join(fields)})")
    for title, a, b in (("notices", notices(old), notices(new)), ("licences", licences(old), licences(new))):
        print(f"  {title}:")
        for x in sorted(b):
            print(f"    {'NEW ' if x not in a else ''}{x}")
        for x in sorted(a - b):
            print(f"    GONE {x}")
    ids = exclusions(excluded)
    stale = [x for x in ids if x not in n]
    print(f"  exclusions: {len(ids)}, without a rule: {len(stale)}")
    listing("?", stale)


# The part of THIRD_PARTY_NOTICES below this line is written here; the part above is written by hand.
NOTICES_START = "======== The notices of Kingfisher, word for word (written by scripts/kingfisher-rules.sh) ========"
NOTICES_FILES = ("NOTICE", "LICENSE", "NOTICES.txt")


def write_notices(vendor, target):
    text = target.read_text(encoding="utf-8")
    if text.count(NOTICES_START) != 1:
        raise YamlError(f"{target} has no line {NOTICES_START!r}")
    parts = [text[: text.index(NOTICES_START)] + NOTICES_START + "\n"]
    for name in NOTICES_FILES:
        parts.append(f"\n-------- {name} --------\n\n{(vendor / name).read_text(encoding='utf-8')}")
    target.write_text("".join(parts), encoding="utf-8", newline="\n")


def main(argv):
    try:
        if len(argv) == 5 and argv[0] == "convert":
            convert(Path(argv[1]), Path(argv[2]), argv[3], argv[4])
        elif len(argv) == 4 and argv[0] == "compare":
            compare(Path(argv[1]), Path(argv[2]), Path(argv[3]))
        elif len(argv) == 3 and argv[0] == "notices":
            write_notices(Path(argv[1]), Path(argv[2]))
        else:
            sys.exit(__doc__)
    except YamlError as e:
        sys.exit(f"kingfisher_catalog.py: {e}")


if __name__ == "__main__":
    main(sys.argv[1:])
