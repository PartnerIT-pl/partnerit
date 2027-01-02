#!/usr/bin/env python3
"""Writes the first inputs of every fuzz target: seeds.py <directory>, one subdirectory for each target.

Made at build time and not kept as files: the texts come from the corpora of the crates' own tests, whose secrets are written
there as macros (`{{FILL:20}}`) so that no file of the repository looks like a leak. Every value is fake.
"""
import base64
import itertools
import json
import pathlib
import re
import struct
import sys
import zlib

CRATES = pathlib.Path(__file__).resolve().parent.parent / "crates"
OUT = pathlib.Path(sys.argv[1])


def write(target, seeds):
    directory = OUT / target
    directory.mkdir(parents=True, exist_ok=True)
    for i, seed in enumerate(seeds):
        (directory / f"seed-{i:04}").write_bytes(seed if isinstance(seed, bytes) else seed.encode())


# ---- secrets: the macros of crates/secrets/tests/common/mod.rs -------------------------------------------------------

def cycle(pattern, n):
    return "".join(itertools.islice(itertools.cycle(pattern), n))


PREFIX_ENDS = {"ghp": "_", "ghs": "_", "github_pat": "_", "sk_live": "_", "whsec": "_", "npm": "_",
               "glpat": "-", "glrt": "-", "xoxb": "-", "sk-ant": "-", "sk-proj": "-"}


def macro(m):
    name, _, value = m.group(1).partition(":")
    dashes = "-" * 5
    if name in ("PEM-BEGIN", "PEM-END"):
        return f"{dashes}{name[4:]} {value}{dashes}"
    if name == "B64":
        return base64.b64encode(value.encode()).decode()
    if name == "FILL":
        return cycle("FaKe0ExAmPlE1q7W9z2X", int(value))
    if name == "HEX":
        return cycle("f4ce0e1a9b3d7c25", int(value))
    if name == "JWT":
        parts = ('{"alg":"HS256"}', '{"sub":"fake-example"}', "fake-signature-fake-signature")
        return ".".join(base64.urlsafe_b64encode(p.encode()).decode().rstrip("=") for p in parts)
    if name == "slack-example":
        return f"T{'0' * 8}/B{'0' * 8}/{'X' * 24}"
    # The prefix of a vendor's tokens: the macro's name and the separator behind it.
    return name + PREFIX_ENDS.get(name, "")


def entries(name):
    text = (CRATES / "secrets/tests/fixtures" / name).read_text()
    for entry in re.split(r"^=== .*\n", text, flags=re.M)[1:]:
        yield re.sub(r"\{\{([^ }][^}]*)\}\}", macro, entry).replace("⟦", "").replace("⟧", "")


texts = [*entries("positives.txt"), *entries("negatives.txt")]
write("secret_redaction", [struct.pack("<H", i * 257 % 65536) + t.encode() for i, t in enumerate(texts)])


# ---- commands ---------------------------------------------------------------------------------------------------------

def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if k not in ("note", "about", "reason", "deny"):
                # The cloud corpus has its command lines as keys.
                yield from [k] if " " in k else []
                yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)


commands = []
for name in ("patterns/tests/fixtures/corpus-original.json", "patterns/tests/fixtures/corpus-extended.json",
             "classify/tests/fixtures/diff-corpus.json", "classify/tests/fixtures/cloud-corpus.json", "classify/tests/fixtures/browser-corpus.json"):
    commands += strings(json.loads((CRATES / name).read_text()))
for line in (CRATES / "classify/tests/fixtures/ordinary-commands.tsv").read_text().splitlines():
    commands.append(line.split("\t")[-1])
commands = [c for c in dict.fromkeys(commands) if c]
write("command_guard", commands)
patterns = [r"(^|[;&|[:space:]])rm[[:space:]]+-", r"\bmkfs\b", r"[^a-z]x{2,3}$", r"(a|b+)?c", r"\<ab\>", r"[[:alnum:]_]+="]
write("guard_patterns", [b"\0" + c.encode() for c in commands] + [bytes([len(p)]) + (p + "rm -rf /x\nab c\n").encode() for p in patterns])


# ---- terminals --------------------------------------------------------------------------------------------------------

screens = [
    "user@host:~$ make\n\tall:\r\nname\tvalue\r\n" + "x" * 300 + "\r\n$ ",
    "\x1b[?1049h\x1b[2J\x1b[H\x1b[7mtop\x1b[0m\x1b[5;1H 1 root\x1b[24;1H:\x1b[?1049l$ ",
    "\x1b[?47h\x1b[3;10r\x1b[?6h\x1b[Hpage\x1b[?6l\x1b[r\x1b[?47l",
    "\x1b[?1h\x1b=\x1b[H\x1b[2J\x1b[5;1HPAGE\x1b[?1l\x1b>",
    "\x1b(0lqqk\r\nx  x\r\nmqqj\x1b(B\r\n\x0e\x1b)0qq\x0f",
    "\x1b]0;title\x07\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\",
    "a\tb\r\x1b[3Cc\x1b[K\x1b[2@\x1b[2P\x1b[L\x1b[M\x1b[S\x1b[T",
    "zażółć 日本語 e\u0301 \U0010FFF1\U0010FFF9\U0010FFF0 👩‍💻",
    "Password: ", "Continue? [y/N] ", "one\n" * 80, "\x1b7\x1b[10;10Hx\x1b8\x1bc\x1b[?2004h",
]
write("terminal_screen", [struct.pack("<HBBBB", i * 7, 79, 23, 39, 9) + s.encode() for i, s in enumerate(screens)])


def run(n):
    """A long run of one letter, as osc_bound reads it."""
    return bytes([0xFF, n])


write("osc_bound", [
    b"\x40\x01" + b"a\x1b]0;" + run(200) + b"\x07b",
    b"\x41\x01" + b"a\x1b]0;" + run(255) + run(20) + b"\x1b\\b",
    b"\x42\x01" + b"\x1b]52;c;" + run(130) + b"\x18c\x1b[31md",
    b"\x43\x01" + b"\x1b\r]2;" + run(129) + b"\x1b]2;x\x07" + run(2),
    b"\x44\x01" + b"\x1b\x7f]8;;" + run(140) + b"\x1a\x1b[2J" + b"e",
])
settings = struct.pack("<HHHHHB", 3, 80, 24, 255, 50, 4) + b"ls\r\xff"
write("telnet", [settings + s for s in (
    b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18\xff\xfd\x1f\xff\xfa\x18\x01\xff\xf0login: ",
    b"\xff\xfd\x00\xff\xfb\x00a\r\0b\xff\xffc\xff\xfe\x00\xff\xfc\x00",
    b"\xff\xfa\x1f" + b"z" * 600 + b"\xff\xff\xff\xfd\x1f\xff\xf9",
    b"Router>\r\n", b"\xff\xfb\x22" * 12,
)])


# ---- pictures ---------------------------------------------------------------------------------------------------------

def paint(x, y, w, h, a, b, step, quality):
    return bytes([3, x, y, w, h, a, b, step, 0, quality])


colours = bytes(range(0, 240, 5))
update = [paint(0, 0, 128, 128, 1, 2, 3, 0), paint(8, 40, 100, 9, 3, 4, 7, 2), bytes([2, 24, 0, 0, 0]), paint(32, 32, 64, 64, 5, 5, 0, 3),
          bytes([0, 0, 1]), bytes([1, 64, 99, 0, 0]), paint(0, 0, 255, 255, 1, 9, 1, 1)]
write("picture_encoder", [bytes([w, h, many]) + colours + b"".join(update) for w, h in ((127, 127), (200, 90), (0, 0), (31, 255)) for many in (0, 1)])


# ---- VNC --------------------------------------------------------------------------------------------------------------

def rect(x, y, w, h, encoding, body=b""):
    return struct.pack(">HHHHi", x, y, w, h, encoding) + body


def update_of(*rects):
    return b"\0\0" + struct.pack(">H", len(rects)) + b"".join(rects)


def sized(data):
    return struct.pack(">I", len(data)) + data


def deflate(data):
    z = zlib.compressobj()
    return z.compress(data) + z.flush(zlib.Z_SYNC_FLUSH)


pixels = bytes(range(64)) * 4  # 8 x 8 pixels of 4 bytes
messages = [
    update_of(rect(0, 0, 8, 8, 0, pixels)),
    update_of(rect(0, 0, 8, 8, 0, pixels), rect(8, 8, 8, 8, 1, b"\0\0\0\0")),
    update_of(rect(0, 0, 8, 8, 16, sized(deflate(b"\x01\x11\x22\x33")))),
    update_of(rect(0, 0, 8, 8, 16, sized(deflate(b"\x02\x11\x22\x33\x44\x55\x66" + b"\xaa" * 8)))),
    update_of(rect(0, 0, 8, 8, 16, sized(deflate(b"\x80\x11\x22\x33\x3f")))),
    update_of(rect(0, 0, 8, 8, 7, b"\x80\x11\x22\x33")),
    update_of(rect(0, 0, 2, 2, 7, b"\x00" + bytes(12))),
    update_of(rect(0, 0, 8, 8, 7, b"\x40\x01\x01\x11\x22\x33\x44\x55\x66" + b"\xaa" * 8)),
    update_of(rect(1, 1, 4, 4, -239, bytes(64) + b"\xf0" * 4)),
    update_of(rect(0, 0, 40, 30, -223)),
    update_of(rect(0, 0, 40, 30, -308, b"\x01\0\0\0" + struct.pack(">IHHHHI", 1, 0, 0, 40, 30, 0))),
    b"\x02",
    b"\x03\0\0\0" + sized(b"copied text"),
]
made = [bytes([0, 1, 63, 47]) + m for m in messages] + [bytes([0, 9, 63, 47]) + b"".join(messages[:10])]
init = struct.pack(">HH", 32, 32) + bytes([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]) + sized(b"fuzz")
raw = [
    b"RFB 003.008\n" + b"\x02\x01\x02" + b"\0\0\0\0" + init + messages[0],
    b"RFB 003.008\n" + b"\x01\x02" + bytes(range(16)) + b"\0\0\0\0" + init + messages[0],
    b"RFB 003.008\n" + b"\x01\x02" + bytes(range(16)) + b"\0\0\0\x01" + sized(b"too many attempts"),
    b"RFB 003.003\n" + b"\0\0\0\x01" + init,
    b"RFB 003.007\n" + b"\0" + sized(b"no"),
    b"RFB 003.889\n" + b"\x01\x1e" + b"\0\x02\0\x10" + b"\x7f" * 16 + b"\x05" * 16 + b"\0\0\0\0" + init,
]
write("vnc_session", made + [b"\x01\x04" + r for r in raw])
