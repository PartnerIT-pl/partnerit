#!/usr/bin/env python3
"""Turns the raw outputs of a real az run (azure_tee.sh) into the fixtures of tests/fixtures/azure.

usage: azure_sanitise.py RAW_DIR FIXTURE_DIR SUBSCRIPTION_ID

Every GUID, address of a cluster and e-mail address is replaced with an obviously fake value; the shape of the JSON and the key
names stay as they were. The run fails (and writes nothing) when anything of the real account is left.
"""
import re, sys, pathlib, json

raw, fixtures, sub = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3].lower()
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
FAKE_SUB, FAKE_TENANT = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
tenant = None
shown = raw / "account-show.out"
if shown.exists():
    tenant = json.loads(shown.read_text()).get("tenant", "").lower() or None
seen = {sub: FAKE_SUB}
if tenant:
    seen[tenant] = FAKE_TENANT

def guid(m):
    g = m.group(0).lower()
    if g.startswith("00000000-0000-4000-8000-"):
        return g
    if g not in seen:
        seen[g] = "00000000-0000-4000-8000-%012x" % (0x100 + len(seen))
    return seen[g]

def clean(text):
    text = GUID.sub(guid, text)
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", "user@example.test", text)
    text = re.sub(r"[A-Za-z0-9.-]+\.azmk8s\.io", "partnerit-test-aks-dns.example.test", text)
    return text

names = {"account-show.out": "account-show.json", "group-count.out": "group-count.json", "group-list.out": "group-list.json",
         "aks-list.out": "aks-list.json", "resource-list.out": "resource-list.json", "not-found.err": "not-found.txt"}
done = {}
for src, dst in names.items():
    p = raw / src
    if p.exists():
        done[dst] = clean(p.read_text())
for dst, text in done.items():
    left = [g for g in GUID.findall(text) if not g.startswith("00000000-0000-4000-8000-")]
    if left or sub in text.lower() or (tenant and tenant in text.lower()) or any("@" in w and not w.endswith("@example.test") and "user@example.test" not in w for w in text.split()):
        sys.exit(f"{dst}: something of the real account is left; nothing was written")
    if dst.endswith(".json"):
        json.loads(text)
fixtures.mkdir(parents=True, exist_ok=True)
for dst, text in done.items():
    (fixtures / dst).write_text(text)
(fixtures / "PROVISIONAL").unlink(missing_ok=True)
print("fixtures written:", ", ".join(sorted(done)))
