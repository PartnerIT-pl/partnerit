#!/usr/bin/env python3
"""Test pages of the web interface (work packages 8.1 and 8.6), ported from spike 8.0's `spikes/web/pages/server.py`.

Served over plain HTTP (8701) and HTTPS (8702) with a self-signed certificate made when the image is built. Every
password, code and key here is visibly fake.

A second origin needs no second port: `http://localhost:<port>` is another origin (and another site, so the browser
gives its frames a process of their own) than `http://127.0.0.1:<port>`. Pages build those addresses from the request's
`Host` header, so the container works on whatever host port it is published on.

Cookie round-trip (job-h4x9), an SSO-style login in three redirects on this server:
  GET  /sso/start?round=<n>   sets the first-party cookie `pit_app<n>` and redirects to the sign-in stand-in (round 1
                              when not given; each round has cookies of its own, its result page links the next round
                              in a new tab)
  GET  /sso/idp               the sign-in stand-in: sets `pit_idp<n>`, but, like the login page of a real single sign-on
                              service (measured 2026-12-15), not for a user agent that names a headless browser
  GET  /sso/check             reads both cookies from the request and redirects to the result
  GET  /sso/done              the result page: what the server saw, `navigator.cookieEnabled` and a cookie set and
                              read back by the page's script, whether `navigator.userAgent` names a headless browser
                              and how many client-hint brands the page sees, in its heading ("Cookie check: …")

Control (for tests):
  GET  /control/cert          the current HTTPS certificate's SHA-256 fingerprint, {"sha256": "AA:BB:..."}
  POST /control/rotate-cert   serve the other certificate from now on (a changed certificate for the same origin)
"""
import base64
import http.server
import json
import os
import socket
import socketserver
import ssl
import subprocess
import threading
import urllib.parse

FAKE_USER = "admin"
FAKE_PASSWORD = "FAKE-password-123"  # visibly fake
CERT_DIR = os.environ.get("CERT_DIR", "/srv/cert")

STYLE = """<style>
body{font:15px/1.45 system-ui,sans-serif;margin:24px;max-width:960px}
table{border-collapse:collapse}td,th{border:1px solid #999;padding:4px 8px}
button,input,select{font:inherit;margin:2px}
small{color:#555} .box{border:1px dashed #888;padding:8px;margin:8px 0}
#log{white-space:pre-wrap;font:12px monospace;border:1px solid #ccc;padding:4px;min-height:3em}
nav a{margin-right:10px}
</style>"""

NAV = """<nav><a href="/">index</a><a href="/login">login</a><a href="/table">table</a><a href="/widgets">widgets</a>
<a href="/frames">frames</a><a href="/long">long</a><a href="/admin">admin</a><a href="/events">events</a>
<a href="/basic">basic auth</a></nav><hr>"""


def page(title, body, extra_head=""):
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>{STYLE}{extra_head}</head>
<body>{NAV}<h1>{title}</h1>{body}</body></html>"""


LOGIN = page("Login", """
<form method="post" action="/login" id="f">
 <label>User <input name="user" id="user" autocomplete="username"></label><br>
 <label>Password <input type="password" name="password" id="password" autocomplete="current-password"></label><br>
 <label>One-time code <input name="otp" id="otp" autocomplete="one-time-code" inputmode="numeric"></label><br>
 <label>Comment <textarea name="comment" id="comment"></textarea></label><br>
 <button type="submit" id="submit">Sign in</button>
</form>
<p><small>Fake account: admin, the password of FAKE_PASSWORD in tests/web/server.py, any code.</small></p>""")

TABLE_ROWS = "".join(
    f"<tr><td>{i}</td><td>vm-{i:03d}</td><td>running</td><td><button class=del data-id={i}>Delete</button></td></tr>"
    for i in range(1, 11))
TABLE = page("Virtual machines", f"""
<table id="t"><tr><th>#</th><th>Name</th><th>State</th><th>Action</th></tr>{TABLE_ROWS}</table>
<p id="status">nothing deleted</p>
<script>
document.querySelectorAll('button.del').forEach(b=>b.addEventListener('click',e=>{{
  const id=b.dataset.id; b.closest('tr').remove(); document.getElementById('status').textContent='deleted vm-'+id+' trusted='+e.isTrusted;
}}));
</script>""")

WIDGETS = page("Widgets", """
<div class=box><label>Fruit <select id="sel"><option value="a">alpha</option><option value="b">beta</option><option value="g">gamma</option>
<option value="d">delta</option></select></label> <span id="selv"></span></div>
<div class=box>date: <input type="date" id="date"> color: <input type="color" id="color"></div>
<div class=box>dialogs: <button id="alert" onclick="alert('FAKE alert text')">alert</button>
<button id="confirm" onclick="log('confirm='+confirm('Really?'))">confirm</button>
<button id="prompt" onclick="log('prompt='+prompt('Your name?','x'))">prompt</button>
<label><input type="checkbox" id="bu"> beforeunload</label></div>
<div class=box><label>Upload <input type="file" id="file"></label> <a href="/download" id="dl">download a file</a></div>
<div class=box>new tab: <a href="/table" target="_blank" id="blank">link with target=_blank</a>
<a href="{CROSS}/table" target="_blank" id="blank-cross">new tab to another origin</a>
<button id="popup" onclick="window.open('/long','pop','width=400,height=300')">window.open</button></div>
<div id="log"></div>
<script>
function log(s){document.getElementById('log').textContent+=s+'\\n'}
document.getElementById('sel').addEventListener('change',e=>log('select='+e.target.value+' trusted='+e.isTrusted));
document.getElementById('date').addEventListener('change',e=>log('date='+e.target.value));
document.getElementById('file').addEventListener('change',e=>log('file='+[...e.target.files].map(f=>f.name)));
document.getElementById('bu').addEventListener('change',e=>{
  window.onbeforeunload = e.target.checked ? (ev)=>{ev.preventDefault();ev.returnValue='';return ''} : null });
</script>""")

# The secret fields carry visibly fake values from the start: no snapshot may show them.
FRAME_INNER = page("Inner frame", """
<label>Frame password <input type="password" id="fpw" value="FAKE-frame-password"></label>
<label>Frame code <input autocomplete="one-time-code" id="fotp" value="FAKE-frame-otp-246810"></label>""")

FRAMES = page("Frames and shadow DOM", """
<div class=box>main: <input type="password" id="mainpw" aria-label="Main password" value="FAKE-main-password"></div>
<div class=box>same-origin frame:<br><iframe id="same" title="Same-origin frame" src="/frame-inner" width="600" height="110"></iframe></div>
<div class=box>cross-origin frame:<br><iframe id="cross" title="Cross-origin frame" src="{CROSS}/frame-inner" width="600" height="110"></iframe></div>
<div class=box>open shadow: <span id="openhost"></span></div>
<div class=box>closed shadow: <span id="closedhost"></span></div>
<script>
const o=document.getElementById('openhost').attachShadow({mode:'open'});
o.innerHTML='<label>Open shadow password <input type="password" id="opw" value="FAKE-open-password"></label>';
const c=document.getElementById('closedhost').attachShadow({mode:'closed'});
c.innerHTML='<label>Closed shadow password <input type="password" id="cpw" value="FAKE-closed-password"></label> <label>Closed code <input autocomplete="one-time-code" id="cotp" value="FAKE-closed-otp-135790"></label>';
</script>""")

LONG = page("Long page", "".join(
    f"<h2 id=s{i}>Section {i}</h2><p>" + ("Lorem ipsum dolor sit amet, zażółć gęślą jaźń, consectetur adipiscing elit. " * 6)
    + f"</p><p><small>small 12px text line {i}: The quick brown fox jumps over the lazy dog 0123456789</small></p>"
    for i in range(1, 81)))

ADMIN_ROWS = "".join(
    f"<tr><td><input type=checkbox aria-label='select host-{i:02d}'></td><td><a href='/admin?host={i}'>host-{i:02d}.example.test</a></td>"
    f"<td>10.0.{i // 10}.{i}</td><td>{'up' if i % 7 else 'down'}</td><td>{i * 3 % 97}%</td>"
    f"<td><button>Restart</button><button>Edit</button><button>Delete</button></td></tr>" for i in range(1, 51))
ADMIN = page("Administration panel", f"""
<header><input type=search placeholder="Search hosts" aria-label="Search hosts"> <button>Search</button>
<select aria-label="Environment"><option>production</option><option>staging</option></select>
<a href="/login">Log out</a></header>
<aside><ul>{''.join(f'<li><a href="/admin?s={n}">{n}</a></li>' for n in ['Dashboard','Hosts','Users','Groups','Certificates','Backups','Firewall','DNS','DHCP','Logs','Settings','About'])}</ul></aside>
<main><h2>Hosts</h2><table><tr><th></th><th>Name</th><th>Address</th><th>State</th><th>Load</th><th>Actions</th></tr>{ADMIN_ROWS}</table>
<h2>Add host</h2><form onsubmit="return false"><label>Name <input name=n></label><label>Address <input name=a></label>
<label>Group <select name=g><option>web</option><option>db</option></select></label>
<label><input type=checkbox name=m> monitored</label><button>Add</button></form></main>""")

EVENTS = page("Input events", """
<input id="txt" aria-label="Text field" style="width:400px"> <button id="btn">Click me</button>
<div id="pad" style="height:200px;overflow:auto;border:1px solid #888"><div style="height:2000px">wheel/scroll pad</div></div>
<p id="last">no events</p>
<script>
const seen={};
for (const t of ['keydown','input','click','mousedown','wheel']) {
  document.addEventListener(t,e=>{seen[t]=(seen[t]||'')+(e.isTrusted?'T':'F');
    document.getElementById('last').textContent='events '+Object.keys(seen).sort().map(k=>k+':'+seen[k]).join(' ')},true);
}
</script>""")

# Drop-downs for the trusted choice of an option (job-1zq): the page records each `input` and `change` with T for a
# trusted event and F for one made by a script; "Region" acts like a framework that ignores events made by a script.
SELECT = page("Select input", """
<div class=box><label>Plan <select id="plan"><option value="none">none</option>
<optgroup label="Small"><option value="t1">tiny</option><option value="s2" disabled>small</option></optgroup>
<optgroup label="Large" disabled><option value="l1">large</option></optgroup>
<optgroup label="Big"><option value="h1">huge</option><option value="h2">giant</option></optgroup></select></label></div>
<div class=box><label>Region <select id="region"><option value="eu">Europe</option><option value="us">America</option>
<option value="ap">Asia</option></select></label> <span id="region-state">region state=eu</span></div>
<div class=box><label>Tags <select id="tags" multiple size="4"><option value="w">web</option><option value="d" selected>db</option>
<option value="c" selected>cache</option><option value="q">queue</option></select></label></div>
<div class=box><label>Locked <select id="locked" disabled><option>one</option><option>two</option></select></label></div>
<p id="plan-log">plan events:</p><p id="plan-changes">plan changes:</p><p id="tags-log">tags events:</p>
<script>
const P=document.getElementById('plan'), T=document.getElementById('tags');
for (const t of ['input','change']) {
  P.addEventListener(t,e=>{document.getElementById('plan-log').textContent+=' '+t+'='+P.value+':'+(e.isTrusted?'T':'F')});
  T.addEventListener(t,e=>{document.getElementById('tags-log').textContent+=' '+t+'='+[...T.selectedOptions].map(o=>o.value).join('+')+':'+(e.isTrusted?'T':'F')});
}
P.addEventListener('change',()=>{document.getElementById('plan-changes').textContent+=' '+P.value});
document.getElementById('region').addEventListener('change',e=>{
  if(!e.isTrusted)return; document.getElementById('region-state').textContent='region state='+e.target.value});
</script>""")

ANIM = page("Animation", """<p id="tick">0</p>
<script>let n=0;setInterval(()=>{document.getElementById('tick').textContent=String(++n);document.body.style.background=n%2?'#eef':'#fee'},30)</script>""")

# A visibly fake AWS key pair in the format the secret detector knows (crates/secrets: aws.key-pair,
# aws.secret-access-key), for the redaction test of 8.2.
SECRET = page("Credentials report", """<pre id="creds">[default]
aws_access_key_id = AKIAFAKEFAKEFAKE0000
aws_secret_access_key = FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake
</pre>""")

INDEX = page("PartnerIT web test pages", """<p>Every password on these pages is fake.</p>
<ul><li><a href="/login">login form (password + one-time code)</a></li><li><a href="/table">table with Delete</a></li>
<li><a href="/widgets">select, date, dialogs, file, download, new tab</a></li>
<li><a href="/frames">password fields in frames and shadow DOM</a></li><li><a href="/long">long page</a></li>
<li><a href="/admin">realistic admin page</a></li><li><a href="/events">input events (isTrusted)</a></li>
<li><a href="/basic">HTTP basic auth (the fake account of the login form)</a></li>
<li><a href="/secret">a page with a fake key</a></li><li><a href="/anim">animation</a></li>
<li><a id="redir" href="/redirect?to={CROSS}/table">redirect to another origin</a></li></ul>""")


class Certs:
    names = ["a", "b"]
    current = 0
    lock = threading.Lock()
    ctx = None

    @classmethod
    def paths(cls):
        n = cls.names[cls.current]
        return os.path.join(CERT_DIR, f"{n}.pem"), os.path.join(CERT_DIR, f"{n}-key.pem")

    @classmethod
    def fingerprint(cls):
        crt, _ = cls.paths()
        out = subprocess.run(["openssl", "x509", "-in", crt, "-noout", "-fingerprint", "-sha256"], check=True, capture_output=True, text=True)
        return out.stdout.strip().split("=", 1)[1]

    @classmethod
    def rotate(cls):
        with cls.lock:
            cls.current = 1 - cls.current
            # New handshakes use the context's new chain.
            cls.ctx.load_cert_chain(*cls.paths())


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "partnerit-web-test/1"
    # HTTP/1.0: one request per connection, so a switched certificate is seen by the next request.

    def log_message(self, fmt, *args):
        if os.environ.get("PAGES_LOG"):
            super().log_message(fmt, *args)

    def send(self, body, ctype="text/html; charset=utf-8", code=200, headers=()):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def cross(self):
        """The other origin of this server: localhost when the page was asked for by address, and the reverse."""
        host = self.headers.get("Host", "127.0.0.1")
        port = host.rsplit(":", 1)[1] if ":" in host else ""
        scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
        other = "127.0.0.1" if host.startswith("localhost") else "localhost"
        return f"{scheme}://{other}" + (f":{port}" if port else "")

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        cross = self.cross()
        routes = {"/": INDEX.replace("{CROSS}", cross), "/login": LOGIN, "/table": TABLE, "/widgets": WIDGETS.replace("{CROSS}", cross),
                  "/frames": FRAMES.replace("{CROSS}", cross), "/frame-inner": FRAME_INNER, "/long": LONG,
                  "/admin": ADMIN, "/events": EVENTS, "/anim": ANIM, "/secret": SECRET, "/select": SELECT}
        if u.path in routes:
            return self.send(routes[u.path])
        if u.path == "/download":
            return self.send("fake report\n", "text/plain", headers=[("Content-Disposition", 'attachment; filename="fake-report.txt"')])
        if u.path == "/redirect":
            to = urllib.parse.parse_qs(u.query).get("to", ["/"])[0]
            return self.send("", code=302, headers=[("Location", to)])
        if u.path == "/basic":
            want = "Basic " + base64.b64encode(f"{FAKE_USER}:{FAKE_PASSWORD}".encode()).decode()
            if self.headers.get("Authorization") != want:
                return self.send("auth needed", "text/plain", 401, [("WWW-Authenticate", 'Basic realm="partnerit-test"')])
            return self.send(page("Basic auth passed", "<p id=ok>You are in.</p>"))
        if u.path.startswith("/sso/"):
            return self.sso(u)
        if u.path == "/control/cert":
            return self.send(json.dumps({"sha256": Certs.fingerprint()}), "application/json")
        self.send("not found", "text/plain", 404)

    def sso(self, u):
        cookies = self.headers.get("Cookie", "")
        q = urllib.parse.parse_qs(u.query)
        # A round number names the cookies, so that a second round (in another tab) proves its own cookies.
        n = "".join(c for c in q.get("round", ["1"])[0] if c.isdigit())[:4] or "1"
        if u.path == "/sso/start":
            return self.send("", code=302, headers=[("Set-Cookie", f"pit_app{n}=1; Path=/"), ("Location", f"/sso/idp?round={n}")])
        if u.path == "/sso/idp":
            headers = [("Location", f"/sso/check?round={n}")]
            if "Headless" not in self.headers.get("User-Agent", ""):
                headers.append(("Set-Cookie", f"pit_idp{n}=1; Path=/; HttpOnly; SameSite=Lax"))
            return self.send("", code=302, headers=headers)
        if u.path == "/sso/check":
            seen = lambda name: "yes" if f"{name}{n}=1" in cookies else "no"
            return self.send("", code=302, headers=[("Location", f"/sso/done?round={n}&app={seen('pit_app')}&idp={seen('pit_idp')}")])
        if u.path == "/sso/done":
            app, idp = ("yes" if q.get(k, [""])[0] == "yes" else "no" for k in ("app", "idp"))
            body = f"""<h2 id=r>Cookie check: pending</h2>
<p><a href="/sso/start?round={int(n) + 1}" target="_blank">sign in again in a new tab</a></p><script>
document.cookie = "pit_js=1; path=/";
document.getElementById('r').textContent = 'Cookie check: round={n} app={app} idp={idp} js=' +
  (document.cookie.includes('pit_js=1') ? 'yes' : 'no') + ' enabled=' + navigator.cookieEnabled +
  ' headless=' + (/Headless/.test(navigator.userAgent) ? 'yes' : 'no') +
  ' brands=' + (navigator.userAgentData ? navigator.userAgentData.brands.length : 'none');
</script>"""
            return self.send(page("Cookies", body))
        self.send("not found", "text/plain", 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode()
        if u.path == "/control/rotate-cert":
            Certs.rotate()
            # As a panel that is started again with its new certificate: a browser's idle connection with the old one goes.
            Tls.close_all()
            return self.send(json.dumps({"sha256": Certs.fingerprint()}), "application/json")
        form = urllib.parse.parse_qs(raw)
        ok = form.get("user", [""])[0] == FAKE_USER and form.get("password", [""])[0] == FAKE_PASSWORD
        self.send(page("Signed in" if ok else "Wrong password", "<p id=result>%s</p>" % ("ok" if ok else "wrong")))


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Tls(Server):
    lock = threading.Lock()
    connections = set()

    def process_request_thread(self, request, client_address):
        with Tls.lock:
            Tls.connections.add(request)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with Tls.lock:
                Tls.connections.discard(request)

    @staticmethod
    def close_all():
        with Tls.lock:
            for c in Tls.connections:
                try:
                    socket.socket.shutdown(c, socket.SHUT_RDWR)
                except OSError:
                    pass


def main():
    plain = Server(("0.0.0.0", 8701), Handler)
    tls = Tls(("0.0.0.0", 8702), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # No session tickets: a resumed session would skip the certificate after `/control/rotate-cert`.
    ctx.options |= ssl.OP_NO_TICKET
    # TLS 1.3 has them all the same, with the session kept here.
    ctx.num_tickets = 0
    Certs.ctx = ctx
    ctx.load_cert_chain(*Certs.paths())
    # The handshake happens in the request's own thread, not in accept(): a client that connects and never speaks TLS (a plain
    # HTTP request to this port, a browser's idle preconnect) must not block every other connection.
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True, do_handshake_on_connect=False)
    print(json.dumps({"http": 8701, "https": 8702, "sha256": Certs.fingerprint()}), flush=True)
    threading.Thread(target=tls.serve_forever, daemon=True).start()
    plain.serve_forever()


if __name__ == "__main__":
    main()
