# The test panel of tests/web-ssh: HTTPS on 127.0.0.1:8443 and HTTP on 127.0.0.1:8080, each page naming the Host header
# and (HTTPS) the TLS server name the client sent. Nothing else; no secrets.
import html
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Panel(BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get("Host", "")
        sni = getattr(self.connection, "partnerit_sni", None) or "none"
        body = (
            "<!doctype html><html><head><title>Tunnelled panel</title></head><body>"
            "<h1>Tunnelled panel</h1>"
            f"<p>Host: {html.escape(host)}</p><p>SNI: {html.escape(sni)}</p>"
            "</body></html>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("panel:", self.address_string(), fmt % args, flush=True)


def remember_sni(sock, name, _ctx):
    sock.partnerit_sni = name or "none"


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/srv/cert/cert.pem", "/srv/cert/key.pem")
ctx.sni_callback = remember_sni
https = ThreadingHTTPServer(("127.0.0.1", 8443), Panel)
https.socket = ctx.wrap_socket(https.socket, server_side=True)
plain = ThreadingHTTPServer(("127.0.0.1", 8080), Panel)
threading.Thread(target=plain.serve_forever, daemon=True).start()
https.serve_forever()
