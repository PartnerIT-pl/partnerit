"""A TLS terminator for tests/e2e-auth.sh: HTTPS in, plain HTTP to the test server out. Runs in a `partnerit-` container
(python:3-alpine, standard library only), never on the workstation's own network namespace for anything but 127.0.0.1.

Usage: tls-proxy.py <listen port> <upstream port> <certificate chain pem> <private key pem>

Every request is forwarded as it came (including the client's X-Forwarded-For, which the test server trusts for its
rate limiter) with X-Forwarded-Proto: https added; every answer comes back with its status, its headers (several
Set-Cookie lines stay several) and its body. One request per connection. Nothing is logged but the start line.
"""
import http.client
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN, UPSTREAM, CERT, KEY = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "trailer", "content-length"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def forward(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        headers["X-Forwarded-Proto"] = "https"
        upstream = http.client.HTTPConnection("127.0.0.1", UPSTREAM, timeout=30)
        try:
            upstream.request(self.command, self.path, body=body, headers=headers)
            answer = upstream.getresponse()
            data = answer.read()
            self.send_response(answer.status, answer.reason)
            for name, value in answer.getheaders():
                if name.lower() not in HOP:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except OSError:
            self.send_error(502)
        finally:
            upstream.close()
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = forward


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(CERT, KEY)
server = ThreadingHTTPServer(("127.0.0.1", LISTEN), Handler)
server.socket = context.wrap_socket(server.socket, server_side=True)
print(f"tls-proxy: 127.0.0.1:{LISTEN} -> 127.0.0.1:{UPSTREAM}", flush=True)
server.serve_forever()
