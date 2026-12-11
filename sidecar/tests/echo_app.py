"""The UNMODIFIED sample app: a stock stdlib HTTP handler that echoes the
request. It knows nothing about TLS or PQC. Serves on a unix socket (tests) or
TCP. Usage: echo_app.py unix:/path | host:port"""
import json
import os
import socketserver
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = json.dumps({"app": "echo", "method": "GET", "path": self.path,
                           "headers": dict(self.headers)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(json.dumps({"app_request": self.path}), flush=True)

    def address_string(self):
        return "unix" if isinstance(self.client_address, (str, bytes)) else super().address_string()

    def log_message(self, *a):
        pass


class UnixHTTP(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def server_bind(self):
        socketserver.UnixStreamServer.server_bind(self)
        self.server_name, self.server_port = "localhost", 0


def make_server(addr: str):
    if addr.startswith("unix:"):
        path = addr[5:]
        if os.path.exists(path):
            os.unlink(path)
        return UnixHTTP(path, Echo)
    h, _, p = addr.rpartition(":")
    return ThreadingHTTPServer((h, int(p)), Echo)


if __name__ == "__main__":
    make_server(sys.argv[1]).serve_forever()
