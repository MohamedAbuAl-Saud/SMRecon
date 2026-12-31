import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LAB_ROOT = Path(__file__).resolve().parent

COUNTER = {"requests": 0, "lock": threading.Lock()}


def counted():
    with COUNTER["lock"]:
        COUNTER["requests"] += 1
        return COUNTER["requests"]


PAGE = b"""<!doctype html><html><head><title>SMRecon Lab</title>
<script src="/js/jquery-3.4.1.min.js"></script></head>
<body><h1>Lab</h1><p>wp-content marker</p></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, status, body, extra=None, content_type="text/html"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        origin = self.headers.get("Origin", "")
        path = self.path.split("?")[0]
        if path == "/lab/count":
            self._send(200, str(COUNTER["requests"]).encode(), content_type="text/plain")
            return
        if path == "/lab/reset":
            with COUNTER["lock"]:
                COUNTER["requests"] = 0
            self._send(200, b"0", content_type="text/plain")
            return
        counted()
        if path == "/":
            query = self.path.split("?")[1] if "?" in self.path else ""
            for part in query.split("&"):
                if part.startswith("next="):
                    self._send(302, b"", {"Location": part.split("=", 1)[1]})
                    return
            headers = {"Set-Cookie": "sid=abc123; Path=/"}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            self._send(200, PAGE, headers)
            return
        if path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\n", content_type="text/plain")
            return
        if path == "/sitemap.xml":
            self._send(200, b"<?xml version='1.0'?><urlset><url><loc>https://lab/</loc></url></urlset>", content_type="application/xml")
            return
        if path == "/admin/":
            self._send(200, b"<html><body><form><input type='password' name='p'></form></body></html>")
            return
        if path == "/.env":
            self._send(200, b"DB_PASSWORD=hunter2\nAPI_KEY=abcdef\n", content_type="text/plain")
            return
        if path == "/.git/HEAD":
            self._send(200, b"ref: refs/heads/main\n", content_type="text/plain")
            return
        if path == "/backup.zip":
            self._send(200, b"PK\x03\x04lab", content_type="application/zip")
            return
        if path == "/slow":
            time.sleep(12)
            self._send(200, b"late")
            return
        if path == "/limited":
            self._send(429, b"Too Many Requests")
            return
        if path == "/redirect1":
            self._send(302, b"", {"Location": "/redirect2"})
            return
        if path == "/redirect2":
            self._send(302, b"", {"Location": "/"})
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        counted()
        self._send(200, b"", {"Allow": "GET, POST, PUT, DELETE, TRACE"})

    def do_TRACE(self):
        counted()
        self._send(200, f"TRACE {self.path} HTTP/1.1".encode())


def ssh_like(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(8)
    while True:
        connection, _ = server.accept()
        try:
            connection.sendall(b"SSH-2.0-OpenSSH_9.2p1 Ubuntu-3\r\n")
            connection.settimeout(2)
            connection.recv(128)
        except OSError:
            pass
        finally:
            connection.close()


def malformed(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(8)
    while True:
        connection, _ = server.accept()
        try:
            connection.recv(512)
            connection.sendall(b"NOT-HTTP\r\n\r\n\x00\xff")
        except OSError:
            pass
        finally:
            connection.close()


def tls_server(port):
    certificate = LAB_ROOT / "lab.crt"
    key = LAB_ROOT / "lab.key"
    if not certificate.exists():
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(certificate), "-days", "2",
                "-subj", "/CN=127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certificate), str(key))
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(8)
    while True:
        connection, _ = server.accept()
        try:
            with context.wrap_socket(connection, server_side=True) as tls:
                tls.recv(512)
                tls.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except OSError:
            pass
        finally:
            connection.close()


def main():
    http_port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    threads = [
        threading.Thread(target=ssh_like, args=(2222,), daemon=True),
        threading.Thread(target=malformed, args=(8081,), daemon=True),
        threading.Thread(target=tls_server, args=(8443,), daemon=True),
    ]
    for thread in threads:
        thread.start()
    print(f"lab up: http {http_port}, ssh 2222, malformed 8081, tls 8443", flush=True)
    ThreadingHTTPServer(("127.0.0.1", http_port), Handler).serve_forever()


if __name__ == "__main__":
    main()
