"""Loopback-first HTTP API and static web app, with no external runtime packages."""
import json
import logging
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qsl
from .config import Config, ROOT
from .store import Store
from .demo import scenario

LOG = logging.getLogger("nta")
ASSETS = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8")}
MAX_BODY = 256 * 1024


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, config):
        self.config, self.store = config, Store(config)
        if config.host == "::1":
            self.address_family = socket.AF_INET6
        super().__init__((config.host, config.port), Handler)
        port = self.server_address[1]
        self.hosts = {f"localhost:{port}", f"127.0.0.1:{port}", f"[::1]:{port}"}
        if port == 80:
            self.hosts.update({"localhost", "127.0.0.1", "[::1]"})


class Handler(BaseHTTPRequestHandler):
    server_version = "NetworkTrafficAnalyzer/1.0"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, fmt, *args):
        LOG.debug("%s", fmt % args)

    def respond(self, status, body, content_type="application/json; charset=utf-8", extra=None):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for key, val in (extra or {}).items():
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def trusted(self, mutation=False):
        host = self.headers.get("Host", "")
        if host not in self.server.hosts:
            self.respond(403, {"error": "Untrusted Host"})
            return False
        origin = self.headers.get("Origin")
        if origin and origin != "http://" + host:
            self.respond(403, {"error": "Untrusted Origin"})
            return False
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self.respond(403, {"error": "Cross-site requests are not accepted"})
            return False
        if mutation and self.headers.get("X-NTA-Client") != "local":
            self.respond(403, {"error": "Required local client header missing"})
            return False
        return True

    def request_query(self):
        parsed = urlsplit(self.path)
        pairs = parse_qsl(parsed.query, max_num_fields=8, keep_blank_values=True)
        query = dict(pairs)
        if len(pairs) != len(query):
            raise ValueError("Duplicate filters")
        return parsed.path, query

    def do_GET(self):
        if not self.trusted():
            return
        try:
            path, query = self.request_query()
            if path in ASSETS:
                name, content = ASSETS[path]
                self.respond(200, (ROOT / "web" / name).read_bytes(), content)
            elif path == "/health":
                self.respond(200, {"status": "ok", "service": "network-traffic-analyzer"})
            elif path == "/api/state":
                self.respond(200, self.server.store.state(query))
            elif path == "/api/report":
                state = self.server.store.state(query)
                report = {key: state[key] for key in ("totals", "protocols", "top_ips", "timeline", "retention", "rules")}
                self.respond(200, report, extra={"Content-Disposition": 'attachment; filename="traffic-summary.json"'})
            elif path == "/api/export":
                self.respond(200, self.server.store.csv(query), "text/csv; charset=utf-8",
                             {"Content-Disposition": 'attachment; filename="traffic-session.csv"'})
            else:
                self.respond(404, {"error": "Not found"})
        except ValueError as exc:
            self.respond(400, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            LOG.exception("GET failed")
            self.respond(500, {"error": "Internal server error"})

    def body(self):
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("Chunked request bodies are not accepted")
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            raise ValueError("Content-Type must be application/json")
        length = int(self.headers.get("Content-Length", "0"))
        if not 1 <= length <= MAX_BODY:
            raise ValueError("Invalid request body size")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("Incomplete body")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("Expected a JSON object")
        return result

    def do_POST(self):
        if not self.trusted(mutation=True):
            return
        try:
            path, query = self.request_query()
            if query:
                raise ValueError("POST query parameters are not accepted")
            body = self.body()
            if path == "/api/demo/run" and set(body) == {"scenario"}:
                result = self.server.store.ingest(scenario(body["scenario"]), "demo")
                LOG.info("Synthetic scenario processed: %s packets, %s alerts", result["accepted"], result["alerts_created"])
                self.respond(201, result)
            elif path == "/api/demo/reset" and body == {}:
                self.respond(200, self.server.store.reset_demo())
            elif path == "/api/ingest" and set(body) == {"packets"}:
                self.respond(201, self.server.store.ingest(body["packets"], "live"))
            elif path in {"/api/demo/run", "/api/demo/reset", "/api/ingest"}:
                self.respond(400, {"error": "Invalid request fields"})
            else:
                self.respond(404, {"error": "Not found"})
        except (ValueError, UnicodeError, RecursionError, TypeError) as exc:
            self.respond(400, {"error": str(exc)[:220]})
        except (socket.timeout, BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            LOG.exception("POST failed")
            self.respond(500, {"error": "Internal server error"})


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config = Config.from_env()
    with Server(config) as server:
        LOG.info("Dashboard: http://localhost:%s (private lab use only)", config.port)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            LOG.info("Stopping server")


if __name__ == "__main__":
    main()
