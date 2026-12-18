import http.server
import subprocess
import sys
import time
from pathlib import Path

engine, slot = sys.argv[1:]
home = Path.home()
out = home / "events"
page = Path("/run/lab/page.html").read_bytes()


def mark(state):
    with out.open("a") as f:
        print(state, time.monotonic(), file=f)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/index.html?" + slot:
            return self.send_error(404)
        mark("load")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "frame-ancestors 'none'; frame-src 'none'; default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
        )
        self.end_headers()
        self.wfile.write(page)

    def do_POST(self):
        if self.path not in [
            f"/event/gaps{i}" for i in range(21)
        ] and self.path not in (
            "/event/frame",
            "/event/edited",
            "/event/leak",
            "/event/pointer",
        ):
            return self.send_error(400)
        mark(self.path.split("/")[-1])
        self.send_response(204)
        self.end_headers()


url = "http://127.0.0.1:18700/index.html?" + slot
cmd = (
    ["cog", "--platform=wl", url]
    if engine == "cog"
    else [
        "/usr/lib/chromium/chromium",
        "--ozone-platform=wayland",
        "--disable-gpu",
        "--disable-background-networking",
        "--disable-component-update",
        "--no-first-run",
        "--no-default-browser-check",
        "--password-store=basic",
        "--user-data-dir=" + str(home / "profile"),
        "--kiosk",
        "--app=" + url,
    ]
)
if engine == "chromium" and Path("/run/lab/origin.py").exists():
    cmd = [sys.executable, "/run/lab/origin.py", *cmd]
with http.server.HTTPServer(("127.0.0.1", 18700), Handler) as server:
    server.timeout = 0.3
    mark("spawn")
    proc = subprocess.Popen(cmd)
    while proc.poll() is None:
        server.handle_request()
    mark("exit")
    sys.exit(proc.returncode or 1)
