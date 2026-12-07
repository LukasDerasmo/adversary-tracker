"""Local interface to the repository's workflows. Requires Python and an authenticated gh."""
import argparse
import base64
import io
import json
import re
import subprocess
import threading
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parent
REPO = "LukasDerasmo/adversary-tracker"
JOBS = {"weekly": "weekly.yml", "historical": "may-2023.yml"}


def gh(*args: str) -> bytes:
    try:
        proc = subprocess.run(["gh", *args], cwd=ROOT, capture_output=True, timeout=55)
    except FileNotFoundError:
        raise RuntimeError("Install GitHub CLI, then sign in with gh auth login.") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError("GitHub timed out. Refresh the dashboard to check the run.") from None
    if proc.returncode:
        detail = proc.stderr.decode(errors="replace").strip()
        raise RuntimeError(detail[:400] or "GitHub request failed.")
    return proc.stdout


def api(path: str) -> dict:
    return json.loads(gh("api", f"repos/{REPO}/{path}"))


def overview() -> dict:
    prs = json.loads(gh("pr", "list", "-R", REPO, "--state", "all", "--limit", "100",
                        "--json", "number,title,headRefName,url"))
    reports = [{"title": p["title"], "id": f"pr/{p['number']}", "kind": "Weekly"}
               for p in prs if p["headRefName"].startswith("tracker/weekly-")]
    artifacts = api("actions/artifacts?name=may-2023-report&per_page=100")["artifacts"]
    reports.extend({"title": "May 2023 · Volt Typhoon", "id": f"archive/{a['id']}",
                    "kind": "Historical", "created": a["created_at"]} for a in artifacts if not a["expired"])
    runs = json.loads(gh("run", "list", "-R", REPO, "--limit", "12", "--json",
                         "workflowName,status,conclusion,url,createdAt"))
    return {"reports": reports, "runs": runs}


def report(kind: str, number: str) -> str:
    if kind == "pr":
        pr = json.loads(gh("pr", "view", number, "-R", REPO, "--json", "headRefOid,files"))
        for f in pr["files"]:
            path = f["path"]
            if path.startswith("reports/drafts/") and path.endswith(".md"):
                data = api(f"contents/{quote(path)}?ref={pr['headRefOid']}")
                return base64.b64decode(data["content"]).decode()
        raise RuntimeError("This pull request has no draft.")
    info = api(f"actions/artifacts/{number}")
    if info["name"] != "may-2023-report" or info["expired"]:
        raise RuntimeError("This historical report is unavailable.")
    data = gh("api", f"repos/{REPO}/actions/artifacts/{number}/zip")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for item in archive.infolist():
            if item.filename.endswith(".md") and item.file_size < 4_000_000:
                return archive.read(item).decode()
    raise RuntimeError("The archive contains no readable draft.")


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: bytes, mime: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def serve(self, post: bool) -> None:
        host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != host or (post and self.headers.get("Origin") != "http://" + host):
            self.send_error(403)
            return
        path = urlsplit(self.path).path
        try:
            if post and path.startswith("/run/") and path[5:] in JOBS:
                result = {"message": gh("workflow", "run", JOBS[path[5:]], "-R", REPO, "--ref", "main").decode().strip()}
            elif not post and path in {"/", "/dashboard.js"}:
                filename = "dashboard.html" if path == "/" else "dashboard.js"
                mime = "text/html" if path == "/" else "application/javascript"
                self.reply(200, (ROOT/"gui"/filename).read_bytes(), mime + "; charset=utf-8")
                return
            elif not post and path == "/overview":
                result = overview()
            elif not post and (m := re.fullmatch(r"/report/(pr|archive)/(\d+)", path)):
                result = {"text": report(*m.groups())}
            else:
                self.send_error(404)
                return
            self.reply(200, json.dumps(result).encode(), "application/json")
        except (RuntimeError, OSError, ValueError, zipfile.BadZipFile) as exc:
            self.reply(502, json.dumps({"error": str(exc)}).encode(), "application/json")

    def do_GET(self) -> None:
        self.serve(False)

    def do_POST(self) -> None:
        self.serve(True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        url = f"http://127.0.0.1:{server.server_port}/"
        print("Tracker dashboard:", url, flush=True)
        if not args.no_browser:
            threading.Timer(0.3, webbrowser.open, args=(url,)).start()
        server.serve_forever()
