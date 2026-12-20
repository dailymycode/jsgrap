#!/usr/bin/env python3
"""Local web interface for authorized jsgrap scans."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import uuid
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent
WEB_DIR = ROOT / "web"
RUNS_DIR = ROOT / "web_runs"
HOST = "127.0.0.1"
PORT = 8765
MAX_REQUEST_BYTES = 8192
JOB_LOCK = threading.Lock()
CURRENT_JOB: Optional[Dict[str, Any]] = None


def validate_target(raw: Any) -> str:
    if not isinstance(raw, str):
        raise ValueError("Enter a valid website URL.")
    value = raw.strip()
    if not value or len(value) > 2048 or any(char.isspace() for char in value):
        raise ValueError("Enter a valid website URL without spaces.")
    if "://" not in value:
        value = "https://" + value

    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError
        if parsed.username is not None or parsed.password is not None:
            raise ValueError
        parsed.port
    except ValueError as exc:
        raise ValueError("Use a valid HTTP or HTTPS URL without embedded credentials.") from exc

    return urlunsplit(
        (parsed.scheme.lower(), parsed.netloc, parsed.path or "/", parsed.query, "")
    )


def _update_job(job_id: str, **updates: Any) -> None:
    global CURRENT_JOB
    with JOB_LOCK:
        if CURRENT_JOB and CURRENT_JOB.get("id") == job_id:
            CURRENT_JOB.update(updates)


def _short_report(report: Dict[str, Any]) -> Dict[str, Any]:
    secrets = [
        {
            "rule": item.get("rule"),
            "severity": item.get("severity"),
            "value": item.get("value"),
            "file": item.get("file"),
            "line": item.get("line"),
        }
        for item in report.get("secrets", [])[:20]
    ]
    sinks = [
        {
            "rule": item.get("rule"),
            "file": item.get("file"),
            "line": item.get("line"),
            "snippet": item.get("snippet"),
        }
        for item in report.get("sinks", [])[:20]
    ]
    return {
        "summary": report.get("summary", {}),
        "secrets": secrets,
        "endpoints": report.get("endpoints", [])[:30],
        "urls": report.get("urls", [])[:30],
        "cloud_refs": report.get("cloud_refs", [])[:20],
        "sinks": sinks,
        "emails": report.get("emails", [])[:20],
    }


def _create_bundle(run_dir: Path, download_dir: Path, analysis_dir: Path) -> Path:
    bundle_path = run_dir / "jsgrap-results.zip"
    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for folder in (download_dir, analysis_dir):
            if not folder.is_dir():
                continue
            for path in sorted(folder.rglob("*")):
                if path.is_file():
                    archive.write(path, path.relative_to(run_dir))
    return bundle_path


def _run_scan(job_id: str, target: str, options: Dict[str, bool]) -> None:
    run_dir = RUNS_DIR / job_id
    download_dir = run_dir / "download"
    analysis_dir = run_dir / "analysis"
    logs = []

    try:
        download_dir.mkdir(parents=True, exist_ok=True)
        command = [
            sys.executable,
            str(ROOT / "jsgrap.py"),
            "-u",
            target,
            "--same-origin",
            "--threads",
            "2",
            "--delay",
            "0.2",
            "--dedupe",
            "-o",
            str(download_dir),
        ]
        if options.get("deep"):
            command.append("--deep")
        if options.get("sourcemaps"):
            command.append("--sourcemaps")
        if options.get("inline"):
            command.append("--save-inline")

        _update_job(job_id, stage="Downloading same-site JavaScript")
        grabbed = subprocess.run(
            command,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
            check=False,
        )
        logs.append("DOWNLOAD\n" + (grabbed.stdout + grabbed.stderr)[-5000:])
        if grabbed.returncode != 0:
            raise RuntimeError("The download step failed. Review the log for details.")

        manifest_path = download_dir / "manifest.json"
        download_summary: Dict[str, Any] = {}
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            download_summary = manifest.get("summary", {})

        _update_job(
            job_id,
            stage="Analyzing downloaded files",
            download_summary=download_summary,
        )
        analysis_command = [
            sys.executable,
            str(ROOT / "jsanalyze.py"),
            str(download_dir),
            "-o",
            str(analysis_dir),
            "--include-sinks",
        ]
        if options.get("comments"):
            analysis_command.append("--include-comments")

        analyzed = subprocess.run(
            analysis_command,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
            check=False,
        )
        logs.append("ANALYSIS\n" + (analyzed.stdout + analyzed.stderr)[-5000:])
        if analyzed.returncode != 0:
            raise RuntimeError("The analysis step failed. Review the log for details.")

        report_path = analysis_dir / "analysis.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        bundle_path = _create_bundle(run_dir, download_dir, analysis_dir)
        _update_job(
            job_id,
            status="completed",
            stage="Complete",
            report=_short_report(report),
            paths={
                "download": str(download_dir),
                "manifest": str(manifest_path),
                "analysis": str(report_path),
                "bundle": str(bundle_path),
            },
            logs="\n".join(logs)[-10000:],
        )
    except subprocess.TimeoutExpired:
        _update_job(
            job_id,
            status="failed",
            stage="Stopped",
            error="The scan exceeded its 15-minute limit.",
            logs="\n".join(logs)[-10000:],
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        _update_job(
            job_id,
            status="failed",
            stage="Failed",
            error=str(exc),
            logs="\n".join(logs)[-10000:],
        )


class LocalHandler(BaseHTTPRequestHandler):
    server_version = "jsgrap-local/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        print("[web] " + fmt % args)

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _is_local_request(self) -> bool:
        host = self.headers.get("Host", "").split(":")[0].lower()
        return host in ("127.0.0.1", "localhost")

    def _check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is None or origin == f"http://{HOST}:{PORT}"

    def _serve_download(self, path: str) -> None:
        parts = path.strip("/").split("/")
        if (
            len(parts) != 4
            or parts[:2] != ["api", "download"]
            or len(parts[2]) != 32
            or any(char not in "0123456789abcdef" for char in parts[2])
            or parts[3] not in ("bundle", "analysis", "manifest")
        ):
            self._send_json(404, {"error": "Download not found."})
            return

        with JOB_LOCK:
            job = dict(CURRENT_JOB) if CURRENT_JOB else None
        if not job or job.get("id") != parts[2] or job.get("status") != "completed":
            self._send_json(404, {"error": "Download not found."})
            return

        filenames = {
            "bundle": ("bundle", "jsgrap-results.zip", "application/zip"),
            "analysis": ("analysis", "analysis.json", "application/json"),
            "manifest": ("manifest", "manifest.json", "application/json"),
        }
        key, filename, content_type = filenames[parts[3]]
        file_path = Path(job.get("paths", {}).get(key, ""))
        run_root = (RUNS_DIR / parts[2]).resolve()
        try:
            file_path.resolve().relative_to(run_root)
        except ValueError:
            self._send_json(404, {"error": "Download not found."})
            return
        if not file_path.is_file():
            self._send_json(404, {"error": "Download not found."})
            return

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(file_path.stat().st_size))
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        with file_path.open("rb") as stream:
            while True:
                chunk = stream.read(64 * 1024)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def do_GET(self) -> None:
        if not self._is_local_request():
            self._send_json(403, {"error": "Local access only."})
            return
        path = urlsplit(self.path).path
        if path.startswith("/api/download/"):
            self._serve_download(path)
            return
        if self.path == "/logo.svg":
            image = (ROOT / "assets" / "jsgrap-avatar.svg").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(image)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(image)
            return
        if self.path == "/api/status":
            with JOB_LOCK:
                job = dict(CURRENT_JOB) if CURRENT_JOB else None
            self._send_json(200, {"job": job})
            return
        if self.path != "/":
            self._send_json(404, {"error": "Not found."})
            return

        page = WEB_DIR / "index.html"
        body = page.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        global CURRENT_JOB
        if not self._is_local_request() or not self._check_origin():
            self._send_json(403, {"error": "Local same-origin access only."})
            return
        if self.path != "/api/scan":
            self._send_json(404, {"error": "Not found."})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_REQUEST_BYTES:
                raise ValueError("Invalid request size.")
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            target = validate_target(data.get("url"))
            if data.get("authorized") is not True:
                raise ValueError("Confirm that you are authorized to assess this target.")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, AttributeError) as exc:
            self._send_json(400, {"error": str(exc)})
            return

        options = {
            "deep": data.get("deep") is True,
            "sourcemaps": data.get("sourcemaps") is True,
            "inline": data.get("inline") is True,
            "comments": data.get("comments") is True,
        }
        job_id = uuid.uuid4().hex
        with JOB_LOCK:
            if CURRENT_JOB and CURRENT_JOB.get("status") == "running":
                self._send_json(409, {"error": "A scan is already running."})
                return
            CURRENT_JOB = {
                "id": job_id,
                "target": target,
                "status": "running",
                "stage": "Starting",
                "download_summary": {},
                "report": None,
                "paths": None,
                "logs": "",
                "error": None,
            }

        threading.Thread(
            target=_run_scan,
            args=(job_id, target, options),
            name="jsgrap-scan",
            daemon=True,
        ).start()
        self._send_json(202, {"job_id": job_id})


def main() -> None:
    if not (ROOT / "jsgrap.py").is_file() or not (ROOT / "jsanalyze.py").is_file():
        raise SystemExit("Run webapp.py from the jsgrap project directory.")
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((HOST, PORT), LocalHandler)
    url = f"http://{HOST}:{PORT}"
    print(f"jsgrap web interface: {url}")
    print("Local only. Press Ctrl+C to stop.")
    try:
        webbrowser.open(url)
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping jsgrap web interface.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
