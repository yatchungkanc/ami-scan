#!/usr/bin/env python3
"""Web UI and JSON API for driving scans from a browser.  Standard library only.

  python webapp.py                       http://127.0.0.1:8080 , results in ./scan-results
  python webapp.py --port 9000 --outdir /data/results
  AMI_SCAN_UI_TOKEN=secret python webapp.py --host 0.0.0.0     needed whenever it listens beyond localhost

Flow in the browser: pick accounts -> pick AMIs (paged, newest first, up to the selection limit) ->
review -> start. The dashboard follows the batch live; History and the findings page read the result store.

Safety
  - Listens on 127.0.0.1 by default. Anything else needs a token (AMI_SCAN_UI_TOKEN), sent as X-Token.
  - Host header is checked (DNS-rebinding), writes need JSON plus X-Requested-With, and a strict CSP is set.
  - One batch runs at a time, so the parallel limit means what it says.
  - The page shows vulnerability data about your estate: do not publish the port to the internet.
"""
import argparse
import csv
import dataclasses
import hmac
import io
import json
import os
import re
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import artifactory
import inventory
import trivydb
from accounts import ACCOUNT_ID, Accounts
from artifactory import ArtifactoryError, Connection
from batch import BatchRunner, Target
from errors import LimitError, ScanError, classify
from publish import upload_results
from scanner import ScanSettings, log, scan_target
from settings import SPEC, SettingsError, SettingsStore, machine_memory_mb, recommended_parallel
from store import Store

WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

TARGET_ID = re.compile(r"^(ami|i)-[0-9a-f]{8,17}$")
REGION = re.compile(r"^[a-z]{2}(-[a-z0-9]+)+-\d$")
SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
MAX_BODY = 256 * 1024


class ApiError(Exception):
    def __init__(self, status, code, message, hint=None, fields=None):
        super().__init__(message)
        self.status, self.code, self.message, self.hint, self.fields = status, code, message, hint, fields


# --------------------------------------------------------------------------- batches
class BatchManager:
    """Owns the single active batch and remembers recent ones for the dashboard."""

    def __init__(self, store, outdir, accounts, settings, scan_fn=scan_target, upload_uri=None, artifactory_conn=None):
        self.store, self.outdir, self.accounts = store, Path(outdir), accounts
        self.artifactory = artifactory_conn
        self.settings, self.scan_fn = settings, scan_fn   # settings: SettingsStore, read again at every batch start
        self.upload_uri = upload_uri
        self._lock = threading.Lock()
        self._batches = {}   # id -> record
        self._order = []
        self._db_lock = threading.Lock()   # held while the Refresh button downloads the DBs
        self.last_db_check = None          # {at, download_error, canary} of the latest refresh

    # ---- queries ----
    def _active(self):
        return next((b for b in self._batches.values() if b["status"] == "running"), None)

    def view(self, b):
        snap = b["runner"].snapshot()
        items = []
        for t, m, r in zip(b["runner"].targets, b["metas"], snap):
            items.append({"image_id": t.id, "account_id": m["account_id"], "account_name": m["account_name"],
                          "region": m["region"], "label": m["label"], "result": r})
        counts = {}
        for it in items:
            counts[it["result"]["status"]] = counts.get(it["result"]["status"], 0) + 1
        return {"id": b["id"], "status": b["status"], "created_at": b["created_at"], "finished_at": b["finished_at"],
                "max_parallel": b["runner"].batch_settings.max_parallel, "counts": counts, "items": items,
                "upload": b["upload"]}

    def get(self, batch_id):
        with self._lock:
            b = self._batches.get(batch_id)
        if not b:
            raise ApiError(404, "NOT_FOUND", "no such batch (it may predate this server start)")
        return self.view(b)

    def list(self):
        with self._lock:
            recs = [self._batches[i] for i in reversed(self._order)]
        out = []
        for b in recs:
            v = self.view(b)
            out.append({k: v[k] for k in ("id", "status", "created_at", "finished_at", "counts")} | {"size": len(v["items"])})
        return out

    # ---- actions ----
    def start(self, items):
        if not isinstance(items, list) or not items:
            raise ApiError(400, "BAD_REQUEST", "targets must be a non-empty list")
        batch_settings = self.settings.batch_settings()   # a batch keeps the settings it started with
        scan_settings = ScanSettings(mode="vm", outdir=str(self.outdir), scan_timeout_s=self.settings.get("scan_timeout_s"))
        if len(items) > batch_settings.max_selection:
            raise ApiError(400, "LIMIT_EXCEEDED",
                           f"{len(items)} selected, the limit is {batch_settings.max_selection}",
                           "Deselect some AMIs, or raise the limit on the Settings page.")
        targets, metas = [], {}
        batch_id = uuid.uuid4().hex[:8]
        registry_env = {}
        for it in items:
            if not isinstance(it, dict):
                raise ApiError(400, "BAD_REQUEST", "each target must be an object")
            source = it.get("source") or "aws"
            if source == "artifactory":
                t, meta = self._image_target(it, batch_id)
                if not registry_env:
                    registry_env = self.artifactory.credentials(artifactory.image_ref(t.id))
                targets.append(t)
                metas[t.key] = meta
                continue
            if source != "aws":
                raise ApiError(400, "BAD_REQUEST", f"unknown source: {str(source)[:20]!r}")
            image_id, account_id, region = it.get("image_id"), it.get("account_id"), it.get("region")
            if not isinstance(image_id, str) or not TARGET_ID.match(image_id):
                raise ApiError(400, "BAD_REQUEST", f"bad image id: {str(image_id)[:40]!r}")
            if not isinstance(account_id, str) or not ACCOUNT_ID.match(account_id):
                raise ApiError(400, "BAD_REQUEST", f"bad account id: {str(account_id)[:20]!r}")
            if not isinstance(region, str) or not REGION.match(region):
                raise ApiError(400, "BAD_REQUEST", f"bad region: {str(region)[:20]!r}")
            acct = self.accounts.get(account_id)
            if not acct:
                raise ApiError(400, "UNKNOWN_ACCOUNT", f"account {account_id} is not in the account list")
            if not acct["usable"]:
                raise ApiError(400, "NO_PROFILE", acct["hint"])
            t = Target(image_id, acct["profile"], region)
            targets.append(t)
            metas[t.key] = {"batch_id": batch_id, "account_id": account_id, "account_name": acct["name"] or acct["profile"] or account_id,
                            "region": region, "label": str(it.get("label") or "")[:200]}
        if registry_env:
            scan_settings = dataclasses.replace(scan_settings, registry_env=registry_env)
        with self._lock:
            if self._db_lock.locked():
                raise ApiError(409, "DB_REFRESHING", "the vulnerability database is being refreshed",
                               "Try again in a minute.")
            if self._active():
                raise ApiError(409, "BATCH_RUNNING", "a batch is already running",
                               "Wait for it to finish or cancel it; one batch runs at a time so the parallel limit holds.")
            try:
                runner = BatchRunner(targets, scan_settings, batch_settings,
                                     scan_fn=self.scan_fn, batch_id=batch_id)
            except LimitError as e:
                raise ApiError(400, e.code, e.message, e.hint) from e
            ordered = [metas[t.key] for t in runner.targets]
            rec = {"id": batch_id, "runner": runner, "metas": ordered, "status": "running", "created_at": time.time(),
                   "finished_at": None, "cancelled": False,
                   "upload": {"state": "off" if not self.upload_uri else "pending", "uri": self.upload_uri, "error": None}}
            self._batches[batch_id] = rec
            self._order.append(batch_id)
            # keep only the 20 most recent batches in memory; the store has the scans themselves
            while len(self._order) > 20:
                self._batches.pop(self._order.pop(0), None)
        seen = set()
        runner.on_update = lambda snap: self.store.record_snapshot(snap, seen, ordered)
        threading.Thread(target=self._run, args=(rec, seen), name=f"batch-{batch_id}", daemon=True).start()
        return self.view(rec)

    def _image_target(self, it, batch_id):
        if self.artifactory is None:
            raise ApiError(400, "NO_ARTIFACTORY", "Artifactory is not configured on this server")
        if not self.artifactory.status()["connected"]:
            raise ApiError(409, "NOT_CONNECTED", "not connected to Artifactory", "Paste an identity token on the Artifactory page.")
        try:
            tid = self.artifactory.target_for(it.get("repo"), it.get("image"), it.get("tag"))
        except ArtifactoryError as e:
            raise ApiError(e.status, e.code, e.message, e.hint) from e
        label = str(it.get("label") or f"{it['image']}:{it['tag']}")[:200]
        return Target(tid), {"batch_id": batch_id, "account_id": "artifactory", "account_name": "Artifactory",
                             "region": "", "label": label}

    def note_db_check(self, st):
        """Remember the outcome of the latest DB refresh (a batch start or the Refresh button) for the Settings page."""
        if st:
            self.last_db_check = {"at": time.time(), "download_error": st.get("download_error"), "canary": st.get("canary")}

    def refresh_db(self):
        """Refresh the DBs now. Not while scans run: they read the shared DB files."""
        with self._lock:
            if self._active():
                raise ApiError(409, "BATCH_RUNNING", "a batch is running",
                               "Refresh the database when no scan is running; scans read its files.")
            if not self._db_lock.acquire(blocking=False):
                raise ApiError(409, "DB_REFRESHING", "a refresh is already in progress")
        try:
            st = trivydb.prime(self.settings.get("db_max_age_h"))
            self.note_db_check(st)
            return st
        finally:
            self._db_lock.release()

    def _run(self, rec, seen):
        runner = rec["runner"]
        try:
            runner.start()
            self.note_db_check(runner.db_info)
            results = runner.wait()
            self.store.record_snapshot([r.to_dict() for r in results], seen, rec["metas"])
            if self.upload_uri:
                try:
                    self.store.checkpoint()
                    dirs = [Path(r.outdir).name for r in results if r.outdir]
                    keys = upload_results(self.outdir, self.upload_uri, batch_id=runner.batch_id, dirs=dirs)
                    rec["upload"].update(state="done", files=len(keys))
                except Exception as e:  # noqa: BLE001
                    rec["upload"].update(state="failed", error=str(e)[:300])
        except BaseException as e:  # noqa: BLE001  never leave a batch stuck on "running"
            log(f"batch {rec['id']} failed unexpectedly: {e!r}")
        finally:
            rec["finished_at"] = time.time()
            rec["status"] = "cancelled" if rec["cancelled"] else "done"

    def cancel(self, batch_id):
        with self._lock:
            b = self._batches.get(batch_id)
        if not b:
            raise ApiError(404, "NOT_FOUND", "no such batch")
        if b["status"] == "running":
            b["cancelled"] = True
            b["runner"].cancel()
        return self.view(b)


# --------------------------------------------------------------------------- application
class App:
    def __init__(self, outdir, accounts, store, batches, token=None, allowed_hosts=(), ami_loader=None, artifactory_conn=None):
        self.outdir, self.accounts, self.store, self.batches = Path(outdir), accounts, store, batches
        self.artifactory = artifactory_conn
        self.image_cache = inventory.AmiCache()   # (repo, filter) -> (rows, notes, truncated)
        self.token = token
        self.allowed_hosts = {"localhost", "127.0.0.1", "[::1]", "::1"} | set(allowed_hosts)
        self.ami_cache = inventory.AmiCache()
        self.ami_loader = ami_loader or (lambda acct, region: inventory.fetch_amis(
            accounts.session(acct["id"], region), acct["id"], region))

    # ---- routing ----
    def route(self, method, path, q, body):
        """Return (status, payload) for JSON routes, or ('csv', (filename, iterator))."""
        s = self.store
        if method == "GET":
            if path == "/api/config":
                v = self.batches.settings.values()
                return 200, {"max_parallel": v["max_parallel"], "max_selection": v["max_selection"],
                             "default_region": self.default_region(), "mode": "vm",
                             "accounts_source": self.accounts.kind, "upload": bool(self.batches.upload_uri),
                             "auth": bool(self.token), "memory": self.memory_facts(v["max_parallel"]),
                             "artifactory": self.artifactory_status()}
            if path == "/api/settings":
                return 200, self.settings_view()
            if path == "/api/db":
                return 200, self.db_view()
            if path == "/api/accounts":
                return 200, {"accounts": self.accounts.list(refresh=_flag(q, "refresh"))}
            if path == "/api/amis":
                return 200, self.amis(q)
            if path == "/api/artifactory":
                return 200, self.artifactory_status()
            if path == "/api/artifactory/repos":
                return 200, {"repos": self.artifactory_call(lambda c: c.repositories(refresh=_flag(q, "refresh")))}
            if path == "/api/artifactory/images":
                return 200, self.artifactory_images(q)
            if path == "/api/batches":
                return 200, {"batches": self.batches.list()}
            m = re.fullmatch(r"/api/batches/([0-9a-f]{8})", path)
            if m:
                return 200, self.batches.get(m.group(1))
            if path == "/api/scans":
                return 200, s.page_scans(
                    target=_str(q, "target"), status=_str(q, "status"), account_id=_str(q, "account_id"),
                    batch_id=_str(q, "batch_id"), q=_str(q, "q"), sort=_str(q, "sort") or "started_at",
                    desc=_str(q, "dir") != "asc", limit=_int(q, "per_page", 25, 1, 200),
                    offset=(_int(q, "page", 1, 1, 100000) - 1) * _int(q, "per_page", 25, 1, 200))
            m = re.fullmatch(r"/api/scans/([A-Za-z0-9._-]{1,80})", path)
            if m:
                scan = self._scan(m.group(1))
                scan["top_packages"] = s.top_packages(scan["scan_id"]) if scan["status"] == "done" else []
                scan["history"] = s.history(scan["target"])
                return 200, scan
            m = re.fullmatch(r"/api/scans/([A-Za-z0-9._-]{1,80})/findings", path)
            if m:
                scan = self._scan(m.group(1))
                per = _int(q, "per_page", 50, 1, 200)
                page = _int(q, "page", 1, 1, 100000)
                out = s.findings(scan["scan_id"], severity=_str(q, "severity"), fixable=_flag(q, "fixable"),
                                 cve=_str(q, "cve"), package=_str(q, "package"), sort=_str(q, "sort") or "severity",
                                 desc=_str(q, "dir") == "desc", limit=per, offset=(page - 1) * per)
                out.update(page=page, per_page=per, pages=max(1, -(-out["total"] // per)))
                return 200, out
            m = re.fullmatch(r"/api/scans/([A-Za-z0-9._-]{1,80})/log", path)
            if m:
                return "text", self.scan_log(self._scan(m.group(1)), _int(q, "lines", 300, 1, 2000))
            m = re.fullmatch(r"/api/scans/([A-Za-z0-9._-]{1,80})/findings\.csv", path)
            if m:
                scan = self._scan(m.group(1))
                return "csv", (f"{scan['target']}-{scan['scan_id']}.csv", s.iter_findings(scan["scan_id"]))
        if method == "POST":
            if path == "/api/settings":
                try:
                    self.batches.settings.update((body or {}).get("values"))
                except SettingsError as e:
                    raise ApiError(400, "INVALID_SETTING", "some settings are not valid", "Fix the marked fields and save again.",
                                   fields=e.fields) from e
                return 200, self.settings_view()
            if path == "/api/db/refresh":
                self.batches.refresh_db()
                return 200, self.db_view()
            if path == "/api/settings/reset":
                self.batches.settings.reset()
                return 200, self.settings_view()
            if path == "/api/artifactory/connect":
                b = body or {}
                repos = self.artifactory_call(lambda c: c.connect(b.get("token"), b.get("user")))
                self.image_cache = inventory.AmiCache()
                return 200, dict(self.artifactory_status(), repos=repos)
            if path == "/api/artifactory/disconnect":
                if self.artifactory:
                    self.artifactory.disconnect()
                    self.image_cache = inventory.AmiCache()
                return 200, self.artifactory_status()
            if path == "/api/batches":
                return 201, self.batches.start((body or {}).get("targets"))
            m = re.fullmatch(r"/api/batches/([0-9a-f]{8})/cancel", path)
            if m:
                return 200, self.batches.cancel(m.group(1))
        raise ApiError(404, "NOT_FOUND", f"no route for {method} {path}")

    # ---- Artifactory ----
    def artifactory_status(self):
        """Connection facts for the page. Never contains the token."""
        if self.artifactory is None:
            return {"enabled": False, "connected": False}
        return dict(self.artifactory.status(), enabled=True)

    def artifactory_call(self, fn):
        if self.artifactory is None:
            raise ApiError(404, "NO_ARTIFACTORY", "Artifactory is not configured on this server")
        try:
            return fn(self.artifactory)
        except ArtifactoryError as e:
            raise ApiError(e.status, e.code, e.message, e.hint) from e

    def artifactory_images(self, q):
        repo, flt = _str(q, "repo"), _str(q, "q")
        if not repo:
            raise ApiError(400, "BAD_REQUEST", "repo is required")

        def work(conn):
            rtype = conn.repo_type(repo)
            if rtype is None:
                raise ArtifactoryError("NOT_FOUND", f"{repo[:60]!r} is not a Docker repository this token can see",
                                       "Reload the repository list.", status=404)
            return self.image_cache.get((repo, flt), lambda: conn.client().images(repo, rtype, flt), _flag(q, "refresh"))

        rows, notes, truncated = self.artifactory_call(work)
        rows = [dict(r, target=self.artifactory.target_for(r["repo"], r["image"], r["tag"])) for r in rows]
        latest = self.store.latest_for_targets([r["target"] for r in rows])
        for r in rows:
            last = latest.get(r["target"])
            r["last"] = None if not last else {k: last[k] for k in (
                "scan_id", "status", "started_at", "total", "critical", "high", "medium", "low", "fixable", "os_name")}
        page = artifactory.query_images(rows, sort=_str(q, "sort") or "pushed", desc=_str(q, "dir") != "asc",
                                        page=_int(q, "page", 1, 1, 100000), per_page=_int(q, "per_page", 25, 1, 200))
        page.update(notes=notes, truncated=truncated, max_rows=artifactory.MAX_ROWS, repo=repo)
        return page

    def default_region(self):
        return self.batches.settings.get("default_region") or self.accounts.default_region()

    def db_view(self):
        """Trivy version and the vulnerability DBs: when they were built, when trivy next looks, freshness."""
        st = trivydb.status(max_age_h=self.batches.settings.get("db_max_age_h"))
        st["last_check"] = self.batches.last_db_check
        st["refreshing"] = self.batches._db_lock.locked()
        return st

    def memory_facts(self, max_parallel):
        mem, peak = machine_memory_mb(), self.store.peak_memory_mb()
        rec = recommended_parallel(mem, peak)
        return {"machine_mb": mem, "peak_mb": peak, "recommended_parallel": rec,
                "too_many": bool(rec is not None and max_parallel > rec)}

    def settings_view(self):
        st = self.batches.settings
        v = st.values()
        running = next((b["id"] for b in self.batches._batches.values() if b["status"] == "running"), None)
        return {
            "values": v, "sources": st.sources(),
            "spec": {k: {kk: vv for kk, vv in s.items() if kk in ("type", "default", "min", "max", "label", "help", "env")}
                     for k, s in SPEC.items()},
            "readonly": {"mode": "vm (trivy over the EBS Direct API)", "results_dir": str(self.outdir),
                         "upload": self.batches.upload_uri or "off", "accounts_source": self.accounts.kind,
                         "access_token": "required" if self.token else "not set (localhost only)",
                         "settings_file": str(st.path)},
            "memory": self.memory_facts(v["max_parallel"]),
            "database": self.db_view(),
            "running_batch": running,
        }

    def scan_log(self, scan, lines):
        """Last `lines` lines of the scan's trivy.log. Only files inside the results directory are served."""
        outdir = scan.get("outdir")
        try:
            path = (Path(outdir) / "trivy.log").resolve() if outdir else None
            if path is None or not path.is_file() or self.outdir.resolve() not in path.parents:
                raise OSError
            with open(path, "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 512 * 1024))
                text = f.read().decode("utf-8", "replace")
        except OSError:
            raise ApiError(404, "NO_LOG", "no scanner log is available for this scan",
                           "Scans started from the command line or on another machine keep their log there.") from None
        return "\n".join(text.splitlines()[-lines:])

    def _scan(self, scan_id):
        scan = self.store.get_scan(scan_id)
        if not scan:
            raise ApiError(404, "NOT_FOUND", "no such scan")
        return scan

    def amis(self, q):
        wanted = [a for a in (_str(q, "accounts") or "").split(",") if a]
        if not wanted:
            raise ApiError(400, "BAD_REQUEST", "accounts is required (comma-separated account ids)")
        region = _str(q, "region") or self.default_region()
        if not REGION.match(region):
            raise ApiError(400, "BAD_REQUEST", f"bad region: {region[:20]!r}")
        refresh = _flag(q, "refresh")
        rows, errors = [], []

        def load(account_id):
            acct = self.accounts.get(account_id) if ACCOUNT_ID.match(account_id) else None
            if not acct:
                return account_id, None, {"account_id": account_id, "message": "unknown account"}
            if not acct["usable"]:
                return account_id, None, {"account_id": account_id, "message": acct["hint"]}
            try:
                data = self.ami_cache.get((account_id, region), lambda: self.ami_loader(acct, region), refresh)
                name = acct["name"] or acct["profile"] or account_id
                return account_id, [dict(r, account_name=name) for r in data], None
            except Exception as e:  # noqa: BLE001
                err = classify(e, "resolve")
                msg = err.message
                if "SSO" in msg or "Token has expired" in msg or "sso" in msg.lower():
                    err.hint = f"Sign in again: aws sso login --profile {acct['profile']}"
                return account_id, None, {"account_id": account_id, "message": msg[:300], "hint": err.hint}

        with ThreadPoolExecutor(max_workers=4) as pool:
            for _, data, err in pool.map(load, wanted[:20]):
                if err:
                    errors.append(err)
                else:
                    rows.extend(data)
        latest = self.store.latest_for_targets([r["image_id"] for r in rows])
        for r in rows:
            last = latest.get(r["image_id"])
            r["last"] = None if not last else {k: last[k] for k in (
                "scan_id", "status", "started_at", "total", "critical", "high", "medium", "low", "fixable", "os_name")}
        page = inventory.query(rows, q=_str(q, "q"), sort=_str(q, "sort") or "created", desc=_str(q, "dir") != "asc",
                               page=_int(q, "page", 1, 1, 100000), per_page=_int(q, "per_page", 25, 1, 200),
                               only_scannable=_flag(q, "scannable"))
        page["errors"] = errors
        page["region"] = region
        return page


def _hostname(header):
    h = header or ""
    if h.startswith("["):
        return h.split("]")[0] + "]"
    return h.rsplit(":", 1)[0] if ":" in h else h


def _str(q, k):
    v = q.get(k)
    return v[0] if v and v[0] != "" else None


def _flag(q, k):
    return _str(q, k) in ("1", "true", "yes")


def _int(q, k, default, lo, hi):
    try:
        return max(lo, min(hi, int(_str(q, k) or default)))
    except ValueError:
        raise ApiError(400, "BAD_REQUEST", f"{k} must be a number") from None


# --------------------------------------------------------------------------- HTTP
def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ami-scan"
        sys_version = ""

        def log_message(self, fmt, *args):  # keep the console quiet; scans log their own progress
            if os.environ.get("AMI_SCAN_UI_ACCESS_LOG"):
                sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

        def _send(self, status, body, ctype, extra=None):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, status, obj):
            self._send(status, json.dumps(obj, default=str), "application/json")

        def _fail(self, e):
            err = {"code": e.code, "message": e.message, "hint": e.hint}
            if e.fields:
                err["fields"] = e.fields
            self._json(e.status, {"error": err})

        def _check(self, method, is_api):
            host = _hostname(self.headers.get("Host"))
            if host not in app.allowed_hosts:
                raise ApiError(403, "BAD_HOST", f"unexpected Host header {host!r}",
                               "Open http://127.0.0.1:<port> or http://localhost:<port> (0.0.0.0 is not an address "
                               "you can browse to). To reach it by another name, start the server with --allowed-host <name>.")
            if not is_api:
                return
            if app.token and not hmac.compare_digest(self.headers.get("X-Token", ""), app.token):
                raise ApiError(401, "UNAUTHORIZED", "missing or wrong token")
            if method == "POST":
                if self.headers.get("X-Requested-With") != "ami-scan" or \
                        not (self.headers.get("Content-Type") or "").startswith("application/json"):
                    raise ApiError(400, "BAD_REQUEST", "POST needs JSON and X-Requested-With: ami-scan")
                origin = self.headers.get("Origin")
                if origin and urlparse(origin).netloc != self.headers.get("Host"):
                    raise ApiError(403, "BAD_ORIGIN", "cross-origin request refused")

        def _handle(self, method):
            u = urlparse(self.path)
            is_api = u.path.startswith("/api/")
            try:
                self._check(method, is_api)
                if not is_api:
                    if method != "GET" or u.path not in STATIC:
                        raise ApiError(404, "NOT_FOUND", "not found")
                    name, ctype = STATIC[u.path]
                    return self._send(200, (WEB_DIR / name).read_bytes(), ctype)
                body = None
                if method == "POST":
                    n = int(self.headers.get("Content-Length") or 0)
                    if n > MAX_BODY:
                        raise ApiError(413, "TOO_LARGE", "request body too large")
                    try:
                        body = json.loads(self.rfile.read(n) or b"{}")
                    except ValueError:
                        raise ApiError(400, "BAD_REQUEST", "body is not valid JSON") from None
                status, payload = app.route(method, u.path, parse_qs(u.query), body)
                if status == "csv":
                    return self._csv(*payload)
                if status == "text":
                    return self._send(200, payload, "text/plain; charset=utf-8")
                self._json(status, payload)
            except ApiError as e:
                self._fail(e)
            except ScanError as e:
                self._json(400, {"error": e.to_dict()})
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as e:  # noqa: BLE001
                log(f"web: unhandled error on {method} {self.path}: {e!r}")
                try:
                    self._json(500, {"error": {"code": "INTERNAL", "message": "internal error (see server log)"}})
                except OSError:
                    pass

        def _csv(self, filename, rows):
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=["target", "package", "installed", "cve", "severity",
                                                "fixed_version", "status", "title"])
            w.writeheader()
            for r in rows:
                w.writerow(r)
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
            self._send(200, buf.getvalue(), "text/csv; charset=utf-8",
                       {"Content-Disposition": f'attachment; filename="{safe}"'})

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

    return Handler


def build_app(args):
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    store = Store(outdir / "scans.db")
    accounts = Accounts()
    settings = SettingsStore(outdir / "settings.json", cli={
        "max_parallel": args.max_parallel, "max_selection": args.max_selection, "retries": args.retries,
        "scan_timeout_s": args.scan_timeout})
    try:
        conn = Connection()
    except ValueError as e:
        raise ScanError(str(e)) from e
    manager = BatchManager(store, outdir, accounts, settings, upload_uri=args.upload, artifactory_conn=conn)
    return App(outdir, accounts, store, manager, token=args.token, allowed_hosts=args.allowed_host, artifactory_conn=conn)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--outdir", default=os.environ.get("AMI_SCAN_OUTDIR", "scan-results"))
    p.add_argument("--upload", metavar="S3_URI", default=os.environ.get("RESULTS_S3_URI"),
                   help="copy each finished batch to s3://bucket/prefix")
    p.add_argument("--token", default=os.environ.get("AMI_SCAN_UI_TOKEN"), help="shared token (default: $AMI_SCAN_UI_TOKEN)")
    p.add_argument("--allowed-host", action="append", default=[], help="extra Host header name to accept")
    p.add_argument("--max-parallel", type=int)
    p.add_argument("--max-selection", type=int)
    p.add_argument("--retries", type=int)
    p.add_argument("--scan-timeout", type=int)
    a = p.parse_args(argv)

    loopback = a.host in ("127.0.0.1", "localhost", "::1")
    if not loopback and not a.token:
        print("error: listening on a non-local address needs a token. Set AMI_SCAN_UI_TOKEN (or --token).",
              file=sys.stderr)
        return 2
    try:
        app = build_app(a)
    except ScanError as e:
        print(f"error: {e.message}", file=sys.stderr)
        return 2
    server = ThreadingHTTPServer((a.host, a.port), make_handler(app))
    server.daemon_threads = True
    shown = "127.0.0.1" if a.host in ("0.0.0.0", "::") else a.host  # 0.0.0.0 is a bind address, not browsable
    print(f"AMI Scan Console: open http://{shown}:{a.port}  (listening on {a.host}; accounts: {app.accounts.kind}, results: {a.outdir})"
          + ("  token required" if a.token else ""), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("stopping...", flush=True)
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
