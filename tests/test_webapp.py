"""Web API tests: real HTTP server on a random port, fake accounts/AMIs/scans (no AWS, no trivy)."""
import csv
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import webapp  # noqa: E402
from accounts import Accounts  # noqa: E402
from scanner import ScanResult  # noqa: E402
from settings import SettingsStore  # noqa: E402
from store import Store  # noqa: E402

ACCTS = [
    {"id": "111111111111", "name": "dev", "profile": "dev-admin", "region": "eu-west-1", "usable": True, "hint": None},
    {"id": "222222222222", "name": "", "profile": "prod-ro", "region": None, "usable": True, "hint": None},
    {"id": "333333333333", "name": "noprofile", "profile": None, "region": None, "usable": False, "hint": "run aws configure sso"},
]


class FakeAccounts(Accounts):
    def __init__(self):
        super().__init__("test")

    def _load(self):
        return [dict(a) for a in ACCTS]

    def session(self, account_id, region):
        return None


def make_amis(acct, region):
    if acct["id"] == "222222222222":
        raise PermissionError("denied by fake")
    out = []
    for i in range(30):
        out.append({"image_id": f"ami-{i:017x}", "account_id": acct["id"], "region": region, "name": f"img-{i:02d}",
                    "description": "", "created": f"2026-01-{i + 1:02d}T00:00:00.000Z", "arch": "x86_64",
                    "platform": "Linux/UNIX", "state": "available", "snapshot_id": f"snap-{i}", "size_gb": 8 + i,
                    "encrypted": i % 5 == 0, "scannable": i != 7, "unscannable_reason": None if i != 7 else "instance-store"})
    return out


class Fixture:
    """One server per test class; scan behaviour controlled through self.gate."""

    def __init__(self, token=None, max_selection=10, max_parallel=2):
        self.tmp = tempfile.TemporaryDirectory()
        self.outdir = Path(self.tmp.name)
        self.gate = threading.Event()
        self.gate.set()
        self.fail_ids = set()
        store = Store(self.outdir / "scans.db")
        self.settings = SettingsStore(self.outdir / "settings.json", env={}, cli={
            "max_parallel": max_parallel, "max_selection": max_selection, "retries": 0, "retry_backoff_s": 0,
            "prime_trivy_db": False})
        mgr = webapp.BatchManager(store, self.outdir, FakeAccounts(), self.settings, scan_fn=self.scan)
        self.app = webapp.App(self.outdir, mgr.accounts, store, mgr, token=token, ami_loader=make_amis)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), webapp.make_handler(self.app))
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.port}"

    def scan(self, target, settings, progress=None, cancel=None):
        r = ScanResult(target=target, scan_id=f"s{abs(hash((target, time.time()))) % 10**7:07d}x",
                       mode="vm", status="running", stage="scan", pct=50, started_at=time.time())
        if progress:
            progress(r)
        while not self.gate.wait(0.02):
            if cancel is not None and cancel.is_set():
                r.status, r.stage, r.finished_at = "cancelled", "done", time.time()
                r.error = {"code": "CANCELLED", "message": "scan cancelled", "retryable": False}
                return r
        d = Path(settings.outdir) / f"{target}-{r.scan_id}"
        d.mkdir(parents=True, exist_ok=True)
        r.outdir = str(d)
        (d / "trivy.log").write_text("".join(f"fake trivy log line {i}\n" for i in range(500)))
        if target in self.fail_ids:
            r.status, r.stage, r.finished_at = "failed", "scan", time.time()
            r.error = {"code": "ACCESS_DENIED", "message": "nope", "retryable": False, "hint": "fix IAM"}
            return r
        rows = [("CVE-1", "kernel", "CRITICAL", "2"), ("CVE-2", "openssl", "HIGH", ""), ("CVE-3", "bash", "LOW", "")]
        with open(d / "findings.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["target", "package", "installed", "cve", "severity", "fixed_version", "status", "title"])
            for cve, pkg, sev, fix in rows:
                w.writerow(["t", pkg, "1", cve, sev, fix, "fixed" if fix else "affected", cve + " <b>title</b>"])
        r.status, r.stage, r.pct, r.finished_at = "done", "done", 100, time.time()
        r.counts = {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "UNKNOWN": 0}
        r.fixable = {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        r.total, r.os = 3, {"family": "redhat", "name": "8.10"}
        return r

    def close(self):
        self.gate.set()
        self.server.shutdown()
        self.server.server_close()
        self.app.store.close()
        self.tmp.cleanup()

    def call(self, method, path, body=None, headers=None, raw=False):
        h = {"X-Requested-With": "ami-scan", "Content-Type": "application/json"} if method == "POST" else {}
        h.update(headers or {})
        req = urllib.request.Request(self.base + path, method=method, headers=h,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = resp.read()
                return resp.status, (data.decode() if raw else json.loads(data)), resp.headers
        except urllib.error.HTTPError as e:
            data = e.read()
            e.close()
            return e.code, (data.decode() if raw else json.loads(data)), e.headers

    def wait_done(self, batch_id, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            _, b, _ = self.call("GET", f"/api/batches/{batch_id}")
            if b["status"] != "running":
                return b
            time.sleep(0.05)
        raise AssertionError("batch did not finish")


def targets(*ids, account="111111111111"):
    return [{"image_id": i, "account_id": account, "region": "eu-west-1", "label": "<script>x</script>"} for i in ids]


A0, A1, A2, A3 = (f"ami-{i:017x}" for i in range(4))


class Basics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = Fixture()

    @classmethod
    def tearDownClass(cls):
        cls.f.close()

    def test_config_and_accounts(self):
        s, c, _ = self.f.call("GET", "/api/config")
        self.assertEqual((s, c["max_parallel"], c["max_selection"]), (200, 2, 10))
        s, a, _ = self.f.call("GET", "/api/accounts")
        self.assertEqual([x["id"] for x in a["accounts"]], ["111111111111", "222222222222", "333333333333"])

    def test_security_headers_and_static(self):
        s, body, h = self.f.call("GET", "/", raw=True)
        self.assertEqual(s, 200)
        self.assertIn("script-src 'self'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self.f.call("GET", "/app.js", raw=True)[0], 200)
        self.assertEqual(self.f.call("GET", "/../webapp.py", raw=True)[0], 404)
        self.assertEqual(self.f.call("GET", "/nope")[0], 404)

    def test_bad_host_is_refused(self):
        s, e, _ = self.f.call("GET", "/api/config", headers={"Host": "evil.example.com"})
        self.assertEqual((s, e["error"]["code"]), (403, "BAD_HOST"))
        s, e, _ = self.f.call("GET", "/api/config", headers={"Host": "0.0.0.0:8080"})
        self.assertEqual(s, 403)
        self.assertIn("0.0.0.0", e["error"]["message"])
        self.assertIn("127.0.0.1", e["error"]["hint"])
        self.assertEqual(self.f.call("GET", "/api/config", headers={"Host": "localhost:8080"})[0], 200)
        self.assertEqual(self.f.call("GET", "/api/config", headers={"Host": "127.0.0.1:8080"})[0], 200)
        self.assertEqual(self.f.call("GET", "/api/config", headers={"Host": "[::1]:8080"})[0], 200)

    def test_post_needs_json_header_and_same_origin(self):
        s, e, _ = self.f.call("POST", "/api/batches", {"targets": []}, headers={"X-Requested-With": "x"})
        self.assertEqual(s, 400)
        s, e, _ = self.f.call("POST", "/api/batches", {"targets": []}, headers={"Origin": "http://evil.example.com"})
        self.assertEqual((s, e["error"]["code"]), (403, "BAD_ORIGIN"))
        s, e, _ = self.f.call("POST", "/api/batches", {"targets": []}, headers={"Content-Type": "text/plain"})
        self.assertEqual(s, 400)

    def test_amis_default_order_is_newest_first_and_pages(self):
        s, p, _ = self.f.call("GET", "/api/amis?accounts=111111111111&region=eu-west-1&per_page=10")
        self.assertEqual((p["total"], p["pages"], len(p["rows"])), (30, 3, 10))
        self.assertEqual(p["rows"][0]["name"], "img-29")
        s, p3, _ = self.f.call("GET", "/api/amis?accounts=111111111111&per_page=10&page=3")
        self.assertEqual(p3["rows"][-1]["name"], "img-00")

    def test_amis_sort_filter_and_unscannable(self):
        s, p, _ = self.f.call("GET", "/api/amis?accounts=111111111111&sort=name&dir=asc&per_page=5")
        self.assertEqual([r["name"] for r in p["rows"]], [f"img-0{i}" for i in range(5)])
        s, p, _ = self.f.call("GET", "/api/amis?accounts=111111111111&q=img-07")
        self.assertEqual((p["total"], p["rows"][0]["scannable"]), (1, False))
        s, p, _ = self.f.call("GET", "/api/amis?accounts=111111111111&scannable=1&per_page=200")
        self.assertEqual(p["total"], 29)
        s, p, _ = self.f.call("GET", "/api/amis?accounts=111111111111&sort=name;DROP&per_page=3")
        self.assertEqual(s, 200)

    def test_amis_reports_per_account_errors_but_keeps_the_rest(self):
        s, p, _ = self.f.call("GET", "/api/amis?accounts=111111111111,222222222222,333333333333&per_page=200")
        self.assertEqual(p["total"], 30)
        msgs = {e["account_id"]: e["message"] for e in p["errors"]}
        self.assertIn("denied by fake", msgs["222222222222"])
        self.assertIn("aws configure sso", msgs["333333333333"])

    def test_amis_validation(self):
        self.assertEqual(self.f.call("GET", "/api/amis")[0], 400)
        self.assertEqual(self.f.call("GET", "/api/amis?accounts=111111111111&region=../x")[0], 400)
        self.assertEqual(self.f.call("GET", "/api/amis?accounts=111111111111&page=abc")[0], 400)


class Token(unittest.TestCase):
    def test_token_is_required_for_api_not_for_page(self):
        f = Fixture(token="s3cret")
        try:
            self.assertEqual(f.call("GET", "/api/config")[0], 401)
            self.assertEqual(f.call("GET", "/api/config", headers={"X-Token": "wrong"})[0], 401)
            self.assertEqual(f.call("GET", "/api/config", headers={"X-Token": "s3cret"})[0], 200)
            self.assertEqual(f.call("GET", "/", raw=True)[0], 200)
        finally:
            f.close()


class Batches(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def tearDown(self):
        self.f.close()

    def test_batch_runs_records_history_and_findings(self):
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0, A1)})
        self.assertEqual(s, 201)
        done = self.f.wait_done(b["id"])
        self.assertEqual(done["counts"], {"done": 2})
        self.assertEqual(done["upload"]["state"], "off")
        sid = done["items"][0]["result"]["scan_id"]
        s, scans, _ = self.f.call("GET", "/api/scans?sort=target&dir=asc")
        self.assertEqual(scans["total"], 2)
        row = scans["rows"][0]
        self.assertEqual((row["account_id"], row["region"], row["batch_id"]), ("111111111111", "eu-west-1", b["id"]))
        s, scan, _ = self.f.call("GET", f"/api/scans/{sid}")
        self.assertEqual(scan["top_packages"][0]["package"], "kernel")
        self.assertEqual(len(scan["history"]), 1)
        s, fnd, _ = self.f.call("GET", f"/api/scans/{sid}/findings?severity=HIGH")
        self.assertEqual((fnd["total"], fnd["rows"][0]["cve"]), (1, "CVE-2"))
        s, fnd, _ = self.f.call("GET", f"/api/scans/{sid}/findings?fixable=1")
        self.assertEqual(fnd["total"], 1)
        s, fnd, _ = self.f.call("GET", f"/api/scans/{sid}/findings?sort=cve&dir=desc")
        self.assertEqual(fnd["rows"][0]["cve"], "CVE-3")
        s, text, h = self.f.call("GET", f"/api/scans/{sid}/findings.csv", raw=True)
        self.assertEqual(s, 200)
        self.assertIn("attachment", h["Content-Disposition"])
        self.assertEqual(len(text.strip().splitlines()), 4)

    def test_amis_show_last_scan(self):
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0)})
        self.f.wait_done(b["id"])
        s, p, _ = self.f.call("GET", "/api/amis?accounts=111111111111&q=" + A0)
        self.assertEqual(p["rows"][0]["last"]["status"], "done")
        self.assertEqual(p["rows"][0]["last"]["critical"], 1)
        s, p, _ = self.f.call("GET", "/api/amis?accounts=111111111111&sort=last_scanned&per_page=1")
        self.assertEqual(p["rows"][0]["image_id"], A0)

    def test_limits_and_validation(self):
        f = Fixture(max_selection=3)
        try:
            s, e, _ = f.call("POST", "/api/batches", {"targets": targets(A0, A1, A2, A3)})
            self.assertEqual((s, e["error"]["code"]), (400, "LIMIT_EXCEEDED"))
        finally:
            f.close()
        bad = [targets("ami-xyz"), targets(A0, account="12"), [{"image_id": A0, "account_id": "111111111111", "region": "x y"}],
               targets(A0, account="999999999999"), targets(A0, account="333333333333"), [], "nope"]
        for t in bad:
            s, e, _ = self.f.call("POST", "/api/batches", {"targets": t})
            self.assertEqual(s, 400, t)
        self.assertEqual(self.f.call("GET", "/api/batches")[1]["batches"], [])

    def test_only_one_batch_at_a_time_and_cancel(self):
        self.f.gate.clear()
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0, A1)})
        self.assertEqual(s, 201)
        s, e, _ = self.f.call("POST", "/api/batches", {"targets": targets(A2)})
        self.assertEqual((s, e["error"]["code"]), (409, "BATCH_RUNNING"))
        time.sleep(0.2)
        s, c, _ = self.f.call("POST", f"/api/batches/{b['id']}/cancel", {})
        self.assertEqual(s, 200)
        done = self.f.wait_done(b["id"])
        self.assertEqual(done["status"], "cancelled")
        self.assertEqual(set(done["counts"]), {"cancelled"})
        s, b2, _ = self.f.call("POST", "/api/batches", {"targets": targets(A2)})  # slot is free again
        self.assertEqual(s, 201)

    def test_failed_scan_is_isolated_and_recorded(self):
        self.f.fail_ids.add(A1)
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0, A1)})
        done = self.f.wait_done(b["id"])
        self.assertEqual(done["counts"], {"done": 1, "failed": 1})
        s, scans, _ = self.f.call("GET", "/api/scans?status=failed")
        self.assertEqual(scans["rows"][0]["error"]["code"], "ACCESS_DENIED")

    def test_scanner_log_is_served_as_text_and_only_from_the_results_dir(self):
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0)})
        done = self.f.wait_done(b["id"])
        sid = done["items"][0]["result"]["scan_id"]
        s, text, h = self.f.call("GET", f"/api/scans/{sid}/log?lines=3", raw=True)
        self.assertEqual(s, 200)
        self.assertTrue(h["Content-Type"].startswith("text/plain"))
        self.assertEqual(text.splitlines(), [f"fake trivy log line {i}" for i in (497, 498, 499)])
        self.f.app.store.ingest({"target": "ami-evil", "scan_id": "evil", "status": "failed", "outdir": "/etc"})
        s, e, _ = self.f.call("GET", "/api/scans/evil/log")
        self.assertEqual((s, e["error"]["code"]), (404, "NO_LOG"))
        self.f.app.store.ingest({"target": "ami-nolog", "scan_id": "nolog", "status": "failed"})
        self.assertEqual(self.f.call("GET", "/api/scans/nolog/log")[0], 404)

    def test_live_progress_is_visible_while_running(self):
        self.f.gate.clear()
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0)})
        time.sleep(0.3)
        s, live, _ = self.f.call("GET", f"/api/batches/{b['id']}")
        self.assertEqual(live["status"], "running")
        self.assertEqual(live["items"][0]["result"]["status"], "running")
        self.f.gate.set()
        self.f.wait_done(b["id"])

    def test_scans_paging_sort_and_unknown_ids(self):
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0, A1, A2)})
        self.f.wait_done(b["id"])
        s, p, _ = self.f.call("GET", "/api/scans?per_page=2&page=2&sort=target&dir=asc")
        self.assertEqual((p["total"], len(p["rows"]), p["rows"][0]["target"]), (3, 1, A2))
        s, p, _ = self.f.call("GET", "/api/scans?sort=x;DROP+TABLE+scans")
        self.assertEqual(s, 200)
        self.assertEqual(self.f.call("GET", "/api/scans/nope")[0], 404)
        self.assertEqual(self.f.call("GET", "/api/batches/deadbeef")[0], 404)
        self.assertEqual(self.f.call("GET", "/api/scans/..%2f..%2fetc")[0], 404)


class SettingsApi(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def tearDown(self):
        self.f.close()

    def post(self, values):
        return self.f.call("POST", "/api/settings", {"values": values})

    def test_view_lists_values_sources_spec_and_readonly_facts(self):
        s, v, _ = self.f.call("GET", "/api/settings")
        self.assertEqual(s, 200)
        self.assertEqual((v["values"]["max_parallel"], v["sources"]["max_parallel"]), (2, "command line"))
        self.assertEqual(v["sources"]["scan_timeout_s"], "default")
        self.assertEqual(v["spec"]["max_parallel"]["max"], 16)
        self.assertIn("label", v["spec"]["retries"])
        self.assertEqual(v["readonly"]["upload"], "off")
        self.assertIn("results_dir", v["readonly"])
        self.assertNotIn("token", json.dumps(v).lower().replace("access_token", ""))

    def test_saving_changes_apply_to_the_next_batch_and_persist(self):
        s, v, _ = self.post({"max_selection": 2, "retries": 3, "default_region": "eu-west-2"})
        self.assertEqual(s, 200)
        self.assertEqual((v["values"]["max_selection"], v["sources"]["max_selection"]), (2, "saved"))
        cfg = self.f.call("GET", "/api/config")[1]
        self.assertEqual((cfg["max_selection"], cfg["default_region"]), (2, "eu-west-2"))
        s, e, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0, A1, A2)})
        self.assertEqual((s, e["error"]["code"]), (400, "LIMIT_EXCEEDED"))
        self.assertEqual(self.f.call("GET", "/api/amis?accounts=111111111111&per_page=1")[1]["region"], "eu-west-2")
        saved = json.loads((self.f.outdir / "settings.json").read_text())
        self.assertEqual(saved["values"]["max_selection"], 2)

    def test_invalid_values_get_field_messages_and_change_nothing(self):
        s, e, _ = self.post({"max_parallel": 99, "retries": "x", "nope": 1})
        self.assertEqual((s, e["error"]["code"]), (400, "INVALID_SETTING"))
        self.assertEqual(set(e["error"]["fields"]), {"max_parallel", "retries", "nope"})
        self.assertIn("between 1 and 16", e["error"]["fields"]["max_parallel"])
        self.assertEqual(self.f.call("GET", "/api/settings")[1]["values"]["max_parallel"], 2)
        self.assertFalse((self.f.outdir / "settings.json").exists())
        self.assertEqual(self.f.call("POST", "/api/settings", {"values": "bad"})[0], 400)
        self.assertEqual(self.f.call("POST", "/api/settings", {})[0], 400)

    def test_null_clears_one_override_and_reset_clears_all(self):
        self.post({"retries": 4, "max_selection": 7})
        s, v, _ = self.post({"retries": None})
        self.assertEqual((v["values"]["retries"], v["sources"]["retries"]), (0, "command line"))
        s, v, _ = self.f.call("POST", "/api/settings/reset", {})
        self.assertEqual((v["values"]["max_selection"], v["sources"]["max_selection"]), (10, "command line"))
        self.assertFalse((self.f.outdir / "settings.json").exists())

    def test_a_running_batch_keeps_the_settings_it_started_with(self):
        self.f.gate.clear()
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0, A1)})
        self.post({"max_parallel": 1})
        s, live, _ = self.f.call("GET", f"/api/batches/{b['id']}")
        self.assertEqual(live["max_parallel"], 2)
        self.assertEqual(self.f.call("GET", "/api/settings")[1]["running_batch"], b["id"])
        self.f.gate.set()
        self.f.wait_done(b["id"])

    def test_settings_writes_need_the_json_header(self):
        s, e, _ = self.f.call("POST", "/api/settings", {"values": {"retries": 2}}, headers={"X-Requested-With": "x"})
        self.assertEqual(s, 400)
        s, e, _ = self.f.call("POST", "/api/settings", {"values": {"retries": 2}}, headers={"Origin": "http://evil.example"})
        self.assertEqual(s, 403)

    def test_memory_panel_uses_the_largest_measured_peak(self):
        mem = self.f.call("GET", "/api/config")[1]["memory"]
        self.assertIsNone(mem["peak_mb"])
        self.assertFalse(mem["too_many"])
        self.f.app.store.ingest({"target": "ami-big", "scan_id": "big1", "status": "done", "peak_mem_mb": 10_000_000,
                                 "started_at": time.time()})
        mem = self.f.call("GET", "/api/config")[1]["memory"]
        self.assertEqual((mem["peak_mb"], mem["recommended_parallel"], mem["too_many"]), (10_000_000, 1, True))
        self.assertTrue(self.f.call("GET", "/api/settings")[1]["memory"]["too_many"])
        self.post({"max_parallel": 1})
        self.assertFalse(self.f.call("GET", "/api/config")[1]["memory"]["too_many"])


class DatabasePanel(unittest.TestCase):
    STATUS = {"trivy_version": "9.9.9", "cache_dir": "/c", "max_age_h": 48, "state": "fresh", "message": "",
              "db": {"version": 2, "updated_at": "2026-11-26T07:00:00+00:00", "next_update": "2026-11-27T07:00:00+00:00",
                     "downloaded_at": "2026-11-26T08:00:00+00:00", "age_h": 5.0}, "java_db": None}

    def setUp(self):
        self.f = Fixture()
        p = mock.patch.object(webapp.trivydb, "status", side_effect=lambda **kw: dict(self.STATUS, max_age_h=kw.get("max_age_h")))
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        self.f.close()

    def test_db_endpoint_and_settings_view_show_when_it_was_built(self):
        s, d, _ = self.f.call("GET", "/api/db")
        self.assertEqual(s, 200)
        self.assertEqual((d["trivy_version"], d["state"], d["db"]["updated_at"][:10]), ("9.9.9", "fresh", "2026-11-26"))
        self.assertIsNone(d["last_check"])
        self.assertEqual(self.f.call("GET", "/api/settings")[1]["database"]["db"]["next_update"][:10], "2026-11-27")

    def test_age_limit_is_a_setting_and_reaches_the_status_call(self):
        s, v, _ = self.f.call("POST", "/api/settings", {"values": {"db_max_age_h": 12}})
        self.assertEqual(s, 200)
        self.assertEqual(self.f.call("GET", "/api/db")[1]["max_age_h"], 12)
        s, e, _ = self.f.call("POST", "/api/settings", {"values": {"db_max_age_h": 100000}})
        self.assertEqual(s, 400)

    def test_refresh_runs_prime_and_remembers_the_result(self):
        prime = {"download_error": None, "canary": {"ok": True, "message": "canary found 12 known vulnerabilities"}}
        with mock.patch.object(webapp.trivydb, "prime", return_value=prime) as p:
            s, d, _ = self.f.call("POST", "/api/db/refresh", {})
        self.assertEqual(s, 200)
        p.assert_called_once_with(48)
        self.assertTrue(d["last_check"]["canary"]["ok"])
        self.assertIsNone(d["last_check"]["download_error"])

    def test_refresh_is_refused_while_a_batch_runs(self):
        self.f.gate.clear()
        s, b, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0)})
        self.assertEqual(s, 201)
        with mock.patch.object(webapp.trivydb, "prime") as p:
            s, e, _ = self.f.call("POST", "/api/db/refresh", {})
        self.assertEqual((s, e["error"]["code"]), (409, "BATCH_RUNNING"))
        p.assert_not_called()
        self.f.gate.set()
        self.f.wait_done(b["id"])

    def test_batches_are_refused_while_a_refresh_runs(self):
        self.assertTrue(self.f.app.batches._db_lock.acquire(blocking=False))
        try:
            s, e, _ = self.f.call("POST", "/api/batches", {"targets": targets(A0)})
            self.assertEqual((s, e["error"]["code"]), (409, "DB_REFRESHING"))
            self.assertTrue(self.f.call("GET", "/api/db")[1]["refreshing"])
        finally:
            self.f.app.batches._db_lock.release()

    def test_scan_detail_includes_trivy_and_db_provenance(self):
        self.f.app.store.ingest({"target": "ami-p", "scan_id": "prov1", "status": "done", "started_at": time.time(),
                                 "trivy_version": "9.9.9", "db_updated_at": "2026-11-26T07:00:00+00:00"})
        d = self.f.call("GET", "/api/scans/prov1")[1]
        self.assertEqual((d["trivy_version"], d["db_updated_at"][:10]), ("9.9.9", "2026-11-26"))


if __name__ == "__main__":
    unittest.main()
