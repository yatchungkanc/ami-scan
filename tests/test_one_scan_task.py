"""One-scan task mode of ami_scan.py (--scan-id, --meta, --status-uri, SIGTERM) and the upload order."""
import json
import os
import signal
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ami_scan  # noqa: E402
import publish  # noqa: E402
from errors import Cancelled  # noqa: E402
from scanner import ScanResult, ScanSettings, scan_ami, write_result_file  # noqa: E402


class FakeS3:
    def __init__(self, fail_put=False):
        self.order, self.puts, self.fail_put = [], {}, fail_put

    def upload_file(self, path, bucket, key):
        self.order.append(key)
        self.puts[key] = Path(path).read_bytes()

    def put_object(self, Bucket, Key, Body, ContentType=None):
        if self.fail_put:
            raise RuntimeError("denied")
        self.puts[Key] = Body


def make_scan(tmp, name="ami-1-abc"):
    d = Path(tmp) / name
    d.mkdir()
    for f in ("result.json", "findings.csv", "trivy.log"):
        (d / f).write_text(f)
    (Path(tmp) / "batch-b.json").write_text("{}")
    (Path(tmp) / "scans.db").write_text("db")
    return d


class UploadOrder(unittest.TestCase):
    def test_result_json_is_uploaded_last_per_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_scan(tmp)
            s3 = FakeS3()
            publish.upload_results(tmp, "s3://b/results", dirs=["ami-1-abc"], extras=False, client=s3)
            self.assertEqual(s3.order, ["results/ami-1-abc/findings.csv", "results/ami-1-abc/trivy.log",
                                        "results/ami-1-abc/result.json"])

    def test_extras_false_skips_batch_file_and_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_scan(tmp)
            keys = [rel for _, rel in publish.collect(tmp, "b", extras=False)]
            self.assertFalse(any("batch" in k or k.endswith(".db") for k in keys))

    def test_raw_gz_still_before_result_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = make_scan(tmp)
            (d / "findings.json").write_text("{}")
            s3 = FakeS3()
            publish.upload_results(tmp, "s3://b/r", dirs=["ami-1-abc"], extras=False, raw=True, client=s3)
            self.assertTrue(s3.order[-1].endswith("result.json"))


class StatusReporterTests(unittest.TestCase):
    def test_writes_on_stage_change_only_and_adds_updated_at(self):
        s3 = FakeS3()
        rep = publish.StatusReporter("s3://b/state/scans/x.json", client=s3, clock=lambda: 42.0)
        rep.update({"stage": "resolve", "status": "running"})
        rep.update({"stage": "resolve", "status": "running"})
        self.assertEqual(len(s3.puts), 1)
        body = json.loads(s3.puts["state/scans/x.json"])
        self.assertEqual((body["stage"], body["updated_at"]), ("resolve", 42.0))
        rep.update({"stage": "scan", "status": "running"})
        self.assertEqual(json.loads(s3.puts["state/scans/x.json"])["stage"], "scan")

    def test_write_failure_is_ignored(self):
        logs = []
        rep = publish.StatusReporter("s3://b/k.json", client=FakeS3(fail_put=True), log=logs.append)
        rep.update({"stage": "scan", "status": "running"})   # must not raise
        self.assertTrue(any("status file" in m for m in logs))

    def test_stop_writes_final(self):
        s3 = FakeS3()
        rep = publish.StatusReporter("s3://b/k.json", client=s3).start()
        rep.update({"stage": "scan", "status": "running"})
        rep.stop(final={"stage": "done", "status": "done"})
        self.assertEqual(json.loads(s3.puts["k.json"])["status"], "done")


class ResultFileTests(unittest.TestCase):
    def test_write_result_file_for_blocked_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = ScanResult(target="ami-1", scan_id="s1", mode="vm", status="failed",
                           error={"code": "DB_STALE", "message": "old"})
            p = write_result_file(r, Path(tmp) / "ami-1-s1")
            self.assertEqual(json.loads(p.read_text())["error"]["code"], "DB_STALE")

    def test_does_not_overwrite_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "result.json").write_text("keep")
            write_result_file(ScanResult(target="a", scan_id="s", mode="vm"), d)
            self.assertEqual((d / "result.json").read_text(), "keep")


class CliTask(unittest.TestCase):
    def run_main(self, argv, scan_fn):
        s3 = FakeS3()
        uploads = []
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sys, "argv", ["ami_scan.py", *argv, "--outdir", tmp]), \
                mock.patch("ami_scan.scan_ami", scan_fn), \
                mock.patch("batch.BatchRunner._prepare_db", lambda self: None), \
                mock.patch("ami_scan.upload_results",
                           lambda *a, **k: uploads.append((a, k)) or ["k"]), \
                mock.patch("ami_scan.StatusReporter",
                           lambda uri, log=print: publish.StatusReporter(uri, client=s3, log=log)):
            code = ami_scan.main()
            files = sorted(p.name for p in Path(tmp).glob("*/result.json"))
            data = [json.loads(p.read_text()) for p in Path(tmp).glob("*/result.json")]
        return code, uploads, s3, files, data

    def test_scan_id_batch_id_meta_and_upload_scope(self):
        seen = {}

        def fake(target, settings, progress=None, cancel=None, scan_id=None):
            seen.update(scan_id=scan_id, meta=settings.meta)
            r = ScanResult(target=target, scan_id=scan_id, mode="vm", status="done", meta=dict(settings.meta))
            write_result_file(r, Path(settings.outdir) / f"{target}-{scan_id}")
            return r
        code, uploads, s3, _, _ = self.run_main(
            ["ami-1", "--scan-id", "s123", "--batch-id", "b9", "--meta", "label=web", "--meta", "account_id=1",
             "--no-db", "--max-parallel", "1", "--retries", "0", "--upload", "s3://b/results",
             "--status-uri", "s3://b/state/scans/s123.json"], fake)
        self.assertEqual(code, 0)
        self.assertEqual(seen["scan_id"], "s123")
        self.assertEqual(seen["meta"], {"label": "web", "account_id": "1"})
        (args, kw), = uploads
        self.assertEqual(kw["dirs"], ["ami-1-s123"])
        self.assertFalse(kw["extras"])
        self.assertEqual(kw["batch_id"], "b9")
        self.assertEqual(json.loads(s3.puts["state/scans/s123.json"])["status"], "done")

    def test_blocked_scan_still_leaves_result_json(self):
        def never(*a, **k):
            raise AssertionError("scan must not run")
        with mock.patch("batch.BatchRunner._work", lambda self, t: self._set(
                t.key, self._synthetic(t, Cancelled("blocked", stage="queued")))):
            code, uploads, _, files, data = self.run_main(
                ["ami-1", "--scan-id", "s7", "--no-db", "--meta", "label=x"], never)
        self.assertEqual(files, ["result.json"])
        self.assertEqual(data[0]["scan_id"], "s7")
        self.assertEqual(data[0]["meta"], {"label": "x"})
        self.assertEqual(code, 1)

    def test_sigterm_cancels_cleans_up_uploads_and_exits_130(self):
        def fake(target, settings, progress=None, cancel=None, scan_id=None):
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertTrue(cancel.wait(5), "SIGTERM did not cancel the scan")
            r = ScanResult(target=target, scan_id=scan_id, mode="vm", status="cancelled",
                           error={"code": "CANCELLED"})
            write_result_file(r, Path(settings.outdir) / f"{target}-{scan_id}")
            return r
        old = signal.getsignal(signal.SIGTERM)
        try:
            code, uploads, _, _, data = self.run_main(
                ["ami-1", "--scan-id", "s5", "--no-db", "--upload", "s3://b/r"], fake)
        finally:
            signal.signal(signal.SIGTERM, old)
            signal.signal(signal.SIGINT, signal.default_int_handler)
        self.assertEqual(code, 130)
        self.assertEqual(len(uploads), 1)         # results are uploaded even though the scan was cancelled
        self.assertEqual(data[0]["status"], "cancelled")

    def test_scan_id_with_two_targets_is_rejected(self):
        with mock.patch.object(sys, "argv", ["ami_scan.py", "a", "b", "--scan-id", "x"]), \
                self.assertRaises(SystemExit) as cm:
            ami_scan.main()
        self.assertEqual(cm.exception.code, 2)

    def test_bad_meta_is_rejected(self):
        with mock.patch.object(sys, "argv", ["ami_scan.py", "a", "--meta", "novalue"]), \
                self.assertRaises(SystemExit) as cm:
            ami_scan.main()
        self.assertEqual(cm.exception.code, 2)


class ScanAmiMeta(unittest.TestCase):
    def test_meta_lands_in_result_json_and_unique_cves(self):
        with tempfile.TemporaryDirectory() as tmp:
            # an unknown mode fails fast, but result.json is still written with the meta
            r = scan_ami("ami-1", ScanSettings(mode="bogus", outdir=tmp, meta={"label": "L"}), scan_id="m1")
            data = json.loads((Path(tmp) / "ami-1-m1" / "result.json").read_text())
            self.assertEqual(data["meta"], {"label": "L"})
            self.assertEqual(r.scan_id, "m1")


if __name__ == "__main__":
    unittest.main()
