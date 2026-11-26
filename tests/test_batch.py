"""Offline tests: fake scan functions stand in for AWS and trivy.  Run: python -m unittest discover -s tests"""
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from botocore.exceptions import ClientError  # noqa: E402

import scanner  # noqa: E402
from batch import BatchRunner, BatchSettings, Target  # noqa: E402
from errors import (AccessError, Cancelled, LimitError, ScanError, ScannerError,  # noqa: E402
                    TargetError, ThrottledError, classify)
from scanner import ScanResult, ScanSettings  # noqa: E402


def ok(target, settings, progress=None, cancel=None):
    r = ScanResult(target=target, scan_id="x", mode=settings.mode, status="done", started_at=time.time())
    r.finished_at = time.time()
    return r


def cfg(**kw):
    kw.setdefault("prime_trivy_db", False)
    kw.setdefault("retry_backoff_s", 0)
    return BatchSettings(**kw)


class Classify(unittest.TestCase):
    def client_error(self, code, msg="m"):
        return ClientError({"Error": {"Code": code, "Message": msg}}, "Op")

    def test_codes(self):
        self.assertIsInstance(classify(self.client_error("InvalidAMIID.NotFound"), "resolve"), TargetError)
        self.assertIsInstance(classify(self.client_error("UnauthorizedOperation"), "resolve"), AccessError)
        t = classify(self.client_error("ThrottlingException"), "scan")
        self.assertIsInstance(t, ThrottledError)
        self.assertTrue(t.retryable)

    def test_kms_hint(self):
        e = classify(self.client_error("AccessDeniedException", "kms:Decrypt denied on key"), "scan")
        self.assertIsInstance(e, AccessError)
        self.assertIn("customer-managed", e.hint)

    def test_missing_trivy(self):
        e = classify(FileNotFoundError(2, "No such file", "trivy"), "scan")
        self.assertIsInstance(e, ScannerError)
        self.assertIn("trivy", e.hint)

    def test_unknown_exception_still_classified(self):
        e = classify(ZeroDivisionError("boom"), "parse")
        self.assertIsInstance(e, ScanError)
        self.assertEqual(e.stage, "parse")


class Limits(unittest.TestCase):
    def test_selection_limit(self):
        with self.assertRaises(LimitError):
            BatchRunner([f"ami-{i}" for i in range(11)], ScanSettings(), cfg(), scan_fn=ok)

    def test_duplicates_collapse_and_limit_counts_unique(self):
        r = BatchRunner(["ami-1", "ami-1", "ami-2"], ScanSettings(), cfg(max_selection=2), scan_fn=ok)
        self.assertEqual(len(r.targets), 2)

    def test_empty(self):
        with self.assertRaises(LimitError):
            BatchRunner(["", "  "], ScanSettings(), cfg(), scan_fn=ok)

    def test_bad_parallel(self):
        with self.assertRaises(LimitError):
            BatchRunner(["ami-1"], ScanSettings(), cfg(max_parallel=0), scan_fn=ok)


class Parallelism(unittest.TestCase):
    def test_never_exceeds_cap_and_uses_it(self):
        lock, state = threading.Lock(), {"now": 0, "peak": 0}

        def slow(target, settings, progress=None, cancel=None):
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.15)
            with lock:
                state["now"] -= 1
            return ok(target, settings)

        with tempfile.TemporaryDirectory() as d:
            res = BatchRunner([f"ami-{i}" for i in range(10)], ScanSettings(outdir=d),
                              cfg(max_parallel=4), scan_fn=slow).run()
        self.assertEqual(len(res), 10)
        self.assertTrue(all(r.status == "done" for r in res))
        self.assertEqual(state["peak"], 4)

    def test_ec2_devices_unique_among_concurrent_scans(self):
        lock, in_use, clashes = threading.Lock(), set(), []

        def fn(target, settings, progress=None, cancel=None):
            with lock:
                if settings.device in in_use:
                    clashes.append(settings.device)
                in_use.add(settings.device)
            time.sleep(0.1)
            with lock:
                in_use.discard(settings.device)
            return ok(target, settings)

        with tempfile.TemporaryDirectory() as d:
            BatchRunner([f"ami-{i}" for i in range(8)], ScanSettings(mode="ec2", outdir=d),
                        cfg(max_parallel=4), scan_fn=fn).run()
        self.assertEqual(clashes, [])


class FailureIsolation(unittest.TestCase):
    def test_one_failure_does_not_stop_others(self):
        def fn(target, settings, progress=None, cancel=None):
            if target == "ami-bad":
                r = ScanResult(target=target, scan_id="x", mode="vm", status="failed")
                r.error = AccessError("denied", stage="scan").to_dict()
                return r
            return ok(target, settings)

        with tempfile.TemporaryDirectory() as d:
            res = BatchRunner(["ami-1", "ami-bad", "ami-2"], ScanSettings(outdir=d), cfg(), scan_fn=fn).run()
        self.assertEqual([r.status for r in res], ["done", "failed", "done"])

    def test_scan_fn_that_raises_is_trapped(self):
        def fn(target, settings, progress=None, cancel=None):
            if target == "ami-1":
                raise RuntimeError("bug in scan function")
            return ok(target, settings)

        with tempfile.TemporaryDirectory() as d:
            res = BatchRunner(["ami-1", "ami-2"], ScanSettings(outdir=d), cfg(), scan_fn=fn).run()
        self.assertEqual(res[0].status, "failed")
        self.assertIn("bug in scan function", res[0].error["message"])
        self.assertEqual(res[1].status, "done")

    def test_scan_fn_returning_garbage_is_trapped(self):
        with tempfile.TemporaryDirectory() as d:
            res = BatchRunner(["ami-1"], ScanSettings(outdir=d), cfg(), scan_fn=lambda *a, **k: None).run()
        self.assertEqual(res[0].status, "failed")

    def test_broken_on_update_does_not_break_batch(self):
        def boom(_):
            raise ValueError("ui exploded")

        with tempfile.TemporaryDirectory() as d:
            res = BatchRunner(["ami-1"], ScanSettings(outdir=d), cfg(), scan_fn=ok, on_update=boom).run()
        self.assertEqual(res[0].status, "done")


class Retries(unittest.TestCase):
    def flaky(self, fail_times, retryable=True):
        calls = {"n": 0}

        def fn(target, settings, progress=None, cancel=None):
            calls["n"] += 1
            if calls["n"] <= fail_times:
                r = ScanResult(target=target, scan_id="x", mode="vm", status="failed")
                e = ThrottledError("slow down", stage="resolve") if retryable else AccessError("no", stage="resolve")
                r.error = e.to_dict()
                return r
            return ok(target, settings)
        return fn, calls

    def test_retries_transient(self):
        fn, calls = self.flaky(1)
        with tempfile.TemporaryDirectory() as d:
            res = BatchRunner(["ami-1"], ScanSettings(outdir=d), cfg(retries=1), scan_fn=fn).run()
        self.assertEqual(res[0].status, "done")
        self.assertEqual(res[0].attempts, 2)
        self.assertEqual(calls["n"], 2)

    def test_gives_up_after_retries(self):
        fn, calls = self.flaky(5)
        with tempfile.TemporaryDirectory() as d:
            res = BatchRunner(["ami-1"], ScanSettings(outdir=d), cfg(retries=2), scan_fn=fn).run()
        self.assertEqual(res[0].status, "failed")
        self.assertEqual(calls["n"], 3)

    def test_permanent_errors_not_retried(self):
        fn, calls = self.flaky(5, retryable=False)
        with tempfile.TemporaryDirectory() as d:
            BatchRunner(["ami-1"], ScanSettings(outdir=d), cfg(retries=3), scan_fn=fn).run()
        self.assertEqual(calls["n"], 1)


class Cancel(unittest.TestCase):
    def test_cancel_stops_queued_and_running(self):
        started = threading.Event()

        def fn(target, settings, progress=None, cancel=None):
            started.set()
            r = ScanResult(target=target, scan_id="x", mode="vm", status="running")
            for _ in range(100):
                if cancel.is_set():
                    r.status = "cancelled"
                    r.error = Cancelled("scan cancelled").to_dict()
                    return r
                time.sleep(0.02)
            r.status = "done"
            return r

        with tempfile.TemporaryDirectory() as d:
            runner = BatchRunner([f"ami-{i}" for i in range(6)], ScanSettings(outdir=d),
                                 cfg(max_parallel=2), scan_fn=fn).start()
            started.wait(2)
            runner.cancel()
            res = runner.wait()
        self.assertTrue(all(r.status == "cancelled" for r in res))


class Snapshot(unittest.TestCase):
    def test_snapshot_shows_queued_then_final(self):
        with tempfile.TemporaryDirectory() as d:
            runner = BatchRunner(["ami-1", "ami-2"], ScanSettings(outdir=d), cfg(), scan_fn=ok)
            self.assertEqual([r["status"] for r in runner.snapshot()], ["queued", "queued"])
            runner.run()
            self.assertEqual([r["status"] for r in runner.snapshot()], ["done", "done"])
            self.assertTrue(list(Path(d).glob("batch-*.json")))


class ScanAmiReal(unittest.TestCase):
    """scan_ami with boto3 and trivy mocked out."""

    def test_bad_target_prefix_returns_failed_result(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(scanner.boto3, "Session") as sess:
            sess.return_value.region_name = "eu-west-1"
            r = scanner.scan_ami("vol-123", ScanSettings(outdir=d, region="eu-west-1"))
            self.assertTrue((Path(r.outdir) / "result.json").exists())
        self.assertEqual(r.status, "failed")
        self.assertEqual(r.error["code"], "BAD_TARGET")

    def test_no_region(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(scanner.boto3, "Session") as sess:
            sess.return_value.region_name = None
            r = scanner.scan_ami("ami-123", ScanSettings(outdir=d))
        self.assertEqual(r.error["code"], "BAD_TARGET")

    def test_missing_ami(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(scanner.boto3, "Session") as sess:
            sess.return_value.region_name = "eu-west-1"
            sess.return_value.client.return_value.describe_images.return_value = {"Images": []}
            r = scanner.scan_ami("ami-123", ScanSettings(outdir=d))
        self.assertEqual(r.error["code"], "BAD_TARGET")
        self.assertEqual(r.stage, "resolve")

    def test_trivy_missing_is_classified(self):
        img = {"Images": [{"RootDeviceName": "/dev/xvda",
                           "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": "snap-1"}}]}]}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(scanner.boto3, "Session") as sess, \
                mock.patch.object(scanner.subprocess, "Popen", side_effect=FileNotFoundError(2, "x", "trivy")):
            sess.return_value.region_name = "eu-west-1"
            sess.return_value.client.return_value.describe_images.return_value = img
            r = scanner.scan_ami("ami-123", ScanSettings(outdir=d))
        self.assertEqual(r.status, "failed")
        self.assertEqual(r.error["code"], "SCANNER_FAILED")
        self.assertEqual(r.stage, "scan")

    def test_summarise_counts(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "findings.json").write_text(json.dumps({
                "Metadata": {"OS": {"Family": "redhat", "Name": "9.4", "EOSL": False}},
                "Results": [{"Target": "x", "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "Severity": "HIGH", "PkgName": "openssl", "FixedVersion": "1.2"},
                    {"VulnerabilityID": "CVE-2", "Severity": "LOW", "PkgName": "bash"},
                ]}]}))
            r = ScanResult(target="ami-1", scan_id="x", mode="vm")
            scanner.summarise(out, r)
            self.assertEqual(r.total, 2)
            self.assertEqual(r.counts["HIGH"], 1)
            self.assertEqual(r.fixable["HIGH"], 1)
            self.assertEqual(r.fixable["LOW"], 0)
            self.assertTrue((out / "findings.csv").exists())

    def test_summarise_missing_and_corrupt(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            r = ScanResult(target="ami-1", scan_id="x", mode="vm")
            with self.assertRaises(ScannerError):
                scanner.summarise(out, r)
            (out / "findings.json").write_text("{not json")
            with self.assertRaises(ScannerError):
                scanner.summarise(out, r)


class ScanCache(unittest.TestCase):
    def shared_with_db(self, d):
        shared = Path(d) / "shared"
        (shared / "db").mkdir(parents=True)
        (shared / "db" / "trivy.db").write_text("db")
        return shared

    def test_each_scan_gets_private_cache_with_linked_db(self):
        with tempfile.TemporaryDirectory() as d:
            shared = self.shared_with_db(d)
            a, b = Path(d) / "a", Path(d) / "b"
            self.assertEqual(scanner.make_scan_cache(a, shared), (True, False))
            self.assertEqual(scanner.make_scan_cache(b, shared), (True, False))
            self.assertNotEqual(a, b)
            self.assertTrue((a / "db").is_symlink())
            self.assertTrue((a / "db" / "trivy.db").exists())

    def test_remove_keeps_shared_db(self):
        with tempfile.TemporaryDirectory() as d:
            shared = self.shared_with_db(d)
            a = Path(d) / "a"
            scanner.make_scan_cache(a, shared)
            (a / "fanal").mkdir()
            scanner.remove_scan_cache(a)
            self.assertFalse(a.exists())
            self.assertTrue((shared / "db" / "trivy.db").exists())

    def test_no_shared_db_means_scan_downloads_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(scanner.make_scan_cache(Path(d) / "a", Path(d) / "missing"), (False, False))

    def test_vm_command_uses_private_cache_and_skips_update(self):
        captured = {}

        class FakeProc:
            def poll(self):
                return 0

        def fake_popen(cmd, **kw):
            captured["cmd"] = cmd
            return FakeProc()

        with tempfile.TemporaryDirectory() as d:
            shared = self.shared_with_db(d)
            out = Path(d) / "out"
            out.mkdir()
            sess = mock.Mock(region_name="eu-west-1")
            ctx = scanner.ScanContext(ScanResult(target="ami-1", scan_id="x", mode="vm"))
            with mock.patch.object(scanner, "shared_trivy_cache", return_value=shared), \
                    mock.patch.object(scanner.subprocess, "Popen", fake_popen):
                scanner.run_vm(ScanSettings(), sess, "snap-1", out, ctx)
            cmd = captured["cmd"]
            self.assertEqual(cmd[cmd.index("--cache-dir") + 1], str(out / "trivy-cache"))
            self.assertIn("--skip-db-update", cmd)
            self.assertFalse((out / "trivy-cache").exists())  # cleaned up


class OsDetection(unittest.TestCase):
    def test_undetected_os_adds_warning(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "findings.json").write_text(json.dumps({"Metadata": {}, "Results": []}))
            r = ScanResult(target="ami-1", scan_id="x", mode="vm")
            scanner.summarise(out, r)
            self.assertTrue(any(w.startswith("OS_NOT_DETECTED") for w in r.warnings))

    def test_detected_os_no_warning(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "findings.json").write_text(json.dumps(
                {"Metadata": {"OS": {"Family": "redhat", "Name": "9.4"}}, "Results": []}))
            r = ScanResult(target="ami-1", scan_id="x", mode="vm")
            scanner.summarise(out, r)
            self.assertEqual(r.warnings, [])


class TrivyDiagnosis(unittest.TestCase):
    def test_tls_inspection_is_recognised(self):
        log = 'FATAL\tFatal error\trun error\n\t* Get "https://mirror.gcr.io/v2/": tls: failed to verify certificate: x509: certificate signed by unknown authority'
        reason, hint = scanner.diagnose_trivy_log(log)
        self.assertIn("TLS certificate", reason)
        self.assertIn("root CA", hint)

    def test_db_download_without_cert_problem(self):
        reason, _ = scanner.diagnose_trivy_log("failed to download vulnerability DB: connection reset")
        self.assertIn("vulnerability database", reason)

    def test_access_denied_and_expired_and_disk(self):
        self.assertIn("denied", scanner.diagnose_trivy_log("api error AccessDenied: not authorized")[0])
        self.assertIn("expired", scanner.diagnose_trivy_log("ExpiredToken: the security token")[0])
        self.assertIn("disk", scanner.diagnose_trivy_log("write: no space left on device")[0])

    def test_sigkill_is_explained_as_out_of_memory(self):
        reason, hint = scanner.diagnose_exit(-9, "")
        self.assertIn("ran out of memory", reason)
        self.assertIn("max-parallel", hint)
        self.assertIn("SIGTERM", scanner.diagnose_exit(-15, "")[0])
        self.assertEqual(scanner.diagnose_exit(1, "no space left on device")[0], "the scanner ran out of disk space")

    def test_peak_memory_reads_proc_status(self):
        import os
        mb = scanner._peak_rss_mb(os.getpid())
        self.assertTrue(mb is None or mb > 0)  # None on macOS, a positive number on Linux
        self.assertIsNone(scanner._peak_rss_mb(999999999))
        self.assertIsNone(scanner._peak_rss_mb(None))

    def test_unknown_failure_falls_back_to_last_fatal_line(self):
        reason, hint = scanner.diagnose_trivy_log("INFO ok\nFATAL\tFatal error\tsomething odd happened\n")
        self.assertEqual((reason, hint), ("something odd happened", ""))
        self.assertEqual(scanner.diagnose_trivy_log(""), ("", ""))

    def test_run_vm_failure_message_carries_the_reason(self):
        class FailingTrivy:
            def __init__(self, cmd, **kw):
                kw["stdout"].write(b"FATAL\tFatal error\tx509: certificate signed by unknown authority\n")
                kw["stdout"].flush()

            def poll(self):
                return 1

        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            ctx = scanner.ScanContext(ScanResult(target="ami-1", scan_id="x", mode="vm"))
            sess = mock.Mock(region_name="eu-west-1")
            with mock.patch.object(scanner.subprocess, "Popen", FailingTrivy), \
                    mock.patch.object(scanner, "shared_trivy_cache", return_value=Path(d) / "none"):
                with self.assertRaises(ScannerError) as cm:
                    scanner.run_vm(ScanSettings(), sess, "snap-1", out, ctx)
        self.assertIn("TLS certificate", cm.exception.message)
        self.assertIn("RUNBOOK", cm.exception.hint)
        self.assertIn("Full log:", cm.exception.hint)


class TargetCoerce(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(Target.coerce(" ami-1 ").id, "ami-1")
        t = Target.coerce({"id": "ami-2", "profile": "prod", "region": "eu-west-1"})
        self.assertEqual((t.profile, t.region), ("prod", "eu-west-1"))
        with self.assertRaises(LimitError):
            Target.coerce(5)


if __name__ == "__main__":
    unittest.main()
