"""Trivy DB status, freshness guard, canary and provenance. trivy itself is mocked: nothing here needs network."""
import json
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import batch  # noqa: E402
import scanner  # noqa: E402
import trivydb  # noqa: E402
from batch import BatchRunner, BatchSettings  # noqa: E402
from errors import ScanError  # noqa: E402
from scanner import ScanResult, ScanSettings  # noqa: E402

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.123456789Z")   # trivy writes nanoseconds


def make_cache(root, age_h=5, java_age_h=30):
    root = Path(root)
    for name, fname, age in (("db", "trivy.db", age_h), ("java-db", "trivy-java.db", java_age_h)):
        (root / name).mkdir(parents=True, exist_ok=True)
        (root / name / fname).write_text("x")
        built = NOW - timedelta(hours=age)
        (root / name / "metadata.json").write_text(json.dumps({
            "Version": 2, "UpdatedAt": iso(built), "NextUpdate": iso(built + timedelta(hours=24)),
            "DownloadedAt": iso(built + timedelta(hours=1))}))
    return root


class Status(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(trivydb, "trivy_version", return_value="9.9.9")
        p.start()
        self.addCleanup(p.stop)

    def test_parses_nanosecond_times(self):
        with tempfile.TemporaryDirectory() as d:
            m = trivydb.read_metadata(make_cache(d) / "db")
            self.assertEqual(m["updated_at"], "2026-11-26T07:00:00.123456+00:00")
            self.assertEqual(m["version"], 2)

    def test_fresh(self):
        with tempfile.TemporaryDirectory() as d:
            st = trivydb.status(make_cache(d, age_h=5), max_age_h=48, now=NOW)
            self.assertEqual(st["state"], "fresh")
            self.assertEqual(st["db"]["age_h"], 5.0)
            self.assertEqual(st["java_db"]["age_h"], 30.0)
            self.assertEqual(st["trivy_version"], "9.9.9")
            trivydb.require_fresh(st)

    def test_stale_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            st = trivydb.status(make_cache(d, age_h=100), max_age_h=48, now=NOW)
            self.assertEqual(st["state"], "stale")
            self.assertIn("100 hours", st["message"])
            with self.assertRaises(trivydb.StaleDatabaseError) as cm:
                trivydb.require_fresh(st)
            self.assertEqual(cm.exception.code, "DB_STALE")

    def test_zero_turns_the_age_check_off(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(trivydb.status(make_cache(d, age_h=999), max_age_h=0, now=NOW)["state"], "fresh")

    def test_missing(self):
        with tempfile.TemporaryDirectory() as d:
            st = trivydb.status(Path(d) / "none", now=NOW)
            self.assertEqual(st["state"], "missing")
            self.assertIsNone(st["db"])
            with self.assertRaises(trivydb.DatabaseError):
                trivydb.require_fresh(st)

    def test_corrupt_metadata_is_not_fatal(self):
        with tempfile.TemporaryDirectory() as d:
            c = make_cache(d)
            (c / "db" / "metadata.json").write_text("{nope")
            self.assertEqual(trivydb.status(c, now=NOW)["state"], "missing")


class Canary(unittest.TestCase):
    def run_canary(self, report, rc=0):
        def fake_run(cmd, **kw):
            Path(cmd[cmd.index("--output") + 1]).write_text(json.dumps(report))
            return mock.Mock(returncode=rc, stderr="boom", stdout="")
        with mock.patch.object(trivydb.subprocess, "run", fake_run):
            return trivydb.canary(cache_dir="/nonexistent")

    def test_passes_when_it_detects(self):
        ok, msg = self.run_canary({"Metadata": {"OS": {"Family": "alpine"}}, "Results": [{"Vulnerabilities": [{}, {}]}]})
        self.assertTrue(ok, msg)

    def test_fails_when_nothing_found(self):
        ok, msg = self.run_canary({"Metadata": {"OS": {"Family": "alpine"}}, "Results": [{"Vulnerabilities": []}]})
        self.assertFalse(ok)
        self.assertIn("not detecting", msg)

    def test_fails_when_os_not_recognised(self):
        ok, _ = self.run_canary({"Metadata": {}, "Results": []})
        self.assertFalse(ok)

    def test_fails_when_trivy_errors(self):
        ok, msg = self.run_canary({}, rc=1)
        self.assertFalse(ok)
        self.assertIn("exited 1", msg)

    def test_fixture_is_an_old_alpine_with_openssl(self):
        self.assertIn("alpine", CANARY := trivydb.CANARY_FILES["etc/os-release"])
        self.assertIn("P:openssl", trivydb.CANARY_FILES["lib/apk/db/installed"])


class Prime(unittest.TestCase):
    def prime(self, cache, download_error=None, canary=(True, "ok")):
        with mock.patch.object(trivydb, "download", return_value=download_error), \
                mock.patch.object(trivydb, "canary", return_value=canary), \
                mock.patch.object(trivydb, "trivy_version", return_value="9.9.9"):
            return trivydb.prime(48, cache_dir=cache)

    def test_old_db_plus_failed_download_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            st = self.prime(make_cache(d, age_h=24 * 30), download_error="x509: unknown authority")
            self.assertEqual(st["state"], "stale")
            with self.assertRaises(trivydb.StaleDatabaseError):
                trivydb.check_prime(st)

    def test_failed_download_with_a_fresh_db_is_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            c = make_cache(d, age_h=1)
            # make it look recent relative to real time
            now = datetime.now(timezone.utc)
            for name in ("db", "java-db"):
                (c / name / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": iso(now - timedelta(hours=1))}))
            st = self.prime(c, download_error="network")
            trivydb.check_prime(st)

    def test_missing_db_after_failed_download(self):
        with tempfile.TemporaryDirectory() as d:
            st = self.prime(Path(d) / "empty", download_error="network down")
            with self.assertRaises(trivydb.DatabaseError) as cm:
                trivydb.check_prime(st)
            self.assertIn("network down", cm.exception.message)

    def test_failed_canary_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            c = make_cache(d)
            now = datetime.now(timezone.utc)
            (c / "db" / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": iso(now)}))
            st = self.prime(c, canary=(False, "found nothing"))
            with self.assertRaises(trivydb.DatabaseError) as cm:
                trivydb.check_prime(st)
            self.assertIn("self-test", cm.exception.message)


class BatchGuard(unittest.TestCase):
    def run_batch(self, prime_result, settings=None):
        ran = []

        def scan(target, s, progress=None, cancel=None):
            ran.append((target, s.skip_db_update))
            return ScanResult(target=target, scan_id="x", mode="vm", status="done", started_at=time.time(), finished_at=time.time())

        with tempfile.TemporaryDirectory() as d:
            r = BatchRunner(["ami-1", "ami-2"], ScanSettings(outdir=d),
                            settings or BatchSettings(prime_trivy_db=True, retry_backoff_s=0), scan_fn=scan)
            with mock.patch.object(batch.trivydb, "prime", return_value=prime_result):
                results = r.run()
        return r, results, ran

    def good(self):
        return {"state": "fresh", "download_error": None, "canary": {"ok": True, "message": "ok"}, "message": ""}

    def test_healthy_db_runs_scans_without_per_scan_update(self):
        r, results, ran = self.run_batch(self.good())
        self.assertEqual([x.status for x in results], ["done", "done"])
        self.assertTrue(all(skip for _, skip in ran))
        self.assertEqual(r.db_info["state"], "fresh")

    def test_stale_db_fails_every_target_and_runs_none(self):
        st = self.good() | {"state": "stale", "message": "built 200 hours ago"}
        r, results, ran = self.run_batch(st)
        self.assertEqual(ran, [])
        self.assertEqual([x.status for x in results], ["failed", "failed"])
        self.assertEqual(results[0].error["code"], "DB_STALE")
        self.assertFalse(results[0].error["retryable"])

    def test_failed_canary_fails_every_target(self):
        st = self.good() | {"canary": {"ok": False, "message": "nothing found"}}
        _, results, ran = self.run_batch(st)
        self.assertEqual(ran, [])
        self.assertEqual(results[0].error["code"], "DB_UNAVAILABLE")

    def test_priming_off_skips_all_checks(self):
        r, results, ran = self.run_batch(None, BatchSettings(prime_trivy_db=False, retry_backoff_s=0))
        self.assertEqual(len(ran), 2)
        self.assertIsNone(r.db_info)

    def test_env_var_sets_max_age(self):
        with mock.patch.dict("os.environ", {"AMI_SCAN_DB_MAX_AGE": "12"}):
            self.assertEqual(BatchSettings.from_env().db_max_age_h, 12)


class Provenance(unittest.TestCase):
    def test_scan_records_trivy_and_db_dates_and_skips_java_update(self):
        captured = {}

        class FakeProc:
            def poll(self):
                return 0

        def fake_popen(cmd, **kw):
            captured["cmd"] = cmd
            return FakeProc()

        with tempfile.TemporaryDirectory() as d:
            shared = make_cache(Path(d) / "shared")
            out = Path(d) / "out"
            out.mkdir()
            ctx = scanner.ScanContext(ScanResult(target="ami-1", scan_id="x", mode="vm"))
            with mock.patch.object(scanner, "shared_trivy_cache", return_value=shared), \
                    mock.patch.object(scanner.subprocess, "Popen", fake_popen), \
                    mock.patch.object(trivydb, "trivy_version", return_value="9.9.9"):
                scanner.run_vm(ScanSettings(), mock.Mock(region_name="eu-west-1"), "snap-1", out, ctx)
        self.assertIn("--skip-java-db-update", captured["cmd"])
        r = ctx.result
        self.assertEqual(r.trivy_version, "9.9.9")
        self.assertTrue(r.db_updated_at.startswith("2026-11-26T07:00:00"))
        self.assertTrue(r.java_db_updated_at.startswith("2026-11-25T06:00:00"))
        self.assertIn("db_updated_at", r.to_dict())

    def test_without_a_shared_java_db_the_scan_may_fetch_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d) / "shared"
            (shared / "db").mkdir(parents=True)
            (shared / "db" / "trivy.db").write_text("x")
            self.assertEqual(scanner.make_scan_cache(Path(d) / "a", shared), (True, False))


if __name__ == "__main__":
    unittest.main()
