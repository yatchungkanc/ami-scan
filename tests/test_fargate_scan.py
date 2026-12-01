"""Fargate scan function tests with fake ECS and S3 clients (nothing touches AWS)."""
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from botocore.exceptions import ClientError  # noqa: E402

from fargate_scan import FargateConfig, FargateScanner  # noqa: E402
from scanner import ScanSettings  # noqa: E402

ARN = "arn:aws:ecs:eu-west-1:1:task/ami-scan/abc123"


def client_error(code, msg="x"):
    return ClientError({"Error": {"Code": code, "Message": msg}}, "op")


class FakeS3:
    def __init__(self):
        self.objects = {}

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise client_error("NoSuchKey")
        return {"Body": io.BytesIO(self.objects[Key])}

    def download_file(self, bucket, key, path):
        if key not in self.objects:
            raise client_error("404")
        Path(path).write_bytes(self.objects[key])


class FakeEcs:
    """Task is RUNNING for `running_polls` describes, then STOPPED with `stopped` details."""

    def __init__(self, running_polls=2, stopped=None, run_error=None, failures=None, never_stops=False,
                 on_poll=None):
        self.running_polls, self.polls = running_polls, 0
        self.stopped = stopped or {"containers": [{"exitCode": 0}], "stoppedReason": "Essential container exited"}
        self.run_error, self.failures, self.never_stops, self.on_poll = run_error, failures, never_stops, on_poll
        self.run_args, self.stops = None, []

    def run_task(self, **kw):
        self.run_args = kw
        if self.run_error:
            raise self.run_error
        if self.failures:
            return {"tasks": [], "failures": self.failures}
        return {"tasks": [{"taskArn": ARN}], "failures": []}

    def describe_tasks(self, cluster, tasks):
        self.polls += 1
        if self.on_poll:
            self.on_poll(self.polls)
        if self.stops:
            return {"tasks": [{"lastStatus": "STOPPED", **self.stopped}]}
        if self.never_stops or self.polls <= self.running_polls:
            return {"tasks": [{"lastStatus": "RUNNING"}]}
        return {"tasks": [{"lastStatus": "STOPPED", **self.stopped}]}

    def stop_task(self, cluster, task, reason):
        self.stops.append(reason)


class Clock:
    """Fake time: sleep advances it, so watchdog tests run instantly."""

    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def result_json(scan_id, status="done", **kw):
    d = {"target": "ami-1", "scan_id": scan_id, "mode": "vm", "status": status, "stage": "done", "pct": 100,
         "counts": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0}, "fixable": {"CRITICAL": 1}, "total": 3,
         "unique_cves": 3, "trivy_version": "0.76.2", "meta": {"label": "web"}, "attempts": 1,
         "started_at": 1.0, "finished_at": 9.0}
    d.update(kw)
    return json.dumps(d).encode()


class FargateScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.settings = ScanSettings(region="eu-west-1", outdir=self.tmp.name, scan_timeout_s=100)
        self.cfg = FargateConfig(cluster="ami-scan", task_family="ami-scan", subnets=["subnet-a", "subnet-b"],
                                 security_groups=["sg-1"], bucket="bkt", cpu=4096, memory_mb=16384,
                                 db_max_age_h=24, poll_s=5, watchdog_extra_s=50)
        self.s3, self.clock, self.progress = FakeS3(), Clock(), []

    def scanner(self, ecs):
        return FargateScanner(self.cfg, batch_id="b1", ecs=ecs, s3=self.s3, sleep=self.clock.sleep,
                              clock=self.clock.now, meta_for=lambda t: {"label": "web", "account_id": "111"})

    def scan(self, ecs, cancel=None):
        return self.scanner(ecs).scan("ami-1", self.settings, progress=lambda r: self.progress.append(
            (r.stage, r.message)), cancel=cancel)

    def put_result(self, scan_id, status="done"):
        prefix = f"results/ami-1-{scan_id}"
        self.s3.objects[f"{prefix}/result.json"] = result_json(scan_id, status)
        self.s3.objects[f"{prefix}/findings.csv"] = b"target,package\n"
        self.s3.objects[f"{prefix}/trivy.log"] = b"log"

    def scan_id_of(self, ecs):
        cmd = ecs.run_args["overrides"]["containerOverrides"][0]["command"]
        return cmd[cmd.index("--scan-id") + 1]

    def storing(self, ecs, status="done", **kw):
        """Make the fake task leave a result in S3 as soon as it is started."""
        orig = ecs.run_task

        def run(**args):
            out = orig(**args)
            sid = self.scan_id_of(ecs)
            if kw:
                self.s3.objects[f"results/ami-1-{sid}/result.json"] = result_json(sid, status, **kw)
            else:
                self.put_result(sid, status)
            return out
        ecs.run_task = run
        return ecs

    def test_success_fetches_result_and_files(self):
        r = self.scan(self.storing(FakeEcs()))
        self.assertEqual(r.status, "done")
        self.assertEqual(r.counts["CRITICAL"], 1)
        self.assertEqual(r.unique_cves, 3)
        self.assertEqual(r.task_id, "abc123")
        self.assertEqual(r.trivy_version, "0.76.2")
        for name in ("findings.csv", "trivy.log", "result.json"):
            self.assertTrue((Path(r.outdir) / name).is_file(), name)

    def test_run_task_request(self):
        ecs = FakeEcs()
        self.scan(ecs)
        kw = ecs.run_args
        awsvpc = kw["networkConfiguration"]["awsvpcConfiguration"]
        self.assertEqual(kw["launchType"], "FARGATE")
        self.assertEqual(kw["startedBy"], "b1")
        self.assertEqual(awsvpc["subnets"], ["subnet-a", "subnet-b"])
        self.assertEqual(awsvpc["assignPublicIp"], "DISABLED")
        self.assertEqual(kw["overrides"]["cpu"], "4096")
        self.assertEqual(kw["overrides"]["memory"], "16384")
        c = kw["overrides"]["containerOverrides"][0]
        self.assertEqual(c["name"], "scan")
        self.assertEqual(c["environment"], [{"name": "AMI_SCAN_DB_MAX_AGE", "value": "24"}])
        cmd = c["command"]
        self.assertEqual(cmd[0], "ami-1")
        for want in ("--no-db", "--status-uri", "s3://bkt/results", "label=web", "account_id=111"):
            self.assertTrue(any(want in x for x in cmd), want)
        self.assertEqual(cmd[cmd.index("--batch-id") + 1], "b1")
        self.assertEqual(cmd[cmd.index("--scan-timeout") + 1], "100")
        tags = {t["key"]: t["value"] for t in kw["tags"]}
        self.assertEqual((tags["app"], tags["component"], tags["batch-id"]), ("ami-scan", "scanner", "b1"))

    def test_progress_comes_from_status_file(self):
        ecs = FakeEcs(running_polls=3)

        def on_poll(n):
            if n == 2:
                sid = self.scan_id_of(ecs)
                self.s3.objects[f"state/scans/{sid}.json"] = json.dumps(
                    {"stage": "scan", "pct": 40, "message": "reading blocks"}).encode()
        ecs.on_poll = on_poll
        self.scan(ecs)
        self.assertIn(("scan", "reading blocks"), self.progress)

    def test_out_of_memory(self):
        r = self.scan(FakeEcs(stopped={"containers": [{"exitCode": 137, "reason": "OutOfMemoryError: killed"}],
                                       "stoppedReason": "Essential container in task exited"}))
        self.assertEqual(r.status, "failed")
        self.assertEqual(r.error["code"], "SCANNER_FAILED")
        self.assertIn("out of memory", r.error["message"])
        self.assertFalse(r.error["retryable"])
        self.assertIn("memory", r.error["hint"])

    def test_image_pull_failure(self):
        r = self.scan(FakeEcs(stopped={"containers": [{}], "stoppedReason":
                                       "CannotPullContainerError: pull image manifest has been retried"}))
        self.assertEqual(r.error["code"], "TASK_FAILED")
        self.assertIn("pulled", r.error["message"])
        self.assertFalse(r.error["retryable"])

    def test_exit_3_upload_failed_is_retryable(self):
        r = self.scan(FakeEcs(stopped={"containers": [{"exitCode": 3}], "stoppedReason": "Essential exited"}))
        self.assertEqual(r.error["code"], "TASK_FAILED")
        self.assertTrue(r.error["retryable"])

    def test_other_stop_without_result_not_retryable(self):
        r = self.scan(FakeEcs(stopped={"containers": [{"exitCode": 1}], "stoppedReason": "Task failed"}))
        self.assertFalse(r.error["retryable"])
        self.assertIn("exit code 1", r.error["detail"])

    def test_failed_scan_result_is_returned_as_is(self):
        ecs = self.storing(FakeEcs(), "failed", error={"code": "DB_STALE", "message": "old", "retryable": False})
        r = self.scan(ecs)
        self.assertEqual(r.status, "failed")
        self.assertEqual(r.error["code"], "DB_STALE")  # a failed scan has no findings.csv: that is fine

    def test_no_capacity_is_retryable(self):
        r = self.scan(FakeEcs(failures=[{"reason": "Capacity is unavailable at this time"}]))
        self.assertEqual(r.error["code"], "TASK_START_FAILED")
        self.assertTrue(r.error["retryable"])

    def test_bad_subnet_not_retryable(self):
        r = self.scan(FakeEcs(failures=[{"reason": "Subnet subnet-x not found"}]))
        self.assertEqual(r.error["code"], "TASK_START_FAILED")
        self.assertFalse(r.error["retryable"])
        self.assertIn("Subnet subnet-x", r.error["message"])

    def test_run_task_access_denied(self):
        r = self.scan(FakeEcs(run_error=client_error("AccessDeniedException", "not authorized")))
        self.assertEqual(r.error["code"], "ACCESS_DENIED")
        self.assertIn("iam:PassRole", r.error["hint"])

    def test_cancel_stops_task_and_returns_cancelled(self):
        cancel = threading.Event()
        ecs = FakeEcs(running_polls=100)
        ecs.on_poll = lambda n: cancel.set() if n == 2 else None
        r = self.scan(ecs, cancel=cancel)
        self.assertEqual(r.status, "cancelled")
        self.assertEqual(r.error["code"], "CANCELLED")
        self.assertEqual(len(ecs.stops), 1)

    def test_watchdog_stops_runaway_task(self):
        ecs = FakeEcs(never_stops=True)
        orig_stop = ecs.stop_task

        def stop(cluster, task, reason):
            orig_stop(cluster, task, reason)
            ecs.never_stops = False
        ecs.stop_task = stop
        r = self.scan(ecs)
        self.assertEqual(r.error["code"], "TIMEOUT")
        self.assertTrue(r.error["retryable"])
        self.assertEqual(len(ecs.stops), 1)
        self.assertGreaterEqual(self.clock.t, 150)

    def test_resume_after_console_restart(self):
        """A new console process picks up a running task by ARN and ingests its result."""
        ecs = FakeEcs(running_polls=2)
        self.put_result("deadbeef")
        r = self.scanner(ecs).resume("ami-1", "deadbeef", ARN, self.settings, started_at=5.0)
        self.assertEqual((r.status, r.scan_id, r.task_id), ("done", "deadbeef", "abc123"))
        self.assertIsNone(ecs.run_args)  # no new task was started

    def test_task_unknown_to_ecs_with_result_still_succeeds(self):
        class Gone(FakeEcs):
            def describe_tasks(self, cluster, tasks):
                return {"tasks": [], "failures": [{"reason": "MISSING"}]}
        self.put_result("cafe0001")
        r = self.scanner(Gone()).resume("ami-1", "cafe0001", ARN, self.settings)
        self.assertEqual(r.status, "done")

    def test_task_unknown_to_ecs_without_result_fails(self):
        class Gone(FakeEcs):
            def describe_tasks(self, cluster, tasks):
                return {"tasks": [], "failures": [{"reason": "MISSING"}]}
        r = self.scanner(Gone()).resume("ami-1", "cafe0002", ARN, self.settings)
        self.assertEqual((r.status, r.error["code"]), ("failed", "TASK_FAILED"))

    def test_scan_never_raises_on_unexpected_error(self):
        class Boom(FakeEcs):
            def run_task(self, **kw):
                raise RuntimeError("boom")
        self.assertEqual(self.scan(Boom()).status, "failed")

    def test_works_inside_batch_runner(self):
        from batch import BatchRunner, BatchSettings
        fn = self.scanner(self.storing(FakeEcs())).scan_fn()
        runner = BatchRunner(["ami-1"], self.settings, BatchSettings(prime_trivy_db=False, retries=0), scan_fn=fn)
        self.assertEqual([r.status for r in runner.run()], ["done"])


if __name__ == "__main__":
    unittest.main()
