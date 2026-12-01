"""Run one scan as its own ECS Fargate task, with the same contract as scanner.scan_ami.

    fn = FargateScanner(FargateConfig(cluster=..., task_family=..., subnets=[...], security_groups=[...],
                                      bucket="ami-scan-123-results"), batch_id="b1").scan_fn()
    BatchRunner(targets, scan_fn=fn)        # BatchRunner stays unchanged; max_parallel now caps concurrent tasks

What happens for one attempt:
  1. RunTask with a command override (`<target> --scan-id ... --upload s3://bucket/results --status-uri ...`).
  2. Every poll interval: DescribeTasks, and read the small status file the task keeps in S3 (progress).
  3. When the task stops: read results/<target>-<scan_id>/result.json. If it is there, fetch findings.csv and
     trivy.log next to it locally and return that result. If not, explain the stop from ECS data.
  Cancel stops the task; a watchdog stops one that runs far past its scan timeout.

scan() never raises. resume() does the watching half for a task that already exists (after a console restart).
"""
import dataclasses
import json
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from errors import AccessError, Cancelled, ScanError, ScannerError, ScanTimeout, classify
from publish import parse_s3_uri
from scanner import ScanResult, log

CONTAINER = "scan"            # container name in the task definition (deploy/aws/setup.sh)
WATCHDOG_EXTRA_S = 900        # a task may run this long past the scan timeout before it is stopped
STOP_WAIT_S = 150             # ECS gives the container 120 s after SIGTERM; wait a little longer
NO_CAPACITY_MARKERS = ("capacity is unavailable", "no capacity", "resource:fargate")


class TaskStartFailed(ScanError):
    code = "TASK_START_FAILED"


class TaskFailed(ScanError):
    code = "TASK_FAILED"


@dataclass
class FargateConfig:
    cluster: str
    task_family: str
    subnets: list
    security_groups: list
    bucket: str
    results_prefix: str = "results"
    state_prefix: str = "state/scans"
    cpu: int | None = None            # task-level overrides (Fargate sizes); None keeps the task definition's
    memory_mb: int | None = None
    db_max_age_h: int | None = None
    poll_s: float = 5.0
    stop_wait_s: float = STOP_WAIT_S
    watchdog_extra_s: float = WATCHDOG_EXTRA_S
    assign_public_ip: bool = False


class FargateScanner:
    def __init__(self, config, *, batch_id=None, meta_for=None, ecs=None, s3=None,
                 sleep=time.sleep, clock=time.monotonic):
        self.cfg = config
        self.batch_id = batch_id or uuid.uuid4().hex[:8]
        self.meta_for = meta_for or (lambda target: {})     # target id -> {account_id, account_name, region, label}
        self._ecs, self._s3 = ecs, s3
        self._sleep, self._clock = sleep, clock

    # ---- clients (created lazily so tests can inject fakes and the module imports without a region) ----
    def ecs(self, region=None):
        return self._ecs or boto3.client("ecs", region_name=region)

    def s3(self, region=None):
        return self._s3 or boto3.client("s3", region_name=region)

    def scan_fn(self):
        """A function with the signature BatchRunner expects: fn(target, settings, progress=, cancel=)."""
        return lambda target, settings, progress=None, cancel=None: self.scan(
            target, settings, progress=progress, cancel=cancel)

    # ---- one attempt ----
    def scan(self, target, settings, *, progress=None, cancel=None):
        scan_id = uuid.uuid4().hex[:8]
        result = self._new_result(target, scan_id, settings)
        try:
            self._report(result, progress, "queued", message="starting Fargate task")
            task_arn = self._run_task(target, scan_id, settings, result)
            result.task_id = task_arn.rsplit("/", 1)[-1]
            result.status = "running"
            self._report(result, progress, "queued", message=f"Fargate task {result.task_id} started")
            return self._watch(result, task_arn, settings, progress, cancel)
        except BaseException as e:  # noqa: BLE001  scan() must never raise
            return self._fail(result, e, progress)

    def resume(self, target, scan_id, task_arn, settings, *, progress=None, cancel=None, started_at=None):
        """Watch a task that is already running (the console restarted). Same result as scan()."""
        result = self._new_result(target, scan_id, settings)
        result.task_id = task_arn.rsplit("/", 1)[-1]
        result.status = "running"
        if started_at:
            result.started_at = started_at
        try:
            return self._watch(result, task_arn, settings, progress, cancel)
        except BaseException as e:  # noqa: BLE001
            return self._fail(result, e, progress)

    # ---- pieces ----
    def _new_result(self, target, scan_id, settings):
        outdir = Path(settings.outdir) / f"{target}-{scan_id}"
        return ScanResult(target=target, scan_id=scan_id, mode=settings.mode, status="queued",
                          outdir=str(outdir), started_at=time.time(), meta=dict(self.meta_for(target)))

    def _report(self, result, progress, stage, pct=None, message=""):
        result.stage, result.pct, result.message = stage, pct, message
        if message:
            log(message, result.target)
        if progress:
            try:
                progress(result)
            except Exception as e:  # noqa: BLE001  a broken UI callback must never break a scan
                log(f"progress callback failed: {e!r}", result.target)

    def _command(self, target, scan_id, settings, result):
        c = self.cfg
        cmd = [target]
        if settings.region:
            cmd += ["--region", settings.region]
        cmd += ["--scan-id", scan_id, "--batch-id", self.batch_id]
        for k, v in result.meta.items():
            cmd += ["--meta", f"{k}={v}"]
        cmd += ["--no-db", "--max-parallel", "1", "--retries", "0",
                "--scan-timeout", str(settings.scan_timeout_s),
                "--upload", f"s3://{c.bucket}/{c.results_prefix}",
                "--status-uri", f"s3://{c.bucket}/{c.state_prefix}/{scan_id}.json"]
        return cmd

    def _run_task(self, target, scan_id, settings, result):
        c = self.cfg
        container = {"name": CONTAINER, "command": self._command(target, scan_id, settings, result)}
        if c.db_max_age_h is not None:
            container["environment"] = [{"name": "AMI_SCAN_DB_MAX_AGE", "value": str(c.db_max_age_h)}]
        overrides = {"containerOverrides": [container]}
        if c.cpu:
            overrides["cpu"] = str(c.cpu)
        if c.memory_mb:
            overrides["memory"] = str(c.memory_mb)
        try:
            resp = self.ecs(settings.region).run_task(
                cluster=c.cluster, taskDefinition=c.task_family, count=1, launchType="FARGATE",
                startedBy=self.batch_id[:36],
                networkConfiguration={"awsvpcConfiguration": {
                    "subnets": list(c.subnets), "securityGroups": list(c.security_groups),
                    "assignPublicIp": "ENABLED" if c.assign_public_ip else "DISABLED"}},
                overrides=overrides,
                tags=[{"key": "app", "value": "ami-scan"}, {"key": "component", "value": "scanner"},
                      {"key": "scan-id", "value": scan_id}, {"key": "batch-id", "value": self.batch_id}])
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            msg = e.response.get("Error", {}).get("Message", str(e))
            if code in ("AccessDeniedException", "AccessDenied"):
                raise AccessError(f"ECS refused RunTask: {msg}", stage="queued",
                                  hint="The console role needs ecs:RunTask on the scanner task family and "
                                       "iam:PassRole for the task and execution roles.") from e
            if code in ("ThrottlingException", "ServerException", "ServiceUnavailableException"):
                raise TaskStartFailed(f"ECS {code}: {msg}", stage="queued", retryable=True) from e
            raise TaskStartFailed(f"{code}: {msg}", stage="queued") from e
        if resp.get("failures"):
            reason = resp["failures"][0].get("reason", "unknown reason")
            capacity = any(m in reason.lower() for m in NO_CAPACITY_MARKERS)
            raise TaskStartFailed(
                "Fargate has no capacity right now" if capacity else f"ECS could not start the task: {reason}",
                stage="queued", retryable=capacity,
                hint="Try again in a few minutes." if capacity else
                     "Check the subnets, security group and task definition in the console settings.")
        return resp["tasks"][0]["taskArn"]

    def _watch(self, result, task_arn, settings, progress, cancel):
        c = self.cfg
        ecs, region = self.ecs(settings.region), settings.region
        begun = self._clock()
        limit = settings.scan_timeout_s + c.watchdog_extra_s
        task = {}
        while True:
            if cancel is not None and cancel.is_set():
                return self._cancel(result, task_arn, ecs, progress)
            task = self._describe(ecs, task_arn)
            if task.get("lastStatus") == "STOPPED":
                break
            self._merge_status(result, progress, settings)
            if self._clock() - begun > limit:
                self._stop(ecs, task_arn, "scan exceeded its time limit")
                self._wait_stopped(ecs, task_arn)
                raise ScanTimeout(f"the scanner task ran longer than {int(limit)}s and was stopped",
                                  stage=result.stage, hint="Raise the scan time limit in Settings.")
            self._sleep(c.poll_s)
        return self._finish(result, task, settings, progress)

    def _describe(self, ecs, task_arn):
        resp = ecs.describe_tasks(cluster=self.cfg.cluster, tasks=[task_arn])
        if resp.get("tasks"):
            return resp["tasks"][0]
        reason = (resp.get("failures") or [{}])[0].get("reason", "task not found")
        # A task that ECS no longer reports has been stopped and aged out: treat it as stopped without detail.
        return {"lastStatus": "STOPPED", "stoppedReason": f"ECS no longer knows the task ({reason})",
                "containers": []}

    def _stop(self, ecs, task_arn, reason):
        try:
            ecs.stop_task(cluster=self.cfg.cluster, task=task_arn, reason=reason)
        except (ClientError, BotoCoreError) as e:
            log(f"StopTask failed: {e!r}")

    def _wait_stopped(self, ecs, task_arn):
        deadline = self._clock() + self.cfg.stop_wait_s
        while self._clock() < deadline:
            if self._describe(ecs, task_arn).get("lastStatus") == "STOPPED":
                return True
            self._sleep(self.cfg.poll_s)
        return False

    def _cancel(self, result, task_arn, ecs, progress):
        self._stop(ecs, task_arn, "cancelled from the console")
        stopped = self._wait_stopped(ecs, task_arn)
        err = Cancelled("scan cancelled", stage=result.stage,
                        hint=None if stopped else "The task did not stop within 150 s; check ECS.")
        return self._fail(result, err, progress)

    def _get_json(self, key, region=None):
        try:
            body = self.s3(region).get_object(Bucket=self.cfg.bucket, Key=key)["Body"].read()
            return json.loads(body)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("NoSuchKey", "404", "NotFound"):
                return None
            raise
        except json.JSONDecodeError:
            return None

    def _merge_status(self, result, progress, settings):
        try:
            st = self._get_json(f"{self.cfg.state_prefix}/{result.scan_id}.json", settings.region)
        except Exception as e:  # noqa: BLE001  progress is optional
            log(f"could not read status file: {e!r}", result.target)
            return
        if not st:
            return
        result.status = "running"
        if (st.get("stage"), st.get("pct"), st.get("message")) != (result.stage, result.pct, result.message):
            result.warnings = list(st.get("warnings") or result.warnings)
            self._report(result, progress, st.get("stage") or result.stage, st.get("pct"), st.get("message") or "")

    def _finish(self, result, task, settings, progress):
        c = self.cfg
        prefix = f"{c.results_prefix}/{result.target}-{result.scan_id}"
        try:
            data = self._get_json(f"{prefix}/result.json", settings.region)
        except Exception as e:  # noqa: BLE001
            raise TaskFailed(f"could not read the scan result from S3: {e}", stage=result.stage,
                             retryable=True) from e
        if data is None:
            raise self._explain_stop(task, result)
        outdir = Path(result.outdir)
        outdir.mkdir(parents=True, exist_ok=True)
        for name in ("findings.csv", "trivy.log"):
            try:
                self.s3(settings.region).download_file(c.bucket, f"{prefix}/{name}", str(outdir / name))
            except (ClientError, OSError) as e:  # a failed scan has no findings.csv; the log may be missing too
                if data.get("status") == "done" and name == "findings.csv":
                    raise TaskFailed(f"the scan finished but findings.csv could not be fetched: {e}",
                                     stage="parse", retryable=True) from e
        fields = {f.name for f in dataclasses.fields(ScanResult)}
        final = ScanResult(**{k: v for k, v in data.items() if k in fields})
        final.outdir, final.task_id = str(outdir), result.task_id
        final.meta = final.meta or result.meta
        (outdir / "result.json").write_text(json.dumps(final.to_dict(), indent=2))
        if progress:
            try:
                progress(final)
            except Exception:  # noqa: BLE001
                pass
        return final

    def _explain_stop(self, task, result):
        """The task stopped without leaving result.json: say why, from what ECS reports."""
        containers = task.get("containers") or []
        c0 = containers[0] if containers else {}
        code, creason = c0.get("exitCode"), c0.get("reason") or ""
        sreason = task.get("stoppedReason") or ""
        stream = f"/ami-scan log stream {CONTAINER}/{CONTAINER}/{result.task_id}"
        detail = f"exit code {code}; container: {creason or '-'}; task: {sreason or '-'}; logs: {stream}"
        text = f"{creason} {sreason}".lower()
        if code == 137 or "outofmemory" in text or "out of memory" in text:
            return ScannerError(
                "the scanner task ran out of memory", stage="scan", detail=detail,
                hint="Raise the scanner task memory in Settings.")
        if "cannotpullcontainer" in text or "cannot pull" in text:
            return TaskFailed("the scanner image could not be pulled", stage="queued", detail=detail,
                              hint="Check that the image exists in ECR and the subnets can reach ECR.")
        return TaskFailed(f"the scanner task stopped without a result ({sreason or creason or 'no reason given'})",
                          stage=result.stage, detail=detail, retryable=(code == 3))

    def _fail(self, result, exc, progress):
        err = classify(exc, result.stage)
        result.error = {**err.to_dict(), "detail": err.detail}
        result.status = "cancelled" if isinstance(err, Cancelled) else "failed"
        result.finished_at = time.time()
        log(f"{result.status}: [{err.code}] {err.message}", result.target)
        if progress:
            try:
                progress(result)
            except Exception:  # noqa: BLE001
                pass
        return result
