"""Run many scans with a parallelism cap, per-scan failure isolation, retries and cancellation.

    runner = BatchRunner(["ami-0abc...", "ami-0def..."], ScanSettings(region="eu-west-1"))
    runner.start()                 # returns immediately; poll runner.snapshot() for a dashboard
    results = runner.wait()        # blocks; one ScanResult per target, in input order

Rules enforced here, not in the UI:
  - at most `max_selection` targets per batch (default 10)
  - at most `max_parallel` scans at once (default 4)
  - one failing scan never stops the others
  - transient failures (throttling, timeouts) are retried `retries` times with backoff
  - ec2 mode: each concurrent scan gets its own attach device (/dev/sdf, /dev/sdg, ...)
  - the Trivy DBs are downloaded once up front, then scans run with --skip-db-update. If the DB is older than
    `db_max_age_h` after that (the download failed and an old copy was reused), or the detection canary fails,
    no scan starts: every target fails with DB_STALE / DB_UNAVAILABLE instead of silently missing new CVEs.
"""
import dataclasses
import json
import os
import queue
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import trivydb
from errors import Cancelled, LimitError, ScanError, classify
from scanner import ScanResult, ScanSettings, log, scan_ami

EC2_DEVICES = [f"/dev/sd{c}" for c in "fghijklmnop"]  # AWS-recommended range for data volumes


@dataclass
class BatchSettings:
    max_parallel: int = 4
    max_selection: int = 10
    retries: int = 1
    retry_backoff_s: float = 10.0
    prime_trivy_db: bool = True
    db_max_age_h: int = trivydb.DEFAULT_MAX_AGE_H    # 0 = do not check how old the vulnerability DB is

    @classmethod
    def from_env(cls, **overrides):
        """Defaults < environment (AMI_SCAN_MAX_PARALLEL, AMI_SCAN_MAX_SELECTION, AMI_SCAN_RETRIES) < overrides."""
        s = cls()
        for field, env in (("max_parallel", "AMI_SCAN_MAX_PARALLEL"),
                           ("max_selection", "AMI_SCAN_MAX_SELECTION"),
                           ("retries", "AMI_SCAN_RETRIES"),
                           ("db_max_age_h", "AMI_SCAN_DB_MAX_AGE")):
            raw = os.environ.get(env)
            if raw:
                try:
                    setattr(s, field, int(raw))
                except ValueError:
                    raise LimitError(f"{env} must be an integer, got {raw!r}") from None
        for k, v in overrides.items():
            if v is not None:
                setattr(s, k, v)
        return s

    def validate(self):
        if self.max_parallel < 1:
            raise LimitError("max_parallel must be at least 1")
        if self.max_selection < 1:
            raise LimitError("max_selection must be at least 1")
        if self.retries < 0:
            raise LimitError("retries cannot be negative")


@dataclass(frozen=True)
class Target:
    """One thing to scan. profile and region override the batch defaults (for multiple accounts)."""
    id: str
    profile: str | None = None
    region: str | None = None

    @classmethod
    def coerce(cls, t):
        if isinstance(t, Target):
            return t
        if isinstance(t, str):
            return cls(t.strip())
        if isinstance(t, dict):
            return cls(t["id"].strip(), t.get("profile"), t.get("region"))
        raise LimitError(f"cannot interpret target {t!r}")

    @property
    def key(self):
        return f"{self.profile or ''}/{self.region or ''}/{self.id}"


class BatchRunner:
    def __init__(self, targets, scan_settings=None, batch_settings=None, *,
                 scan_fn=scan_ami, on_update=None, batch_id=None):
        self.batch_settings = batch_settings or BatchSettings.from_env()
        self.batch_settings.validate()
        self.scan_settings = scan_settings or ScanSettings()
        self.scan_fn = scan_fn
        self.on_update = on_update
        self.batch_id = batch_id or uuid.uuid4().hex[:8]

        seen, self.targets = set(), []
        for t in targets:
            t = Target.coerce(t)
            if not t.id:
                continue
            if t.key not in seen:
                seen.add(t.key)
                self.targets.append(t)
        if not self.targets:
            raise LimitError("no targets given")
        if len(self.targets) > self.batch_settings.max_selection:
            raise LimitError(
                f"{len(self.targets)} targets requested, limit is {self.batch_settings.max_selection}",
                hint="Raise max_selection (AMI_SCAN_MAX_SELECTION) or split the batch.")
        if self.scan_settings.mode == "ec2" and self.batch_settings.max_parallel > len(EC2_DEVICES):
            raise LimitError(f"ec2 mode supports at most {len(EC2_DEVICES)} parallel scans (attach devices)")

        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._results = {
            t.key: ScanResult(target=t.id, scan_id="", mode=self.scan_settings.mode)
            for t in self.targets
        }
        self._executor = None
        self._futures = []
        self._devices = None
        self.started_at = None
        self.finished_at = None
        self.db_info = None       # trivydb.status() as seen when the batch started (None if not checked)
        self._blocked = None      # ScanError that stops every scan from starting (stale or broken DB)

    # ---- public ----
    def start(self):
        if self._executor:
            raise RuntimeError("batch already started")
        self.started_at = time.time()
        if self.scan_settings.mode == "vm" and not self.scan_settings.skip_db_update:
            self._prepare_db()
        if self.scan_settings.mode == "ec2":
            self._devices = queue.Queue()
            for d in EC2_DEVICES[: self.batch_settings.max_parallel]:
                self._devices.put(d)
        self._executor = ThreadPoolExecutor(
            max_workers=self.batch_settings.max_parallel, thread_name_prefix="scan")
        self._futures = [self._executor.submit(self._work, t) for t in self.targets]
        return self

    def _prepare_db(self):
        age = self.batch_settings.db_max_age_h
        if self.batch_settings.prime_trivy_db:
            st = trivydb.prime(age)
            try:
                trivydb.check_prime(st)
                self.scan_settings = dataclasses.replace(self.scan_settings, skip_db_update=True)
            except ScanError as e:
                self._blocked = e
                log(f"not starting scans: {e.message}")
        else:  # DB download is switched off: trivy itself refreshes a DB that is past its NextUpdate, and fails if it cannot
            st = None
        self.db_info = st

    def wait(self):
        """Block until every scan has finished. Returns results in input order."""
        for f in self._futures:
            f.result()  # _work never raises; this just waits
        self._executor.shutdown(wait=True)
        self.finished_at = time.time()
        self._write_summary()
        return [self._results[t.key] for t in self.targets]

    def run(self):
        return self.start().wait()

    def cancel(self):
        """Stop queued scans from starting and ask running scans to stop. Cleanup still runs."""
        log("cancel requested: running scans will clean up and stop")
        self._cancel.set()

    def snapshot(self):
        """Current state of every scan, as plain dicts, for a dashboard."""
        with self._lock:
            return [self._results[t.key].to_dict() for t in self.targets]

    @property
    def done(self):
        with self._lock:
            return all(r.status in ("done", "failed", "cancelled") for r in self._results.values())

    # ---- internals ----
    def _set(self, key, result):
        with self._lock:
            self._results[key] = result
        if self.on_update:
            try:
                self.on_update(self.snapshot())
            except Exception as e:  # noqa: BLE001
                log(f"on_update callback failed: {e!r}")

    def _synthetic(self, t, exc, status=None):
        err = classify(exc, "queued")
        r = ScanResult(target=t.id, scan_id="", mode=self.scan_settings.mode,
                       status=status or ("cancelled" if isinstance(err, Cancelled) else "failed"),
                       error={**err.to_dict(), "detail": err.detail},
                       started_at=time.time(), finished_at=time.time())
        return r

    def _work(self, t):
        """Run one target to completion. Must not raise: any bug here would hide other scans."""
        try:
            if self._cancel.is_set():
                self._set(t.key, self._synthetic(t, Cancelled("cancelled before it started", stage="queued")))
                return
            if self._blocked is not None:
                self._set(t.key, self._synthetic(t, self._blocked, status="failed"))
                return
            attempt = 0
            while True:
                attempt += 1
                result = self._scan_once(t)
                result.attempts = attempt
                self._set(t.key, result)
                retryable = bool(result.error and result.error.get("retryable"))
                if result.status != "failed" or not retryable or attempt > self.batch_settings.retries:
                    return
                wait_s = self.batch_settings.retry_backoff_s * attempt
                log(f"retrying in {wait_s:.0f}s (attempt {attempt + 1}): {result.error['message']}", t.id)
                if self._cancel.wait(wait_s):
                    return
        except BaseException as e:  # noqa: BLE001
            log(f"internal error while scanning {t.id}: {e!r}", t.id)
            self._set(t.key, self._synthetic(t, e, status="failed"))

    def _scan_once(self, t):
        settings = dataclasses.replace(
            self.scan_settings,
            profile=t.profile or self.scan_settings.profile,
            region=t.region or self.scan_settings.region,
        )
        device = None
        if self._devices is not None:
            device = self._devices.get()
            settings = dataclasses.replace(settings, device=device)

        def progress(r):
            self._set(t.key, r)

        try:
            result = self.scan_fn(t.id, settings, progress=progress, cancel=self._cancel)
            if not isinstance(result, ScanResult):
                raise ScanError(f"scan function returned {type(result).__name__}, expected ScanResult")
            return result
        except Exception as e:  # noqa: BLE001  (scan_fn broke its "never raises" contract)
            log(f"scan function raised: {e!r}", t.id)
            return self._synthetic(t, e, status="failed")
        finally:
            if device is not None:
                self._devices.put(device)

    def _write_summary(self):
        results = [self._results[t.key] for t in self.targets]
        by_status = {}
        for r in results:
            by_status[r.status] = by_status.get(r.status, 0) + 1
        summary = {
            "batch_id": self.batch_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "max_parallel": self.batch_settings.max_parallel,
            "mode": self.scan_settings.mode,
            "by_status": by_status,
            "results": [r.to_dict() for r in results],
        }
        try:
            base = Path(self.scan_settings.outdir)
            base.mkdir(parents=True, exist_ok=True)
            (base / f"batch-{self.batch_id}.json").write_text(json.dumps(summary, indent=2))
        except OSError as e:
            log(f"could not write batch summary: {e}")
