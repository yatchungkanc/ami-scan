"""Upload scan results to S3 so they outlive a container (Fargate disks vanish when the task ends).

Layout under s3://<bucket>/<prefix>/ :
  <target>-<scan_id>/result.json, findings.csv, trivy.log   (and findings.json.gz with raw=True)
  batch-<batch_id>.json                                      batch summary
  scans-<batch_id>.db                                        SQLite result store for the batch
trivy's private cache directories are never uploaded.
"""
import gzip
import json
import shutil
import tempfile
import threading
import time
from pathlib import Path

import boto3

# result.json goes last: a reader that finds it knows the other files are already there.
SMALL_FILES = ("findings.csv", "trivy.log", "result.json")


def parse_s3_uri(uri):
    if not uri.startswith("s3://"):
        raise ValueError(f"not an s3:// uri: {uri}")
    bucket, _, prefix = uri[5:].partition("/")
    if not bucket:
        raise ValueError(f"no bucket in {uri}")
    return bucket, prefix.strip("/")


def _result_dirs(outdir, dirs=None):
    wanted = set(dirs) if dirs is not None else None
    return sorted(p for p in Path(outdir).iterdir() if p.is_dir() and (wanted is None or p.name in wanted))


def collect(outdir, batch_id=None, raw=False, dirs=None, extras=True):
    """(local_path, relative_key) pairs to upload. dirs limits which per-scan folders are included."""
    outdir = Path(outdir)
    items = []
    for d in _result_dirs(outdir, dirs):
        for name in SMALL_FILES:
            if (d / name).is_file():
                items.append((d / name, f"{d.name}/{name}"))
    if not extras:
        return items
    for f in sorted(outdir.glob("batch-*.json")):
        if batch_id is None or f.name == f"batch-{batch_id}.json":
            items.append((f, f.name))
    db = outdir / "scans.db"
    if db.is_file():
        items.append((db, f"scans-{batch_id or 'run'}.db"))
    return items


def upload_results(outdir, s3_uri, batch_id=None, raw=False, client=None, dirs=None, extras=True):
    """Upload results. Returns the list of keys written. Raises on any failure (caller decides the exit code).

    extras=False uploads only the per-scan folders (no batch summary, no database).
    Raw findings.json.gz is uploaded before result.json so that file stays last."""
    bucket, prefix = parse_s3_uri(s3_uri)
    s3 = client or boto3.client("s3")
    keys = []

    def key(rel):
        return f"{prefix}/{rel}" if prefix else rel

    files = collect(outdir, batch_id, dirs=dirs, extras=extras)
    last = [f for f in files if f[1].endswith("/result.json")]
    for path, rel in [f for f in files if f not in last]:
        s3.upload_file(str(path), bucket, key(rel))
        keys.append(key(rel))
    if raw:
        with tempfile.TemporaryDirectory() as tmp:
            for d in _result_dirs(outdir, dirs):
                src = d / "findings.json"
                if src.is_file():
                    gz = Path(tmp) / f"{d.name}.json.gz"
                    with open(src, "rb") as fi, gzip.open(gz, "wb") as fo:
                        shutil.copyfileobj(fi, fo)
                    s3.upload_file(str(gz), bucket, key(f"{d.name}/findings.json.gz"))
                    keys.append(key(f"{d.name}/findings.json.gz"))
    for path, rel in last:
        s3.upload_file(str(path), bucket, key(rel))
        keys.append(key(rel))
    return keys


class StatusReporter:
    """Keeps a small JSON status file in S3 current while a scan runs (the console reads it for progress).

    update(result_dict) writes at once when the stage changes; a background thread rewrites the latest
    snapshot every `interval_s` so a reader can tell a live scan from a dead one by `updated_at`.
    A failed write is logged and ignored: progress is a convenience, never a reason to fail a scan."""

    def __init__(self, uri, client=None, interval_s=30.0, log=print, clock=None):
        self.bucket, self.key = parse_s3_uri(uri)
        self.s3 = client or boto3.client("s3")
        self.interval_s, self.log = interval_s, log
        self._clock = clock or time.time
        self._last = None
        self._stage = self._status = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._beat, name="status", daemon=True)
        self._thread.start()
        return self

    def _beat(self):
        while not self._stop.wait(self.interval_s):
            self._write()

    def update(self, snapshot):
        with self._lock:
            self._last = dict(snapshot)
            changed = snapshot.get("stage") != self._stage or snapshot.get("status") != self._status
            self._stage, self._status = snapshot.get("stage"), snapshot.get("status")
        if changed:
            self._write()

    def _write(self):
        with self._lock:
            if self._last is None:
                return
            body = {**self._last, "updated_at": self._clock()}
        try:
            self.s3.put_object(Bucket=self.bucket, Key=self.key, Body=json.dumps(body).encode(),
                               ContentType="application/json")
        except Exception as e:  # noqa: BLE001
            self.log(f"could not write status file: {e!r}")

    def stop(self, final=None):
        """Stop the heartbeat; write one last time (with `final` if given)."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if final is not None:
            with self._lock:
                self._last = dict(final)
        self._write()
