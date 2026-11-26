"""Upload scan results to S3 so they outlive a container (Fargate disks vanish when the task ends).

Layout under s3://<bucket>/<prefix>/ :
  <target>-<scan_id>/result.json, findings.csv, trivy.log   (and findings.json.gz with raw=True)
  batch-<batch_id>.json                                      batch summary
  scans-<batch_id>.db                                        SQLite result store for the batch
trivy's private cache directories are never uploaded.
"""
import gzip
import shutil
import tempfile
from pathlib import Path

import boto3

SMALL_FILES = ("result.json", "findings.csv", "trivy.log")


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


def collect(outdir, batch_id=None, raw=False, dirs=None):
    """(local_path, relative_key) pairs to upload. dirs limits which per-scan folders are included."""
    outdir = Path(outdir)
    items = []
    for d in _result_dirs(outdir, dirs):
        for name in SMALL_FILES:
            if (d / name).is_file():
                items.append((d / name, f"{d.name}/{name}"))
    for f in sorted(outdir.glob("batch-*.json")):
        if batch_id is None or f.name == f"batch-{batch_id}.json":
            items.append((f, f.name))
    db = outdir / "scans.db"
    if db.is_file():
        items.append((db, f"scans-{batch_id or 'run'}.db"))
    return items


def upload_results(outdir, s3_uri, batch_id=None, raw=False, client=None, dirs=None):
    """Upload results. Returns the list of keys written. Raises on any failure (caller decides the exit code)."""
    bucket, prefix = parse_s3_uri(s3_uri)
    s3 = client or boto3.client("s3")
    keys = []

    def key(rel):
        return f"{prefix}/{rel}" if prefix else rel

    for path, rel in collect(outdir, batch_id, dirs=dirs):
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
    return keys
