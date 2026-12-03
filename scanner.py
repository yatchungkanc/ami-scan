"""Scan one AMI or EC2 instance for vulnerabilities. Library code, no CLI.

`scan_ami()` is the entry point. It never raises for a scan problem: it always returns a
ScanResult whose status is "done", "failed" or "cancelled", with a classified error on failure.
That is what lets a batch keep going when one AMI breaks.

Modes
  vm   Local. Runs `trivy vm ebs:<snapshot>` (EBS Direct APIs). No volume attach or mount.
  ec2  Orchestrates an existing scanner EC2 instance: create volume from the snapshot, attach,
       mount read-only, run Trivy over SSM, upload results to S3, then detach and delete the volume.

Target
  ami-xxxx  scans the root snapshot of the AMI
  i-xxxx    snapshots the instance's root volume first (works when stopped), deletes that
            temporary snapshot afterwards
"""
import csv
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

import boto3
from botocore.config import Config

from errors import (Cancelled, ScanError, ScanTimeout, ScannerError, TargetError, classify)

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def log(msg, target=None):
    prefix = f"[{time.strftime('%H:%M:%S')}]" + (f" [{target}]" if target else "")
    print(f"{prefix} {msg}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Settings, context, result
# --------------------------------------------------------------------------
@dataclass
class ScanSettings:
    mode: str = "vm"                      # vm | ec2
    profile: str | None = None
    region: str | None = None
    outdir: str = "scan-results"
    scanner_instance: str | None = None   # ec2 mode
    bucket: str | None = None             # ec2 mode
    device: str = "/dev/sdf"              # ec2 mode; the batch runner hands each scan its own
    remote_trivy_args: str = ""           # ec2 mode
    skip_db_update: bool = False          # set by the batch runner after it primes the DB once
    scan_timeout_s: int = 3600            # vm mode: kill trivy after this long
    meta: dict = field(default_factory=dict)   # free-form key=value pairs copied into result.json (account, label, ...)
    # image scans: environment variables (TRIVY_USERNAME/TRIVY_PASSWORD or TRIVY_REGISTRY_TOKEN) for the registry.
    # Secret: kept out of repr and comparisons, never written to result.json.
    registry_env: dict = field(default_factory=dict, repr=False, compare=False)


@dataclass
class ScanResult:
    target: str
    scan_id: str
    mode: str
    status: str = "queued"                # queued | running | done | failed | cancelled
    stage: str = "queued"
    pct: int | None = None
    message: str = ""
    error: dict | None = None
    warnings: list = field(default_factory=list)
    outdir: str = ""
    snapshot_id: str | None = None
    os: dict = field(default_factory=dict)
    eosl: bool = False
    counts: dict = field(default_factory=dict)
    fixable: dict = field(default_factory=dict)
    total: int = 0
    attempts: int = 1
    started_at: float | None = None
    finished_at: float | None = None
    peak_mem_mb: int | None = None        # highest resident memory seen for trivy (Linux only); use it to size machines
    trivy_version: str | None = None      # provenance: which trivy and which vulnerability DB produced this result
    db_updated_at: str | None = None      # when that DB was built upstream (ISO, UTC); findings change as this moves
    java_db_updated_at: str | None = None
    unique_cves: int | None = None        # distinct CVE ids (a kernel CVE repeats once per sub-package in `total`)
    meta: dict = field(default_factory=dict)
    task_id: str | None = None            # Fargate task id when the scan ran as its own task

    @property
    def duration_s(self):
        if self.started_at is None:
            return 0.0
        return round((self.finished_at or time.time()) - self.started_at, 1)

    def to_dict(self):
        d = asdict(self)
        d["duration_s"] = self.duration_s
        return d


class ScanContext:
    """Passed through the scan functions: progress reporting, warnings and cancellation."""

    def __init__(self, result, progress=None, cancel=None):
        self.result = result
        self._progress = progress
        self._cancel = cancel or threading.Event()
        self.temp_snapshot = None  # set as soon as we create one, so cleanup always sees it

    def stage(self, name, pct=None, message=""):
        r = self.result
        r.stage, r.pct, r.message = name, pct, message
        if message:
            log(message, r.target)
        if self._progress:
            try:
                self._progress(r)
            except Exception as e:  # a broken UI callback must never break a scan
                log(f"progress callback failed: {e!r}", r.target)

    def warn(self, msg):
        self.result.warnings.append(msg)
        log(f"warning: {msg}", self.result.target)

    def cancelled(self):
        return self._cancel.is_set()

    def check_cancel(self):
        if self._cancel.is_set():
            raise Cancelled("scan cancelled", stage=self.result.stage)


def tags(scan_id, resource_type, target):
    return [{
        "ResourceType": resource_type,
        "Tags": [
            {"Key": "scanner", "Value": "ami-vuln"},
            {"Key": "scan-id", "Value": scan_id},
            {"Key": "scan-target", "Value": target},
        ],
    }]


# --------------------------------------------------------------------------
# Resolve target -> snapshot
# --------------------------------------------------------------------------
def resolve_snapshot(ec2, target, scan_id, ctx):
    """Return the snapshot id to scan. Records any temporary snapshot on ctx for cleanup."""
    if target.startswith("ami-"):
        images = ec2.describe_images(ImageIds=[target])["Images"]
        if not images:
            raise TargetError(f"{target} not found in this account and region")
        img = images[0]
        root = img["RootDeviceName"]
        for m in img.get("BlockDeviceMappings", []):
            if m["DeviceName"] == root and "Ebs" in m:
                ctx.stage("resolve", 10, f"root snapshot {m['Ebs']['SnapshotId']}")
                return m["Ebs"]["SnapshotId"]
        raise TargetError(f"{target} has no EBS root device (instance-store AMI?)")

    if target.startswith("i-"):
        reservations = ec2.describe_instances(InstanceIds=[target])["Reservations"]
        if not reservations:
            raise TargetError(f"{target} not found in this account and region")
        inst = reservations[0]["Instances"][0]
        state = inst["State"]["Name"]
        root = inst["RootDeviceName"]
        vols = [m["Ebs"]["VolumeId"] for m in inst["BlockDeviceMappings"]
                if m["DeviceName"] == root and "Ebs" in m]
        if not vols:
            raise TargetError(f"{target} has no EBS root volume")
        ctx.stage("resolve", 5, f"{target} is {state}; snapshotting root volume {vols[0]}")
        if state == "running":
            ctx.warn("snapshot of a running instance is crash-consistent only")
        snap = ec2.create_snapshot(
            VolumeId=vols[0],
            Description=f"ami-vuln scan {scan_id} of {target}",
            TagSpecifications=tags(scan_id, "snapshot", target),
        )["SnapshotId"]
        ctx.temp_snapshot = snap
        ec2.get_waiter("snapshot_completed").wait(
            SnapshotIds=[snap], WaiterConfig={"Delay": 15, "MaxAttempts": 240}
        )
        return snap

    raise TargetError("target must start with ami- or i-")


# (pattern, what happened, what to do). First match wins, so put specific causes first.
_TRIVY_DIAGNOSES = [
    (r"x509: certificate signed by unknown authority|certificate verify failed|tls: failed to verify certificate",
     "a TLS certificate could not be verified (a proxy that inspects traffic is the usual cause)",
     "Give the scanner your proxy's root CA: in the container mount it (see RUNBOOK 'TLS inspection'); "
     "on a Mac install it in the system trust store."),
    (r"UNAUTHORIZED|401 Unauthorized|authentication required|unauthorized: ",
     "the registry refused the credentials",
     "Connect to Artifactory again with a fresh identity token (it may have expired), and check that the user can read the repository. "
     "If the token worked for listing but not for pulling, the registry may need the user name too."),
    (r"MANIFEST_UNKNOWN|manifest unknown|NAME_UNKNOWN|DENIED|403 Forbidden",
     "the registry has no such image, or this user may not read it",
     "Check the image and tag still exist, that the Docker host in the reference is the registry's own hostname "
     "(AMI_SCAN_ARTIFACTORY_DOCKER_HOST), and the user's permissions."),
    (r"failed to download vulnerability DB|OCI repository error|trivy-db",
     "the vulnerability database could not be downloaded",
     "Check outbound access to mirror.gcr.io and ghcr.io (NAT, firewall, proxy)."),
    (r"ExpiredToken|token has expired|security token included in the request is expired",
     "AWS credentials expired during the scan",
     "Sign in again (aws sso login) and, for the container, re-export credentials and restart it."),
    (r"AccessDenied|UnauthorizedOperation|not authorized to perform|ebs:(Get|List)SnapshotBlock",
     "AWS denied a call (likely reading the snapshot through the EBS Direct API)",
     "The role needs ebs:ListSnapshotBlocks and ebs:GetSnapshotBlock on the snapshot, and kms:Decrypt on its key if encrypted."),
    (r"kms|KMS", "the snapshot's KMS key could not be used", "Grant kms:Decrypt on the snapshot's key to the scanning role."),
    (r"no space left on device", "the scanner ran out of disk space", "Raise the task's ephemeral storage or free space, then rescan."),
    (r"i/o timeout|connection refused|no such host|Temporary failure in name resolution",
     "a network call failed", "Check DNS and outbound connectivity from where the scanner runs."),
]


def diagnose_trivy_log(text):
    """(reason, hint) read from the end of a failed trivy log. Both may be empty."""
    if not text:
        return "", ""
    for pattern, reason, hint in _TRIVY_DIAGNOSES:
        if re.search(pattern, text):
            return reason, hint
    fatal = re.findall(r"FATAL\s+(?:Fatal error\s+)?(.+)", text)
    return (fatal[-1].strip()[:200] if fatal else ""), ""



def _peak_rss_mb(pid):
    """Peak resident memory of a process in MB from /proc (Linux), or None."""
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def diagnose_exit(rc, log_text):
    """(reason, hint) for a failed trivy process: signals first (a kill leaves nothing useful in the log)."""
    if rc is not None and rc < 0:
        try:
            name = signal.Signals(-rc).name
        except ValueError:
            name = f"signal {-rc}"
        if rc == -9:
            return ("trivy was killed (SIGKILL), almost always because the machine ran out of memory",
                    "Run fewer scans at once (--max-parallel or AMI_SCAN_MAX_PARALLEL), or give the scanner more "
                    "memory (podman machine set --memory 8192; on Fargate raise MEMORY). Finished scans log "
                    "'trivy peak memory' so you can size it.")
        return f"trivy was stopped by {name}", ""
    return diagnose_trivy_log(log_text)

# --------------------------------------------------------------------------
# Mode: vm (local trivy vm)
# --------------------------------------------------------------------------
def _tail_file(path, lines=15):
    try:
        return "\n".join(Path(path).read_text(errors="replace").strip().splitlines()[-lines:])
    except OSError:
        return ""


def shared_trivy_cache():
    """Where trivy keeps its downloaded vulnerability DB by default."""
    if os.environ.get("TRIVY_CACHE_DIR"):
        return Path(os.environ["TRIVY_CACHE_DIR"])
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "trivy"
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "trivy"


def make_scan_cache(cache_dir, shared=None):
    """Give one scan its own trivy cache directory.

    trivy keeps a per-scan layer cache (fanal.db) that only one process may open. Two scans sharing
    one cache dir make the second fail with "cache may be in use by another process". So each scan
    gets a private cache dir, and the large vulnerability DBs are linked in from the shared cache.
    Returns (db_linked, java_db_linked): linked DBs must not be updated by the scan.
    """
    shared = Path(shared) if shared else shared_trivy_cache()
    cache_dir.mkdir(parents=True, exist_ok=True)
    linked = {"db": False, "java-db": False}
    for name in linked:
        src = shared / name
        if (src / ("trivy.db" if name == "db" else "trivy-java.db")).exists():
            link = cache_dir / name
            if not link.exists() and not link.is_symlink():
                link.symlink_to(src, target_is_directory=True)
            linked[name] = True
    return linked["db"], linked["java-db"]


def remove_scan_cache(cache_dir):
    """Delete a scan's private cache. Unlink the DB symlinks first so the shared DB is never touched."""
    for name in ("db", "java-db"):
        link = cache_dir / name
        if link.is_symlink():
            link.unlink()
    shutil.rmtree(cache_dir, ignore_errors=True)


def _record_db_provenance(result, cache_dir):
    """Note which trivy and which DB build this scan used, read from the scan's own cache dir."""
    import trivydb  # here, not at the top: trivydb imports this module
    try:
        result.trivy_version = trivydb.trivy_version()
        db = trivydb.read_metadata(cache_dir / "db")
        jdb = trivydb.read_metadata(cache_dir / "java-db")
        result.db_updated_at = db and db.get("updated_at")
        result.java_db_updated_at = jdb and jdb.get("updated_at")
        if result.db_updated_at:
            log(f"trivy {result.trivy_version}, vulnerability DB built {result.db_updated_at}", result.target)
    except Exception as e:  # noqa: BLE001  provenance must never fail a scan
        log(f"could not read DB details: {e!r}", result.target)


def run_vm(settings, session, snap, outdir, ctx):
    cache_dir = outdir / "trivy-cache"
    db_linked, java_linked = make_scan_cache(cache_dir)
    cmd = [
        "trivy", "vm",
        "--scanners", "vuln",
        "--format", "json",
        "--output", str(outdir / "findings.json"),
        "--aws-region", session.region_name,
        "--cache-dir", str(cache_dir),
        "--debug",
    ]
    # Never let parallel scans write to the shared DB. Without a shared DB, this scan downloads its own.
    if db_linked or settings.skip_db_update:
        cmd.append("--skip-db-update")
    if java_linked:
        cmd.append("--skip-java-db-update")
    cmd.append(f"ebs:{snap}")
    env = os.environ.copy()
    if settings.profile:
        env["AWS_PROFILE"] = settings.profile
    _exec_trivy(cmd, env, settings, outdir, cache_dir, ctx)


def _exec_trivy(cmd, env, settings, outdir, cache_dir, ctx, secrets=()):
    """Run one trivy process to completion (shared by vm and image scans): watch for cancel and timeout, record
    peak memory and DB provenance, remove the private cache, and raise ScannerError with a diagnosis on failure.
    `secrets` are strings (registry tokens) scrubbed from trivy.log afterwards."""
    logfile = outdir / "trivy.log"
    ctx.stage("scan", None, "running: " + " ".join(cmd))

    try:
        with open(logfile, "wb") as lf:
            proc = subprocess.Popen(cmd, env=env, stdout=lf, stderr=subprocess.STDOUT)
            deadline = time.time() + settings.scan_timeout_s
            peak = None
            try:
                while True:
                    rc = proc.poll()
                    if rc is not None:
                        break
                    seen = _peak_rss_mb(getattr(proc, "pid", None))
                    if seen and (peak is None or seen > peak):
                        peak = seen
                    if ctx.cancelled():
                        raise Cancelled("scan cancelled", stage="scan")
                    if time.time() > deadline:
                        raise ScanTimeout(f"trivy did not finish in {settings.scan_timeout_s}s", stage="scan")
                    time.sleep(1)
            except BaseException:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                raise
    finally:
        _record_db_provenance(ctx.result, cache_dir)  # before the cache (and the links to the shared DBs) is removed
        remove_scan_cache(cache_dir)
        _scrub(logfile, secrets)
    if peak:
        ctx.result.peak_mem_mb = peak
        log(f"trivy peak memory {peak} MB", ctx.result.target)
    if rc != 0:
        reason, hint = diagnose_exit(rc, _tail_file(logfile, 200))
        msg = f"trivy exited with code {rc}" + (f": {reason}" if reason else "")
        raise ScannerError(msg, stage="scan", detail=_tail_file(logfile),
                           hint=(hint + " " if hint else "") + f"Full log: {logfile}")


def _scrub(path, secrets):
    """Replace every secret in a log file with ***. Best effort: a log we cannot rewrite is removed instead."""
    secrets = [x for x in secrets if x]
    if not secrets:
        return
    try:
        text = Path(path).read_text(errors="replace")
        if any(x in text for x in secrets):
            for x in secrets:
                text = text.replace(x, "***")
            Path(path).write_text(text)
    except OSError:
        try:
            Path(path).unlink()
        except OSError:
            pass


# --------------------------------------------------------------------------
# Container images (Artifactory): trivy image, pulled straight from the registry
# --------------------------------------------------------------------------
def run_image(settings, ref, outdir, ctx):
    """`trivy image --image-src remote <ref>`: no Docker daemon, nothing is run, layers are only read.
    Registry credentials go to trivy through its environment, never on the command line."""
    import artifactory  # here, not at the top: keeps the AWS scanning path free of it
    cache_dir = outdir / "trivy-cache"
    db_linked, java_linked = make_scan_cache(cache_dir)
    cmd = ["trivy", "image", "--image-src", "remote", "--scanners", "vuln", "--format", "json",
           "--output", str(outdir / "findings.json"), "--cache-dir", str(cache_dir), "--debug"]
    if db_linked or settings.skip_db_update:
        cmd.append("--skip-db-update")
    if java_linked:
        cmd.append("--skip-java-db-update")
    cmd.append(ref)
    env = os.environ.copy()
    for k in ("TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN"):
        env.pop(k, None)   # only the credentials chosen for this reference are used
    creds = dict(settings.registry_env or {}) or artifactory.credentials_from_env(ref)
    env.update(creds)
    _exec_trivy(cmd, env, settings, outdir, cache_dir, ctx, secrets=list(creds.values()))


def safe_name(text, limit=80):
    """A file-system safe version of an image reference, for the result directory name."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")[:limit] or "image"


# --------------------------------------------------------------------------
# Mode: ec2 (scanner instance over SSM)
# --------------------------------------------------------------------------
REMOTE_SCRIPT = r"""
set -euo pipefail
VOLID=__VOLID__
DEV=/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_$VOLID
MNT=$(mktemp -d /mnt/scan.XXXXXX)
WORK=$(mktemp -d)
cleanup() { umount "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

for i in $(seq 1 30); do [ -e "$DEV" ] && break; sleep 2; done
[ -e "$DEV" ] || { echo "device $DEV not found" >&2; exit 1; }
REAL=$(readlink -f "$DEV")
udevadm settle || true

# largest partition = root; fall back to the whole device if unpartitioned
PART=$(lsblk -lnpb -o NAME,TYPE,SIZE "$REAL" | awk '$2=="part"{print $3, $1}' | sort -rn | head -1 | cut -d' ' -f2)
PART=${PART:-$REAL}

FST=$(blkid -o value -s TYPE "$PART" || true)
echo "partition=$PART fstype=$FST" >&2
OPTS="ro,nosuid,noexec,nodev"
[ "$FST" = "xfs" ] && OPTS="$OPTS,nouuid"
[ "$FST" = "ext4" ] && OPTS="$OPTS,noload"
if [ "$FST" = "LVM2_member" ]; then echo "LVM layout not supported by this script" >&2; exit 2; fi
mount -o "$OPTS" "$PART" "$MNT"

trivy rootfs --quiet --scanners vuln --format json --output "$WORK/findings.json" __TRIVY_ARGS__ "$MNT"
trivy rootfs --quiet --format cyclonedx --output "$WORK/sbom.cdx.json" __TRIVY_ARGS__ "$MNT" || true
cp "$MNT/etc/os-release" "$WORK/os-release.txt" 2>/dev/null || true
aws s3 cp --recursive --only-show-errors "$WORK" "s3://__BUCKET__/__PREFIX__/"
echo "uploaded to s3://__BUCKET__/__PREFIX__/" >&2
"""


def ssm_run(ssm, instance_id, script, ctx, timeout_s=1800):
    cmd_id = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName="AWS-RunShellScript",
        Parameters={"commands": [script], "executionTimeout": [str(timeout_s)]},
    )["Command"]["CommandId"]
    log(f"SSM command {cmd_id} sent", ctx.result.target)
    deadline = time.time() + timeout_s + 60
    while time.time() < deadline:
        if ctx.cancelled():
            try:
                ssm.cancel_command(CommandId=cmd_id, InstanceIds=[instance_id])
            except Exception as e:  # noqa: BLE001
                ctx.warn(f"could not cancel SSM command {cmd_id}: {e}")
            raise Cancelled("scan cancelled", stage="scan")
        time.sleep(4)
        try:
            inv = ssm.get_command_invocation(CommandId=cmd_id, InstanceId=instance_id)
        except ssm.exceptions.InvocationDoesNotExist:
            continue
        status = inv["Status"]
        if status in ("Pending", "InProgress", "Delayed"):
            continue
        if status == "Success":
            return inv.get("StandardErrorContent", "")
        stderr = inv.get("StandardErrorContent", "")
        raise ScannerError(
            f"remote scan {status.lower()}", stage="scan",
            detail=f"--- stderr ---\n{stderr}\n--- stdout ---\n{inv.get('StandardOutputContent', '')}",
            hint=stderr.strip().splitlines()[-1] if stderr.strip() else None,
        )
    raise ScanTimeout("SSM command did not finish in time", stage="scan")


def run_ec2(settings, target, session, ec2, snap, scan_id, outdir, ctx):
    if not (settings.scanner_instance and settings.bucket):
        raise TargetError("ec2 mode needs scanner_instance and bucket")
    ssm = session.client("ssm")
    s3 = session.client("s3")

    scanners = ec2.describe_instances(InstanceIds=[settings.scanner_instance])["Reservations"]
    if not scanners:
        raise TargetError(f"scanner instance {settings.scanner_instance} not found")
    az = scanners[0]["Instances"][0]["Placement"]["AvailabilityZone"]

    ctx.stage("scan", 20, f"creating volume from {snap} in {az}")
    vol = ec2.create_volume(
        SnapshotId=snap, AvailabilityZone=az, VolumeType="gp3",
        TagSpecifications=tags(scan_id, "volume", target),
    )["VolumeId"]
    attached = False
    try:
        ec2.get_waiter("volume_available").wait(VolumeIds=[vol])
        ctx.check_cancel()
        ec2.attach_volume(VolumeId=vol, InstanceId=settings.scanner_instance, Device=settings.device)
        attached = True
        ec2.get_waiter("volume_in_use").wait(VolumeIds=[vol])
        ctx.stage("scan", 35, f"{vol} attached at {settings.device}; running remote scan")

        prefix = f"ami-scan/{scan_id}"
        script = (
            REMOTE_SCRIPT
            .replace("__VOLID__", vol.replace("-", ""))
            .replace("__BUCKET__", settings.bucket)
            .replace("__PREFIX__", prefix)
            .replace("__TRIVY_ARGS__", settings.remote_trivy_args)
        )
        stderr = ssm_run(ssm, settings.scanner_instance, script, ctx)
        if stderr.strip():
            log("remote stderr:\n" + stderr.strip(), target)

        ctx.stage("scan", 85, "downloading results")
        for name in ("findings.json", "sbom.cdx.json", "os-release.txt"):
            try:
                s3.download_file(settings.bucket, f"{prefix}/{name}", str(outdir / name))
            except Exception as e:  # noqa: BLE001
                # only findings.json is required; summarise() fails if it is missing
                ctx.warn(f"{name} not downloaded: {e}")
    finally:
        ctx.stage("cleanup", 90, f"cleaning up volume {vol}")
        try:
            if attached:
                ec2.detach_volume(VolumeId=vol, Force=ctx.cancelled())
            ec2.get_waiter("volume_available").wait(
                VolumeIds=[vol], WaiterConfig={"Delay": 5, "MaxAttempts": 60}
            )
            ec2.delete_volume(VolumeId=vol)
        except Exception as e:  # noqa: BLE001
            ctx.warn(f"LEAKED volume {vol}: cleanup failed ({e}). Delete it manually (tag scanner=ami-vuln).")


# --------------------------------------------------------------------------
# Parse results
# --------------------------------------------------------------------------
def summarise(outdir, result):
    """Fill the result's counts from findings.json and write findings.csv."""
    path = outdir / "findings.json"
    if not path.exists():
        raise ScannerError("scanner produced no findings.json", stage="parse",
                           detail=_tail_file(outdir / "trivy.log"))
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise ScannerError(f"findings.json is not valid JSON: {e}", stage="parse") from e

    rows, os_info = [], data.get("Metadata", {}).get("OS", {}) or {}
    for res in data.get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            rows.append({
                "target": res.get("Target", ""),
                "package": v.get("PkgName", ""),
                "installed": v.get("InstalledVersion", ""),
                "cve": v.get("VulnerabilityID", ""),
                "severity": v.get("Severity", "UNKNOWN"),
                "fixed_version": v.get("FixedVersion", ""),
                "status": v.get("Status", ""),
                "title": v.get("Title", ""),
            })
    fields = ["target", "package", "installed", "cve", "severity", "fixed_version", "status", "title"]
    with open(outdir / "findings.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    counts = Counter(r["severity"] for r in rows)
    fixable = Counter(r["severity"] for r in rows if r["fixed_version"])
    result.counts = {s: counts.get(s, 0) for s in SEVERITIES}
    result.fixable = {s: fixable.get(s, 0) for s in SEVERITIES}
    result.total = len(rows)
    result.unique_cves = len({r["cve"] for r in rows})
    result.os = {"family": os_info.get("Family", ""), "name": os_info.get("Name", "")}
    result.eosl = bool(os_info.get("EOSL"))
    if not os_info.get("Family"):
        # No OS packages were matched, so only language packages (e.g. Go binaries) were checked.
        # A low count here means "not scanned", not "clean".
        result.warnings.append(
            "OS_NOT_DETECTED: trivy could not identify the operating system, so OS packages were not "
            "scanned. Causes seen or suspected: LVM or unsupported disk layout, or a stale trivy cache. "
            "Treat these results as incomplete and re-scan.")


def write_result_file(result, outdir):
    """Write result.json for a result that never reached scan_ami (e.g. blocked by a stale DB, cancelled
    while queued), so a one-scan task always leaves the file that marks it complete. Returns the path or None."""
    outdir = Path(outdir)
    path = outdir / "result.json"
    if path.exists():
        return path
    try:
        outdir.mkdir(parents=True, exist_ok=True)
        result.outdir = str(outdir)
        path.write_text(json.dumps(result.to_dict(), indent=2))
        return path
    except OSError as e:
        log(f"could not write result.json: {e}", result.target)
        return None


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
def scan_ami(target, settings, *, progress=None, cancel=None, scan_id=None):
    """Scan one target. Always returns a ScanResult; never raises for scan problems."""
    scan_id = scan_id or uuid.uuid4().hex[:8]
    outdir = Path(settings.outdir) / f"{target}-{scan_id}"
    result = ScanResult(target=target, scan_id=scan_id, mode=settings.mode,
                        status="running", outdir=str(outdir), started_at=time.time(),
                        meta=dict(settings.meta or {}))
    ctx = ScanContext(result, progress, cancel)
    ec2 = None
    try:
        if settings.mode not in ("vm", "ec2"):
            raise TargetError(f"unknown mode {settings.mode!r}")
        outdir.mkdir(parents=True, exist_ok=True)
        ctx.stage("resolve", 2, "starting")
        ctx.check_cancel()

        session = boto3.Session(profile_name=settings.profile, region_name=settings.region)
        if not session.region_name:
            raise TargetError("no region set: pass region or configure one for the profile")
        ec2 = session.client("ec2", config=Config(retries={"max_attempts": 8, "mode": "adaptive"}))

        snap = resolve_snapshot(ec2, target, scan_id, ctx)
        result.snapshot_id = snap
        ctx.check_cancel()

        if settings.mode == "vm":
            run_vm(settings, session, snap, outdir, ctx)
        else:
            run_ec2(settings, target, session, ec2, snap, scan_id, outdir, ctx)

        ctx.stage("parse", 95, "parsing findings")
        summarise(outdir, result)
        result.status = "done"
    except BaseException as e:  # noqa: BLE001  (KeyboardInterrupt is re-raised below)
        err = classify(e, result.stage)
        result.error = {**err.to_dict(), "detail": err.detail}
        result.status = "cancelled" if isinstance(err, Cancelled) else "failed"
        log(f"{result.status}: [{err.code}] {err.message}", target)
        if err.detail:
            log("detail:\n" + err.detail, target)
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
    finally:
        if ctx.temp_snapshot and ec2 is not None:
            try:
                ec2.delete_snapshot(SnapshotId=ctx.temp_snapshot)
                log(f"deleted temporary snapshot {ctx.temp_snapshot}", target)
            except Exception as e:  # noqa: BLE001
                ctx.warn(f"LEAKED snapshot {ctx.temp_snapshot}: cleanup failed ({e})")
        result.finished_at = time.time()
        result.stage = "done" if result.status == "done" else result.stage
        result.pct = 100 if result.status == "done" else result.pct
        try:
            outdir.mkdir(parents=True, exist_ok=True)
            (outdir / "result.json").write_text(json.dumps(result.to_dict(), indent=2))
        except OSError as e:
            log(f"could not write result.json: {e}", target)
        if progress:
            try:
                progress(result)
            except Exception:  # noqa: BLE001
                pass
    return result


OS_NOT_DETECTED_IMAGE = (
    "OS_NOT_DETECTED: trivy found no operating system package database in this image (a distroless or scratch "
    "image, or a base it does not know), so only language packages were checked. A low count means 'not scanned', "
    "not 'clean'.")


def scan_image(target, settings, *, progress=None, cancel=None, scan_id=None):
    """Scan one container image, target 'image:<host>/<repo>/<image>:<tag>'. Same contract as scan_ami:
    always returns a ScanResult, never raises for scan problems."""
    import artifactory
    scan_id = scan_id or uuid.uuid4().hex[:8]
    outdir = Path(settings.outdir) / f"{safe_name(target[len(artifactory.IMAGE_PREFIX):])}-{scan_id}"
    result = ScanResult(target=target, scan_id=scan_id, mode="image",
                        status="running", outdir=str(outdir), started_at=time.time(),
                        meta=dict(settings.meta or {}))
    ctx = ScanContext(result, progress, cancel)
    try:
        ref = artifactory.image_ref(target)
        outdir.mkdir(parents=True, exist_ok=True)
        ctx.stage("resolve", 2, "starting")
        ctx.check_cancel()
        run_image(settings, ref, outdir, ctx)
        ctx.stage("parse", 95, "parsing findings")
        summarise(outdir, result)
        result.warnings = [OS_NOT_DETECTED_IMAGE if w.startswith("OS_NOT_DETECTED") else w for w in result.warnings]
        result.status = "done"
    except BaseException as e:  # noqa: BLE001  (KeyboardInterrupt is re-raised below)
        if isinstance(e, ValueError):
            e = TargetError(str(e), stage=result.stage)
        err = classify(e, result.stage)
        result.error = {**err.to_dict(), "detail": err.detail}
        result.status = "cancelled" if isinstance(err, Cancelled) else "failed"
        log(f"{result.status}: [{err.code}] {err.message}", target)
        if err.detail:
            log("detail:\n" + err.detail, target)
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
    finally:
        result.finished_at = time.time()
        result.stage = "done" if result.status == "done" else result.stage
        result.pct = 100 if result.status == "done" else result.pct
        try:
            outdir.mkdir(parents=True, exist_ok=True)
            (outdir / "result.json").write_text(json.dumps(result.to_dict(), indent=2))
        except OSError as e:
            log(f"could not write result.json: {e}", target)
        if progress:
            try:
                progress(result)
            except Exception:  # noqa: BLE001
                pass
    return result


def scan_target(target, settings, **kw):
    """Scan an AWS target (ami-/i-) or an Artifactory image (image:...): picks scan_ami or scan_image."""
    if isinstance(target, str) and target.startswith("image:"):
        return scan_image(target, settings, **kw)
    return scan_ami(target, settings, **kw)
