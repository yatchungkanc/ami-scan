"""Trivy and its vulnerability databases: what is installed, how fresh it is, refreshing it, and a detection canary.

Trivy downloads two databases as OCI images into its cache directory:
  db/       vulnerability DB (trivy-db). Rebuilt upstream about every 12 hours; metadata.json says when
            it was built (UpdatedAt) and when trivy will look again (NextUpdate).
  java-db/  index used to identify jar files (trivy-java-db). Updated about daily.
Trivy refreshes a DB by itself only after NextUpdate has passed. Nothing here pins a DB version.

  python trivydb.py status          show trivy version, DB dates and freshness
  python trivydb.py selftest        refresh the DBs if needed, then run the detection canary (exit 1 on failure)
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from errors import ScanError
from scanner import log, shared_trivy_cache

DEFAULT_MAX_AGE_H = 48

# An old Alpine root with a vulnerable openssl. Old Alpine advisories never go away, so a healthy
# DB always reports CVEs here. No network or disk image needed.
CANARY_FILES = {
    "etc/alpine-release": "3.9.0\n",
    "etc/os-release": 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.9.0\n',
    "lib/apk/db/installed": "C:Q1abc=\nP:openssl\nV:1.1.1a-r1\nA:x86_64\nS:1\nI:1\nT:t\nU:u\nL:l\no:openssl\nm:m\nt:0\nc:c\n\n",
}


class StaleDatabaseError(ScanError):
    code = "DB_STALE"


class DatabaseError(ScanError):
    """The vulnerability database is missing, unreadable, or failed the canary."""
    code = "DB_UNAVAILABLE"


def _parse_time(text):
    """ISO time from trivy's metadata ('2026-11-26T13:14:47.38824716Z', nanoseconds) -> aware datetime, or None."""
    if not isinstance(text, str) or not text:
        return None
    t = text.strip().replace("Z", "+00:00")
    if "." in t:  # trim nanoseconds to microseconds, which datetime understands
        head, rest = t.split(".", 1)
        frac = "".join(c for c in rest if c.isdigit())[:6]
        tz = rest[len([c for c in rest if c.isdigit()]):]
        t = f"{head}.{frac}{tz}"
    try:
        d = datetime.fromisoformat(t)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def read_metadata(db_dir):
    """metadata.json of one DB directory as {version, updated_at, next_update, downloaded_at} (ISO strings), or None."""
    try:
        raw = json.loads((Path(db_dir) / "metadata.json").read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    out = {"version": raw.get("Version")}
    for key, name in (("UpdatedAt", "updated_at"), ("NextUpdate", "next_update"), ("DownloadedAt", "downloaded_at")):
        d = _parse_time(raw.get(key))
        out[name] = d.isoformat() if d else None
    return out


_version_lock = threading.Lock()
_version_cache = {}


def trivy_version():
    """The trivy binary's version, e.g. '0.76.2'; None if trivy cannot be run. Cached for the process."""
    with _version_lock:
        if "v" not in _version_cache:
            try:
                p = subprocess.run(["trivy", "--version", "--format", "json"], capture_output=True, text=True, timeout=30)
                _version_cache["v"] = json.loads(p.stdout).get("Version") if p.returncode == 0 else None
            except (OSError, ValueError, subprocess.SubprocessError):
                _version_cache["v"] = None
        return _version_cache["v"]


def _age_hours(iso, now):
    d = _parse_time(iso)
    return None if d is None else round((now - d).total_seconds() / 3600, 1)


def status(cache_dir=None, max_age_h=DEFAULT_MAX_AGE_H, now=None):
    """Facts about the DBs in a cache dir. `state`: fresh | stale | missing.

    stale = the vulnerability DB was built more than `max_age_h` hours ago. That means upstream stopped
    publishing, or our downloads have been failing and trivy has been reusing an old copy.
    """
    cache = Path(cache_dir) if cache_dir else shared_trivy_cache()
    now = now or datetime.now(timezone.utc)
    out = {"trivy_version": trivy_version(), "cache_dir": str(cache), "max_age_h": max_age_h,
           "db": read_metadata(cache / "db"), "java_db": read_metadata(cache / "java-db")}
    for k in ("db", "java_db"):
        if out[k]:
            out[k]["age_h"] = _age_hours(out[k]["updated_at"], now)
    has_db = (cache / "db" / "trivy.db").exists() and out["db"] is not None
    age = out["db"]["age_h"] if has_db else None
    if not has_db:
        out["state"] = "missing"
    elif age is not None and max_age_h and age > max_age_h:
        out["state"] = "stale"
    else:
        out["state"] = "fresh"
    if out["state"] == "missing":
        out["message"] = "No vulnerability database is downloaded yet. It is fetched when the next batch starts."
    elif out["state"] == "stale":
        out["message"] = (f"The vulnerability database was built {age:.0f} hours ago (limit {max_age_h}). "
                          "The last refresh probably failed, so scans would miss recent CVEs.")
    else:
        out["message"] = ""
    return out


def require_fresh(st):
    """Raise unless the status says scans can trust the DB."""
    if st["state"] == "missing":
        raise DatabaseError("the vulnerability database could not be downloaded", stage="queued",
                            hint="Check the network (TLS inspection, proxy, registry access) and the scanner log, then try again.")
    if st["state"] == "stale":
        raise StaleDatabaseError(st["message"], stage="queued",
                                 hint="Fix the download (network, proxy, registry access) and start the batch again. "
                                      "Raise the age limit on the Settings page only if you accept an old database.")


def download(timeout_s=900, cache_dir=None):
    """Refresh both databases (trivy skips the download if it is not due yet). Returns an error text, or None on success."""
    env = os.environ.copy()
    if cache_dir:
        env["TRIVY_CACHE_DIR"] = str(cache_dir)
    errors = []
    for flag in ("--download-db-only", "--download-java-db-only"):
        try:
            p = subprocess.run(["trivy", "image", flag, "--quiet"], capture_output=True, text=True,
                               timeout=timeout_s, env=env)
            if p.returncode != 0:
                errors.append(f"trivy image {flag} exited {p.returncode}: " + (p.stderr or "").strip()[-300:])
        except (OSError, subprocess.SubprocessError) as e:
            errors.append(f"trivy image {flag}: {e!r}")
    return "; ".join(errors) or None


def canary(cache_dir=None, timeout_s=120):
    """Scan the built-in fixture with the cached DB. Returns (ok, message). Proves trivy and the DB detect something."""
    cache = Path(cache_dir) if cache_dir else shared_trivy_cache()
    work = Path(tempfile.mkdtemp(prefix="ami-scan-canary-"))
    try:
        root = work / "root"
        for rel, text in CANARY_FILES.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        out = work / "out.json"
        env = os.environ.copy()
        env["TRIVY_CACHE_DIR"] = str(cache)
        cmd = ["trivy", "rootfs", "--quiet", "--skip-db-update", "--skip-java-db-update", "--scanners", "vuln",
               "--format", "json", "--output", str(out), str(root)]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, env=env)
        except (OSError, subprocess.SubprocessError) as e:
            return False, f"could not run trivy: {e!r}"
        if p.returncode != 0:
            return False, f"trivy exited {p.returncode}: " + (p.stderr or "").strip()[-300:]
        try:
            data = json.loads(out.read_text())
        except (OSError, ValueError):
            return False, "trivy wrote no readable report"
        os_name = (data.get("Metadata") or {}).get("OS") or {}
        n = sum(len(r.get("Vulnerabilities") or []) for r in data.get("Results") or [])
        if os_name.get("Family") != "alpine":
            return False, "trivy did not recognise the canary operating system"
        if n == 0:
            return False, "trivy found no vulnerabilities in a package known to have many: the database or this trivy version is not detecting"
        return True, f"canary found {n} known vulnerabilities"
    finally:
        shutil.rmtree(work, ignore_errors=True)


def prime(max_age_h=DEFAULT_MAX_AGE_H, timeout_s=900, cache_dir=None):
    """Refresh the DBs, check freshness, run the canary. Returns a status dict with `download_error` and `canary`.

    Never raises. The caller decides what to do with `state` (see require_fresh) and `canary.ok`.
    """
    err = download(timeout_s, cache_dir)
    if err:
        log(f"vulnerability DB download problem: {err}")
    st = status(cache_dir, max_age_h)
    st["download_error"] = err
    if st["state"] == "missing":
        st["canary"] = {"ok": False, "message": "no database to test"}
    else:
        ok, msg = canary(cache_dir)
        st["canary"] = {"ok": ok, "message": msg}
        if not ok:
            log(f"canary failed: {msg}")
    return st


def check_prime(st):
    """Raise the right error for a prime() result, or return it."""
    if st["download_error"] and st["state"] == "missing":
        raise DatabaseError("the vulnerability database could not be downloaded: " + st["download_error"][:200], stage="queued",
                            hint="Check the network (TLS inspection, proxy, registry access) and try again.")
    require_fresh(st)
    if not st["canary"]["ok"]:
        raise DatabaseError("detection self-test failed: " + st["canary"]["message"], stage="queued",
                            hint="The downloaded database or this trivy version is not detecting vulnerabilities. "
                                 "Do not trust scans until this passes: update trivy (rebuild the image) or retry later.")
    return st


def main(argv=None):
    cmd = (argv if argv is not None else sys.argv[1:])[:1]
    if cmd == ["status"]:
        print(json.dumps(status(), indent=2))
        return 0
    if cmd == ["selftest"]:
        st = prime()
        print(json.dumps(st, indent=2))
        try:
            check_prime(st)
        except ScanError as e:
            print(f"FAILED: {e.message}", file=sys.stderr)
            return 1
        print("ok")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
