"""SQLite result store: scan history and findings, for the dashboard and for the CLI.

  python store.py ingest scan-results            backfill from existing result.json / findings.csv
  python store.py list [--target ami-...]        scan history, newest first
  python store.py findings <scan_id> [--severity CRITICAL --fixable --cve CVE-... --sort severity --limit 50]
  python store.py summary <scan_id>              counts plus top packages

Design
  - One file (default scan-results/scans.db), stdlib sqlite3, WAL so a dashboard can read while scans write.
  - `scans`: one row per scan attempt (including failed ones), keyed by scan_id.
  - `findings`: one row per CVE per package; loaded from findings.csv. Ingest is idempotent
    (re-ingesting a scan replaces its findings).
  - Sorting and filtering use whitelisted columns only, so UI-supplied values never reach the SQL text.
"""
import argparse
import csv
import json
import sqlite3
import sys
import threading
from pathlib import Path

DEFAULT_DB = Path("scan-results") / "scans.db"

SEVERITY_RANK = "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id     TEXT PRIMARY KEY,
    target      TEXT NOT NULL,
    mode        TEXT,
    status      TEXT NOT NULL,
    stage       TEXT,
    snapshot_id TEXT,
    os_family   TEXT,
    os_name     TEXT,
    eosl        INTEGER DEFAULT 0,
    critical    INTEGER DEFAULT 0,
    high        INTEGER DEFAULT 0,
    medium      INTEGER DEFAULT 0,
    low         INTEGER DEFAULT 0,
    unknown     INTEGER DEFAULT 0,
    fixable     INTEGER DEFAULT 0,
    total       INTEGER DEFAULT 0,
    unique_cves INTEGER DEFAULT 0,
    attempts    INTEGER DEFAULT 1,
    started_at  REAL,
    finished_at REAL,
    duration_s  REAL,
    outdir      TEXT,
    error_json  TEXT,
    warnings_json TEXT,
    batch_id    TEXT,
    account_id  TEXT,
    region      TEXT,
    label       TEXT,
    peak_mem_mb INTEGER,
    trivy_version TEXT,
    db_updated_at TEXT,
    java_db_updated_at TEXT
);
CREATE INDEX IF NOT EXISTS scans_target ON scans(target, started_at DESC);
CREATE INDEX IF NOT EXISTS scans_started ON scans(started_at DESC);

CREATE TABLE IF NOT EXISTS findings (
    scan_id       TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    package       TEXT,
    installed     TEXT,
    cve           TEXT,
    severity      TEXT,
    fixed_version TEXT,
    status        TEXT,
    title         TEXT,
    target        TEXT
);
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id, severity);
CREATE INDEX IF NOT EXISTS findings_cve ON findings(scan_id, cve);
"""

# UI column -> SQL expression. Only these can be sorted on.
SORTABLE = {
    "severity": SEVERITY_RANK, "cve": "cve", "package": "package", "installed": "installed",
    "fixed_version": "fixed_version", "status": "status", "title": "title",
}
SCAN_SORTABLE = {
    "started_at": "started_at", "target": "target", "status": "status", "os": "os_name",
    "label": "label", "account_id": "account_id", "region": "region", "unique_cves": "unique_cves",
    "critical": "critical", "high": "high", "medium": "medium", "low": "low",
    "fixable": "fixable", "total": "total", "duration_s": "duration_s",
}


class Store:
    def __init__(self, path=DEFAULT_DB):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()  # scans finish on worker threads and the web server reads: one connection, one lock
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self._migrate()

    def _migrate(self):
        """Add columns introduced after a database file was first created."""
        have = {r["name"] for r in self.db.execute("PRAGMA table_info(scans)")}
        for col, kind in (("batch_id", "TEXT"), ("account_id", "TEXT"), ("region", "TEXT"), ("label", "TEXT"),
                          ("peak_mem_mb", "INTEGER"), ("trivy_version", "TEXT"), ("db_updated_at", "TEXT"),
                          ("java_db_updated_at", "TEXT")):
            if col not in have:
                self.db.execute(f"ALTER TABLE scans ADD COLUMN {col} {kind}")
        self.db.execute("CREATE INDEX IF NOT EXISTS scans_batch ON scans(batch_id)")
        self.db.commit()

    def checkpoint(self):
        """Fold the WAL into scans.db so the single file can be copied or uploaded."""
        with self._lock:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def close(self):
        self.db.close()

    # ---- writing ----
    @staticmethod
    def scan_key(r):
        """scan_id, or a stable id for failures that never got one (failed before resolve)."""
        return r.get("scan_id") or f"{r['target']}-{int(r.get('started_at') or 0)}"

    def ingest(self, result, findings_csv=None, meta=None):
        """Store one ScanResult (or its dict). Replaces any earlier rows for the same scan. Returns scan_id.

        meta: optional {batch_id, account_id, region, label} recorded with the scan (web UI and history).
        """
        r = result if isinstance(result, dict) else result.to_dict()
        meta = meta or {}
        sid = self.scan_key(r)
        c, fx = r.get("counts") or {}, r.get("fixable") or {}
        rows = list(_read_csv(findings_csv)) if findings_csv and Path(findings_csv).exists() else []
        unique = len({x["cve"] for x in rows})
        started, finished = r.get("started_at"), r.get("finished_at")
        duration = r.get("duration_s")
        if duration is None and started and finished:
            duration = round(finished - started, 1)
        os_info = r.get("os") or {}
        values = dict(
            scan_id=sid, target=r["target"], mode=r.get("mode"), status=r.get("status", "failed"),
            stage=r.get("stage"), snapshot_id=r.get("snapshot_id"),
            os_family=os_info.get("family", ""), os_name=os_info.get("name", ""), eosl=int(bool(r.get("eosl"))),
            critical=c.get("CRITICAL", 0), high=c.get("HIGH", 0), medium=c.get("MEDIUM", 0),
            low=c.get("LOW", 0), unknown=c.get("UNKNOWN", 0), fixable=sum(fx.values()),
            total=r.get("total") or sum(c.values()), unique_cves=unique, attempts=r.get("attempts", 1),
            started_at=started, finished_at=finished, duration_s=duration, outdir=r.get("outdir"),
            error_json=json.dumps(r["error"]) if r.get("error") else None,
            warnings_json=json.dumps(r.get("warnings") or []),
            batch_id=meta.get("batch_id"), account_id=meta.get("account_id"),
            region=meta.get("region"), label=meta.get("label"), peak_mem_mb=r.get("peak_mem_mb"),
            trivy_version=r.get("trivy_version"), db_updated_at=r.get("db_updated_at"),
            java_db_updated_at=r.get("java_db_updated_at"),
        )
        cols = ", ".join(values)
        marks = ", ".join(":" + k for k in values)
        with self._lock, self.db:
            self.db.execute("DELETE FROM findings WHERE scan_id=?", (sid,))
            self.db.execute(f"INSERT OR REPLACE INTO scans ({cols}) VALUES ({marks})", values)
            self.db.executemany(
                "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
                [(sid, x["package"], x["installed"], x["cve"], x["severity"], x["fixed_version"],
                  x["status"], x["title"], x["target"]) for x in rows])
        return sid

    FINAL = ("done", "failed", "cancelled")

    def record_snapshot(self, snapshot, seen, metas=None):
        """Ingest every scan in a BatchRunner snapshot that reached a final state and is not in `seen`.

        metas: optional list (same order as snapshot) of meta dicts. Never raises: a broken store must
        not stop scans. Returns the number of scans recorded.
        """
        n = 0
        for i, r in enumerate(snapshot):
            key = (r["target"], r.get("started_at"), i)
            if r["status"] not in self.FINAL or key in seen:
                continue
            seen.add(key)
            try:
                csv_path = Path(r["outdir"]) / "findings.csv" if r.get("outdir") else None
                self.ingest(r, csv_path, (metas[i] if metas and i < len(metas) else None))
                n += 1
            except Exception as e:  # noqa: BLE001
                print(f"could not record {r.get('target')} in result store: {e!r}", file=sys.stderr)
        return n

    def ingest_dir(self, root):
        """Backfill from a results directory tree. Returns number of scans ingested."""
        n = 0
        for rj in sorted(Path(root).glob("*/result.json")):
            try:
                r = json.loads(rj.read_text())
            except (OSError, json.JSONDecodeError) as e:
                print(f"skip {rj}: {e}", file=sys.stderr)
                continue
            if "target" not in r:
                continue
            self.ingest(r, rj.parent / "findings.csv")
            n += 1
        return n

    # ---- reading ----
    def _all(self, sql, args=()):
        with self._lock:
            return self.db.execute(sql, args).fetchall()

    def _one(self, sql, args=()):
        with self._lock:
            return self.db.execute(sql, args).fetchone()

    @staticmethod
    def _scan_where(target=None, status=None, account_id=None, batch_id=None, q=None):
        where, args = [], []
        if target:
            where.append("target=?")
            args.append(target)
        if status:
            where.append("status=?")
            args.append(status)
        if account_id:
            where.append("account_id=?")
            args.append(account_id)
        if batch_id:
            where.append("batch_id=?")
            args.append(batch_id)
        if q:
            where.append("(target LIKE ? OR label LIKE ?)")
            args += [f"%{q}%", f"%{q}%"]
        return (" WHERE " + " AND ".join(where)) if where else "", args

    def list_scans(self, target=None, status=None, sort="started_at", desc=True, limit=50, offset=0,
                   account_id=None, batch_id=None, q=None):
        col = SCAN_SORTABLE.get(sort, "started_at")
        w, args = self._scan_where(target, status, account_id, batch_id, q)
        sql = f"SELECT * FROM scans{w} ORDER BY {col} {'DESC' if desc else 'ASC'}, scan_id LIMIT ? OFFSET ?"
        return [_scan_dict(x) for x in self._all(sql, (*args, int(limit), int(offset)))]

    def page_scans(self, **kw):
        """list_scans plus the total row count, for pagination: {total, rows}."""
        count_kw = {k: kw.get(k) for k in ("target", "status", "account_id", "batch_id", "q")}
        w, args = self._scan_where(**count_kw)
        total = self._one(f"SELECT COUNT(*) FROM scans{w}", args)[0]
        return {"total": total, "rows": self.list_scans(**kw)}

    def peak_memory_mb(self, recent=100):
        """Highest trivy memory seen across the most recent scans that measured it, or None."""
        row = self._one("SELECT MAX(peak_mem_mb) FROM (SELECT peak_mem_mb FROM scans WHERE peak_mem_mb IS NOT NULL "
                        "ORDER BY started_at DESC LIMIT ?)", (int(recent),))
        return row[0] if row and row[0] else None

    def get_scan(self, scan_id):
        row = self._one("SELECT * FROM scans WHERE scan_id=?", (scan_id,))
        return _scan_dict(row) if row else None

    def latest_for_targets(self, ids):
        """Newest scan of each target id: {target: scan dict}. Used to show 'last scanned' next to each AMI."""
        ids = list(dict.fromkeys(ids))
        out = {}
        for i in range(0, len(ids), 500):  # stay under sqlite's variable limit
            chunk = ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            for row in self._all(f"SELECT * FROM scans WHERE target IN ({marks}) ORDER BY started_at ASC", chunk):
                out[row["target"]] = _scan_dict(row)  # ascending order: the last one written is the newest
        return out

    def history(self, target):
        """All scans of one target, newest first, each with change vs the previous scan."""
        scans = self.list_scans(target=target, limit=1000)
        for i, s in enumerate(scans):
            prev = next((p for p in scans[i + 1:] if p["status"] == "done"), None)
            s["delta_total"] = s["total"] - prev["total"] if prev and s["status"] == "done" else None
        return scans

    def findings(self, scan_id, severity=None, fixable=False, cve=None, package=None,
                 sort="severity", desc=False, limit=50, offset=0):
        where, args = ["scan_id=?"], [scan_id]
        if severity:
            where.append("severity=?")
            args.append(severity.upper())
        if fixable:
            where.append("fixed_version != ''")
        if cve:
            where.append("cve LIKE ?")
            args.append(f"%{cve}%")
        if package:
            where.append("package LIKE ?")
            args.append(f"%{package}%")
        expr = SORTABLE.get(sort, SORTABLE["severity"])
        w = " AND ".join(where)
        total = self._one(f"SELECT COUNT(*) FROM findings WHERE {w}", args)[0]
        rows = self._all(
            f"SELECT package, installed, cve, severity, fixed_version, status, title FROM findings WHERE {w} "
            f"ORDER BY {expr} {'DESC' if desc else 'ASC'}, cve, package LIMIT ? OFFSET ?",
            (*args, int(limit), int(offset)))
        return {"total": total, "rows": [dict(x) for x in rows]}

    def iter_findings(self, scan_id):
        """Every finding of a scan, severity-ordered, for CSV export."""
        for x in self._all(
                "SELECT target, package, installed, cve, severity, fixed_version, status, title FROM findings "
                f"WHERE scan_id=? ORDER BY {SEVERITY_RANK}, cve, package", (scan_id,)):
            yield dict(x)

    def top_packages(self, scan_id, n=10, fixable_only=True):
        extra = " AND fixed_version != ''" if fixable_only else ""
        rows = self._all(
            f"SELECT package, COUNT(DISTINCT cve) cves, MIN({SEVERITY_RANK}) worst FROM findings "
            f"WHERE scan_id=?{extra} GROUP BY package ORDER BY worst, cves DESC LIMIT ?", (scan_id, n))
        names = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        return [{"package": x["package"], "cves": x["cves"], "worst": names[x["worst"]]} for x in rows]

    def compare(self, old_id, new_id):
        """CVEs added and removed between two scans (by cve+package)."""
        q = "SELECT DISTINCT cve, package FROM findings WHERE scan_id=?"
        old = {tuple(x) for x in self._all(q, (old_id,))}
        new = {tuple(x) for x in self._all(q, (new_id,))}
        return {"added": sorted(new - old), "removed": sorted(old - new), "unchanged": len(old & new)}


def _read_csv(path):
    with open(path, newline="") as f:
        yield from csv.DictReader(f)


def _scan_dict(row):
    d = dict(row)
    d["error"] = json.loads(d.pop("error_json")) if d.get("error_json") else None
    d.pop("error_json", None)
    d["warnings"] = json.loads(d.pop("warnings_json") or "[]")
    d["eosl"] = bool(d["eosl"])
    return d


# ---------------------------------------------------------------- CLI
def _table(rows, cols):
    widths = [max(len(c), *(len(str(r[c])) for r in rows)) if rows else len(c) for c in cols]
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    for r in rows:
        print("  ".join(str(r[c]).ljust(w) for c, w in zip(cols, widths)))


def main(argv=None):
    import time
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=str(DEFAULT_DB))
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("ingest")
    s.add_argument("root", nargs="?", default="scan-results")
    s = sub.add_parser("list")
    s.add_argument("--target")
    s.add_argument("--limit", type=int, default=20)
    s = sub.add_parser("findings")
    s.add_argument("scan_id")
    s.add_argument("--severity")
    s.add_argument("--fixable", action="store_true")
    s.add_argument("--cve")
    s.add_argument("--package")
    s.add_argument("--sort", default="severity", choices=sorted(SORTABLE))
    s.add_argument("--desc", action="store_true")
    s.add_argument("--limit", type=int, default=50)
    s = sub.add_parser("summary")
    s.add_argument("scan_id")
    a = p.parse_args(argv)

    st = Store(a.db)
    if a.cmd == "ingest":
        print(f"ingested {st.ingest_dir(a.root)} scan(s) into {st.path}")
    elif a.cmd == "list":
        rows = st.list_scans(target=a.target, limit=a.limit)
        for r in rows:
            r["when"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["started_at"] or 0))
            r["fix"] = r["fixable"]
            r["mins"] = round((r["duration_s"] or 0) / 60, 1)
        _table(rows, ["scan_id", "target", "when", "status", "critical", "high", "medium", "low", "fix", "unique_cves", "mins"])
    elif a.cmd == "findings":
        out = st.findings(a.scan_id, a.severity, a.fixable, a.cve, a.package, a.sort, a.desc, a.limit)
        print(f"{out['total']} matching, showing {len(out['rows'])}")
        for r in out["rows"]:
            r["title"] = r["title"][:50]
        _table(out["rows"], ["severity", "cve", "package", "installed", "fixed_version", "status", "title"])
    elif a.cmd == "summary":
        s = st.get_scan(a.scan_id)
        if not s:
            print("no such scan", file=sys.stderr)
            return 1
        print(f"{s['target']}  {s['os_family']} {s['os_name']}  rows={s['total']}  unique CVEs={s['unique_cves']}  fixable rows={s['fixable']}")
        print("top packages with a fix available:")
        _table(st.top_packages(a.scan_id), ["package", "cves", "worst"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
