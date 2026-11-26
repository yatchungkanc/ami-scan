"""Result store tests: ingest, idempotency, sorting whitelist, history, compare."""
import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from store import Store  # noqa: E402

FIELDS = ["target", "package", "installed", "cve", "severity", "fixed_version", "status", "title"]


def make_csv(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for cve, pkg, sev, fix in rows:
            w.writerow(dict(target="t", package=pkg, installed="1", cve=cve, severity=sev,
                            fixed_version=fix, status="fixed" if fix else "affected", title=cve))
    return path


def result(sid, target="ami-1", status="done", started=1000.0, **kw):
    r = dict(target=target, scan_id=sid, mode="vm", status=status, stage="done", started_at=started,
             finished_at=started + 60, counts={"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0},
             fixable={"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
             total=3, os={"family": "redhat", "name": "8.10"}, warnings=[], attempts=1)
    r.update(kw)
    return r


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.st = Store(self.dir / "s.db")
        self.rows = [("CVE-1", "kernel", "CRITICAL", "2"), ("CVE-1", "kernel-core", "CRITICAL", "2"),
                     ("CVE-2", "openssl", "HIGH", ""), ("CVE-3", "bash", "MEDIUM", "")]

    def tearDown(self):
        self.st.close()
        self.tmp.cleanup()

    def test_ingest_and_query(self):
        self.st.ingest(result("a"), make_csv(self.dir / "a.csv", self.rows))
        s = self.st.get_scan("a")
        self.assertEqual((s["critical"], s["fixable"], s["unique_cves"]), (1, 1, 3))
        self.assertEqual(self.st.findings("a")["total"], 4)
        self.assertEqual(self.st.findings("a", fixable=True)["total"], 2)
        self.assertEqual(self.st.findings("a", severity="high")["rows"][0]["cve"], "CVE-2")

    def test_ingest_is_idempotent(self):
        c = make_csv(self.dir / "a.csv", self.rows)
        self.st.ingest(result("a"), c)
        self.st.ingest(result("a"), c)
        self.assertEqual(self.st.findings("a")["total"], 4)
        self.assertEqual(len(self.st.list_scans()), 1)

    def test_severity_sorts_by_rank_not_alphabet(self):
        self.st.ingest(result("a"), make_csv(self.dir / "a.csv", self.rows))
        sev = [r["severity"] for r in self.st.findings("a")["rows"]]
        self.assertEqual(sev, ["CRITICAL", "CRITICAL", "HIGH", "MEDIUM"])

    def test_sort_name_is_whitelisted(self):
        self.st.ingest(result("a"), make_csv(self.dir / "a.csv", self.rows))
        out = self.st.findings("a", sort="severity; DROP TABLE findings")
        self.assertEqual(out["total"], 4)  # unknown sort falls back, table still there
        self.st.list_scans(sort="x; DROP TABLE scans")
        self.assertEqual(len(self.st.list_scans()), 1)

    def test_filter_values_are_parameterised(self):
        self.st.ingest(result("a"), make_csv(self.dir / "a.csv", self.rows))
        self.assertEqual(self.st.findings("a", cve="' OR 1=1 --")["total"], 0)

    def test_failed_scan_without_id_is_stored_once(self):
        r = result("", status="failed", counts={}, fixable={}, total=0,
                   error={"code": "ACCESS_DENIED", "message": "no"})
        self.st.ingest(r)
        self.st.ingest(r)
        scans = self.st.list_scans()
        self.assertEqual(len(scans), 1)
        self.assertEqual(scans[0]["error"]["code"], "ACCESS_DENIED")

    def test_history_delta_and_compare(self):
        self.st.ingest(result("old", started=1000), make_csv(self.dir / "o.csv", self.rows[:3]))
        self.st.ingest(result("new", started=2000, total=4), make_csv(self.dir / "n.csv", self.rows[1:]))
        h = self.st.history("ami-1")
        self.assertEqual([x["scan_id"] for x in h], ["new", "old"])
        self.assertEqual(h[0]["delta_total"], 1)
        self.assertIsNone(h[1]["delta_total"])
        d = self.st.compare("old", "new")
        self.assertEqual(d["added"], [("CVE-3", "bash")])
        self.assertEqual(d["removed"], [("CVE-1", "kernel")])

    def test_ingest_dir_backfill(self):
        import json
        d = self.dir / "res" / "ami-1-a"
        d.mkdir(parents=True)
        (d / "result.json").write_text(json.dumps(result("a")))
        make_csv(d / "findings.csv", self.rows)
        (self.dir / "res" / "ami-9-bad").mkdir()
        (self.dir / "res" / "ami-9-bad" / "result.json").write_text("{not json")
        self.assertEqual(self.st.ingest_dir(self.dir / "res"), 1)
        self.assertEqual(self.st.findings("a")["total"], 4)


if __name__ == "__main__":
    unittest.main()
