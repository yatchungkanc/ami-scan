"""Upload tests with a fake S3 client."""
import gzip
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from publish import collect, parse_s3_uri, upload_results  # noqa: E402


class FakeS3:
    def __init__(self, fail_on=None):
        self.puts, self.fail_on = {}, fail_on

    def upload_file(self, path, bucket, key):
        if self.fail_on and self.fail_on in key:
            raise RuntimeError("AccessDenied")
        self.puts[(bucket, key)] = Path(path).read_bytes()


def make_tree(root):
    d = root / "ami-1-abc"
    d.mkdir()
    (d / "result.json").write_text("{}")
    (d / "findings.csv").write_text("a,b\n")
    (d / "trivy.log").write_text("log")
    (d / "findings.json").write_text('{"Results":[]}' * 100)
    cache = d / "trivy-cache"
    cache.mkdir()
    (cache / "fanal.db").write_text("x")
    (root / "batch-b1.json").write_text("{}")
    (root / "batch-old.json").write_text("{}")
    (root / "scans.db").write_text("db")


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        make_tree(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_uri(self):
        self.assertEqual(parse_s3_uri("s3://b/p/q/"), ("b", "p/q"))
        self.assertEqual(parse_s3_uri("s3://b"), ("b", ""))
        with self.assertRaises(ValueError):
            parse_s3_uri("http://b/p")

    def test_uploads_small_files_not_cache_or_raw(self):
        s3 = FakeS3()
        keys = upload_results(self.root, "s3://bkt/runs", batch_id="b1", client=s3)
        self.assertIn("runs/ami-1-abc/result.json", keys)
        self.assertIn("runs/batch-b1.json", keys)
        self.assertIn("runs/scans-b1.db", keys)
        self.assertNotIn("runs/batch-old.json", keys)
        self.assertFalse(any("trivy-cache" in k or "findings.json" in k for k in keys))

    def test_raw_findings_are_gzipped(self):
        s3 = FakeS3()
        upload_results(self.root, "s3://bkt", batch_id="b1", raw=True, client=s3)
        body = s3.puts[("bkt", "ami-1-abc/findings.json.gz")]
        self.assertTrue(gzip.decompress(body).startswith(b'{"Results"'))

    def test_failure_raises(self):
        with self.assertRaises(RuntimeError):
            upload_results(self.root, "s3://bkt/x", batch_id="b1", client=FakeS3(fail_on="result.json"))

    def test_dirs_limits_which_scans_are_uploaded(self):
        other = self.root / "ami-2-def"
        other.mkdir()
        (other / "result.json").write_text("{}")
        keys = [rel for _, rel in collect(self.root, "b1", dirs=["ami-2-def"])]
        self.assertIn("ami-2-def/result.json", keys)
        self.assertFalse(any(k.startswith("ami-1-abc/") for k in keys))

    def test_collect_without_db(self):
        (self.root / "scans.db").unlink()
        self.assertFalse(any(rel.startswith("scans-") for _, rel in collect(self.root, "b1")))


if __name__ == "__main__":
    unittest.main()
