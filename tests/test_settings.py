"""Settings store: precedence, validation, persistence."""
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from settings import SettingsError, SettingsStore, machine_memory_mb, recommended_parallel  # noqa: E402


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "settings.json"

    def tearDown(self):
        self.tmp.cleanup()

    def store(self, **kw):
        kw.setdefault("env", {})
        return SettingsStore(self.path, **kw)

    def test_defaults(self):
        s = self.store()
        self.assertEqual((s.get("max_parallel"), s.get("max_selection"), s.get("retries")), (4, 10, 1))
        self.assertTrue(all(v == "default" for v in s.sources().values()))

    def test_precedence_default_env_cli_saved(self):
        env = {"AMI_SCAN_MAX_PARALLEL": "3", "AMI_SCAN_RETRIES": "2"}
        s = self.store(env=env, cli={"max_parallel": 5})
        self.assertEqual((s.get("max_parallel"), s.sources()["max_parallel"]), (5, "command line"))
        self.assertEqual((s.get("retries"), s.sources()["retries"]), (2, "environment"))
        s.update({"max_parallel": 7})
        self.assertEqual((s.get("max_parallel"), s.sources()["max_parallel"]), (7, "saved"))
        s.update({"max_parallel": None})  # drop the override: falls back to the command line
        self.assertEqual((s.get("max_parallel"), s.sources()["max_parallel"]), (5, "command line"))

    def test_saved_values_survive_a_restart_and_file_is_private(self):
        self.store().update({"max_selection": 20, "default_region": "eu-west-2", "prime_trivy_db": False})
        again = self.store()
        self.assertEqual((again.get("max_selection"), again.get("default_region"), again.get("prime_trivy_db")),
                         (20, "eu-west-2", False))
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertFalse(self.path.with_name("settings.json.tmp").exists())

    def test_invalid_values_are_rejected_together_and_nothing_is_saved(self):
        s = self.store()
        bad = {"max_parallel": 0, "max_selection": 99, "retries": "2", "retry_backoff_s": 1.5, "prime_trivy_db": 1,
               "default_region": "nowhere", "scan_timeout_s": 10, "bogus": 1}
        with self.assertRaises(SettingsError) as cm:
            s.update(bad)
        self.assertEqual(set(cm.exception.fields), set(bad))
        self.assertFalse(self.path.exists())
        self.assertEqual(s.get("max_parallel"), 4)

    def test_booleans_are_not_accepted_as_numbers(self):
        with self.assertRaises(SettingsError):
            self.store().update({"max_parallel": True})

    def test_bounds_are_inclusive(self):
        s = self.store()
        s.update({"max_parallel": 1, "max_selection": 50, "retries": 0, "scan_timeout_s": 300, "default_region": ""})
        s.update({"max_parallel": 16, "retries": 5, "scan_timeout_s": 86400, "retry_backoff_s": 600})
        self.assertEqual(s.get("max_parallel"), 16)

    def test_bad_environment_value_is_ignored(self):
        s = self.store(env={"AMI_SCAN_MAX_PARALLEL": "lots", "AMI_SCAN_RETRIES": "99"})
        self.assertEqual((s.get("max_parallel"), s.get("retries")), (4, 1))

    def test_corrupt_or_hand_edited_file_is_ignored_safely(self):
        self.path.write_text("{not json")
        self.assertEqual(self.store().get("max_parallel"), 4)
        self.path.write_text(json.dumps({"values": {"max_parallel": 9999, "retries": 3, "evil": 1}}))
        s = self.store()
        self.assertEqual((s.get("max_parallel"), s.get("retries")), (4, 3))

    def test_reset_removes_overrides_and_file(self):
        s = self.store()
        s.update({"retries": 4})
        s.reset()
        self.assertEqual(s.get("retries"), 1)
        self.assertFalse(self.path.exists())
        s.reset()  # idempotent

    def test_batch_settings_reflect_current_values(self):
        s = self.store()
        s.update({"max_parallel": 2, "retry_backoff_s": 30, "prime_trivy_db": False})
        b = s.batch_settings()
        self.assertEqual((b.max_parallel, b.retry_backoff_s, b.prime_trivy_db), (2, 30.0, False))
        b.validate()

    def test_recommended_parallel(self):
        self.assertEqual(recommended_parallel(8192, 1500), 4)
        self.assertEqual(recommended_parallel(1900, 1500), 1)  # never below one
        self.assertIsNone(recommended_parallel(8192, None))
        self.assertIsNone(recommended_parallel(None, 1500))
        mem = machine_memory_mb()
        self.assertTrue(mem is None or mem > 0)


if __name__ == "__main__":
    unittest.main()
