"""Artifactory source: client, connection, image scans, console API and CLI. A fake Artifactory runs on a random
local port; no real network, no trivy."""
import csv
import json
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import urlparse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ami_scan  # noqa: E402
import artifactory  # noqa: E402
import scanner  # noqa: E402
import webapp  # noqa: E402
from artifactory import ArtifactoryError, Connection  # noqa: E402
from scanner import ScanResult, ScanSettings  # noqa: E402
from tests.test_webapp import Fixture  # noqa: E402

TOKEN = "eyJ-secret-identity-token"

REPOS = [
    {"key": "dock-local", "type": "LOCAL", "packageType": "Docker", "description": "team images"},
    {"key": "dock-remote", "type": "REMOTE", "packageType": "Docker"},
    {"key": "dock-virtual", "type": "VIRTUAL", "packageType": "Docker"},
    {"key": "rpm-local", "type": "LOCAL", "packageType": "RPM"},
]
CONFIGS = {"dock-virtual": {"rclass": "virtual", "repositories": ["dock-local", "dock-remote", "dock-v2"]},
           "dock-local": {"rclass": "local"}, "dock-remote": {"rclass": "remote"}, "dock-v2": {"rclass": "virtual"}}


def item(path, name="manifest.json", modified="2026-12-01T10:00:00.000Z"):
    return {"repo": "dock-local", "path": path, "name": name, "modified": modified, "created": modified}


class FakeArtifactory:
    def __init__(self):
        self.requests = []          # (method, path, auth header, body)
        self.results = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode() if n else ""
                outer.requests.append((self.command, self.path, self.headers.get("Authorization"), body))
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    return self._send(401, {"errors": [{"status": 401}]})
                if self.path == "/artifactory/api/repositories":
                    return self._send(200, REPOS)
                if self.path.startswith("/artifactory/api/repositories/"):
                    cfg = CONFIGS.get(self.path.rsplit("/", 1)[1])
                    return self._send(200 if cfg else 404, cfg or {})
                if self.path == "/artifactory/api/search/aql":
                    return self._send(200, {"results": outer.results})
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/steal")
                    self.end_headers()
                    return
                self._send(404, {})

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _do

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeArtifactory()
        self.addCleanup(self.fake.close)
        self.conn = Connection(base_url=self.fake.url, docker_host=urlparse(self.fake.url).netloc, environ={})

    def test_connect_keeps_docker_repos_only_and_hides_the_token(self):
        repos = self.conn.connect(TOKEN)
        self.assertEqual([r["key"] for r in repos], ["dock-local", "dock-remote", "dock-virtual"])
        st = self.conn.status()
        self.assertTrue(st["connected"])
        self.assertNotIn(TOKEN, json.dumps(st))
        self.assertEqual(self.fake.requests[0][2], f"Bearer {TOKEN}")

    def test_rejected_token_is_not_kept(self):
        with self.assertRaises(ArtifactoryError) as cm:
            self.conn.connect("wrong-token")
        self.assertEqual(cm.exception.code, "AUTH_FAILED")
        self.assertNotEqual(cm.exception.status, 401)   # 401 would look like the console's own sign-in to the page
        self.assertFalse(self.conn.status()["connected"])
        self.assertNotIn("wrong-token", cm.exception.message)

    def test_odd_tokens_refused_before_any_request(self):
        for bad in ("", "  ", "two words", "x" * 5000, None, 5):
            with self.assertRaises(ArtifactoryError):
                self.conn.connect(bad)
        self.assertEqual(self.fake.requests, [])

    def test_images_newest_first_with_manifest_list_preferred_and_digests_skipped(self):
        self.conn.connect(TOKEN)
        self.fake.results = [
            item("team/app/1.1", modified="2026-12-02T00:00:00.000Z"),
            item("team/app/1.0", "manifest.json"),
            item("team/app/1.0", "list.manifest.json"),
            item("team/app/sha256__abc"),                 # pulled by digest only: not a tag
            item("Bad Path/with space/1.0"),              # not a valid image name
            item("single/2.0"),
        ]
        rows, notes, truncated = self.conn.client().images("dock-local", "local")
        self.assertFalse(truncated)
        by = {(r["image"], r["tag"]): r for r in rows}
        self.assertEqual(set(by), {("team/app", "1.1"), ("team/app", "1.0"), ("single", "2.0")})
        self.assertTrue(by[("team/app", "1.0")]["multi_arch"])
        aql = self.fake.requests[-1][3]
        self.assertIn('"repo": "dock-local"', aql)
        self.assertIn('$desc', aql)

    def test_filter_goes_into_aql_as_a_json_string(self):
        self.conn.connect(TOKEN)
        self.conn.client().images("dock-local", "local", "pay*ments")
        self.assertIn('"$match": "*pay*ments*"', self.fake.requests[-1][3])
        for bad in ('x"}).limit(1', "a b", "x;y", "$(id)"):
            with self.assertRaises(ArtifactoryError) as cm:
                self.conn.client().images("dock-local", "local", bad)
            self.assertEqual(cm.exception.status, 400)

    def test_remote_repo_is_searched_in_its_cache_and_virtual_through_members(self):
        self.conn.connect(TOKEN)
        self.conn.client().images("dock-remote", "remote")
        self.assertIn('"repo": "dock-remote-cache"', self.fake.requests[-1][3])
        _, notes, _ = self.conn.client().images("dock-virtual", "virtual")
        self.assertIn('"$in": ["dock-local", "dock-remote-cache"]', self.fake.requests[-1][3])
        self.assertTrue(any("dock-v2" in n for n in notes))

    def test_bad_repo_key_refused(self):
        self.conn.connect(TOKEN)
        with self.assertRaises(ArtifactoryError):
            self.conn.client().images("../etc", "local")

    def test_redirects_are_not_followed(self):
        c = artifactory.Client(self.fake.url, TOKEN)
        with self.assertRaises(ArtifactoryError) as cm:
            c._request("GET", "/redirect")
        self.assertEqual(cm.exception.code, "HTTP_ERROR")   # a 302 is an error, the Authorization header goes nowhere else

    def test_unreachable_host_is_explained(self):
        c = artifactory.Client("http://127.0.0.1:1", TOKEN)
        with self.assertRaises(ArtifactoryError) as cm:
            c._request("GET", "/artifactory/api/repositories")
        self.assertEqual(cm.exception.code, "UNREACHABLE")

    def test_environment_token_connects_lazily(self):
        c = Connection(base_url=self.fake.url, environ={"ARTIFACTORY_TOKEN": TOKEN, "ARTIFACTORY_USER": "me"})
        self.assertTrue(c.status()["connected"])
        self.assertEqual(c.status()["source"], "environment")
        self.assertEqual(self.fake.requests, [])
        self.assertEqual(len(c.repositories()), 3)

    def test_bad_url_in_environment_is_refused(self):
        with self.assertRaises(ValueError):
            Connection(environ={"AMI_SCAN_ARTIFACTORY_URL": "ftp://x"})


class TargetAndCredentials(unittest.TestCase):
    def setUp(self):
        self.conn = Connection(base_url="https://rt.example.com", docker_host="rt.example.com", environ={})   # repository-path method

    def test_default_is_the_subdomain_method(self):
        c = Connection(base_url="https://rt.example.com", environ={})
        self.assertEqual(c.target_for("Dock-Local", "team/app", "1.0"), "image:dock-local.rt.example.com/team/app:1.0")
        c._token = TOKEN
        self.assertEqual(c.credentials("dock-local.rt.example.com/team/app:1.0"), {"TRIVY_REGISTRY_TOKEN": TOKEN})
        for other in ("rt.example.com/team/app:1", "dock-local.rt.example.com.evil.net/x:1", "evil.net/x:1"):
            self.assertEqual(c.credentials(other), {}, other)

    def test_bad_docker_host_is_refused(self):
        for bad in ("{repo}.{repo}.x.com", "x.com/path", "a b.com"):
            with self.assertRaises(ValueError):
                Connection(base_url="https://rt.example.com", docker_host=bad, environ={})

    def test_target_id_and_validation(self):
        self.assertEqual(self.conn.target_for("dock-local", "team/app", "1.0"), "image:rt.example.com/dock-local/team/app:1.0")
        for args in (("a b", "x", "1"), ("r", "UPPER", "1"), ("r", "x", "-bad"), ("r", "x/../y", "1"), ("r", "x", "1:2"), (1, "x", "1")):
            with self.assertRaises(ArtifactoryError):
                self.conn.target_for(*args)

    def test_credentials_only_for_the_configured_host(self):
        self.conn._token = TOKEN
        self.assertEqual(self.conn.credentials("rt.example.com/r/x:1"), {"TRIVY_REGISTRY_TOKEN": TOKEN})
        self.assertEqual(self.conn.credentials("evil.example.net/r/x:1"), {})
        self.assertEqual(self.conn.credentials("rt.example.com.evil.net/r/x:1"), {})
        self.conn._user = "me"
        self.assertEqual(self.conn.credentials("RT.example.com/r/x:1"), {"TRIVY_USERNAME": "me", "TRIVY_PASSWORD": TOKEN})

    def test_docker_host_can_differ_from_the_rest_url(self):
        c = Connection(base_url="https://rt.example.com", docker_host="docker.rt.example.com", environ={})
        self.assertEqual(c.target_for("r", "x", "1"), "image:docker.rt.example.com/r/x:1")

    def test_image_ref_parsing(self):
        self.assertEqual(artifactory.image_ref("image:h/r/x:1"), "h/r/x:1")
        for bad in ("image:", "image:-rf /", "image:h/r/x:1 --foo", "image:--output=/etc/x"):
            with self.assertRaises(ValueError):
                artifactory.image_ref(bad)

    def test_credentials_from_env_for_the_cli(self):
        env = {"AMI_SCAN_ARTIFACTORY_URL": "https://rt.example.com", "AMI_SCAN_ARTIFACTORY_DOCKER_HOST": "rt.example.com", "ARTIFACTORY_TOKEN": TOKEN}
        self.assertEqual(artifactory.credentials_from_env("rt.example.com/r/x:1", env), {"TRIVY_REGISTRY_TOKEN": TOKEN})
        self.assertEqual(artifactory.credentials_from_env("other.com/r/x:1", env), {})
        self.assertEqual(artifactory.credentials_from_env("rt.example.com/r/x:1", {}), {})


class ImageScan(unittest.TestCase):
    """scanner.scan_image with trivy faked: what it runs, what it leaves behind."""

    FINDINGS = {"Metadata": {"OS": {"Family": "alpine", "Name": "3.19"}},
                "Results": [{"Target": "x", "Vulnerabilities": [
                    {"PkgName": "openssl", "InstalledVersion": "1", "VulnerabilityID": "CVE-1", "Severity": "HIGH",
                     "FixedVersion": "2", "Status": "fixed", "Title": "t"}]}]}

    def run_scan(self, findings=None, rc=0, log_text="", settings_env=None, target="image:rt.example.com/dock-local/team/app:1.0"):
        captured = {}

        class Proc:
            pid = 1

            def poll(self_inner):
                return rc

        def fake_popen(cmd, env=None, stdout=None, stderr=None):
            captured.update(cmd=cmd, env=env)
            out = Path(cmd[cmd.index("--output") + 1])
            if findings is not None:
                out.write_text(json.dumps(findings))
            stdout.write((log_text or "").encode())
            return Proc()

        with tempfile.TemporaryDirectory() as d:
            settings = ScanSettings(outdir=d, registry_env=settings_env or {})
            with mock.patch.object(scanner.subprocess, "Popen", fake_popen), \
                    mock.patch.object(scanner, "shared_trivy_cache", return_value=Path(d) / "none"):
                r = scanner.scan_image(target, settings, scan_id="abc")
            files = {p.name: p.read_text() for p in Path(r.outdir).iterdir() if p.is_file()}
            dirname = Path(r.outdir).name
        return r, captured, files, dirname

    def test_runs_trivy_image_remote_with_credentials_only_in_the_environment(self):
        r, cap, files, dirname = self.run_scan(self.FINDINGS, log_text=f"debug pulling with {TOKEN} ok\n",
                                               settings_env={"TRIVY_REGISTRY_TOKEN": TOKEN})
        self.assertEqual(r.status, "done", r.error)
        cmd = cap["cmd"]
        self.assertEqual(cmd[:4], ["trivy", "image", "--image-src", "remote"])
        self.assertEqual(cmd[-1], "rt.example.com/dock-local/team/app:1.0")
        self.assertNotIn(TOKEN, " ".join(cmd))
        self.assertEqual(cap["env"]["TRIVY_REGISTRY_TOKEN"], TOKEN)
        self.assertEqual(dirname, "rt.example.com_dock-local_team_app_1.0-abc")
        for name, text in files.items():
            self.assertNotIn(TOKEN, text, name)   # result.json, findings.csv and the scrubbed trivy.log
        self.assertIn("***", files["trivy.log"])
        self.assertNotIn(TOKEN, repr(ScanSettings(registry_env={"x": TOKEN})))
        self.assertEqual((r.total, r.counts["HIGH"], r.os["family"], r.mode), (1, 1, "alpine", "image"))

    def test_ambient_registry_credentials_are_not_inherited(self):
        with mock.patch.dict("os.environ", {"TRIVY_PASSWORD": "ambient", "TRIVY_USERNAME": "ambient"}):
            _, cap, _, _ = self.run_scan(self.FINDINGS)
        self.assertNotIn("TRIVY_PASSWORD", cap["env"])
        self.assertNotIn("TRIVY_USERNAME", cap["env"])

    def test_image_without_an_os_gets_an_image_specific_warning(self):
        r, _, _, _ = self.run_scan({"Metadata": {}, "Results": []})
        self.assertEqual(r.status, "done")
        self.assertTrue(r.warnings[0].startswith("OS_NOT_DETECTED"))
        self.assertIn("distroless", r.warnings[0])
        self.assertNotIn("LVM", r.warnings[0])

    def test_registry_refusal_is_explained(self):
        r, _, _, _ = self.run_scan(None, rc=1, log_text="FATAL  GET https://x/v2/: UNAUTHORIZED: authentication required\n")
        self.assertEqual(r.status, "failed")
        self.assertIn("registry refused the credentials", r.error["message"])

    def test_malformed_target_fails_cleanly(self):
        r, _, _, _ = self.run_scan(self.FINDINGS, target="image:--output=/etc/passwd")
        self.assertEqual((r.status, r.error["code"]), ("failed", "BAD_TARGET"))

    def test_scan_target_routes_by_prefix(self):
        with mock.patch.object(scanner, "scan_image", return_value="img") as si, \
                mock.patch.object(scanner, "scan_ami", return_value="ami") as sa:
            self.assertEqual(scanner.scan_target("image:h/r/x:1", ScanSettings()), "img")
            self.assertEqual(scanner.scan_target("ami-1", ScanSettings()), "ami")
        self.assertEqual((si.call_count, sa.call_count), (1, 1))


class ConsoleApi(unittest.TestCase):
    def setUp(self):
        self.fake = FakeArtifactory()
        self.fake.results = [item("team/app/1.0"), item("team/web/2.0", modified="2026-11-01T00:00:00.000Z")]
        self.fx = Fixture()
        self.conn = Connection(base_url=self.fake.url, docker_host=urlparse(self.fake.url).netloc, environ={})
        self.fx.app.artifactory = self.fx.app.batches.artifactory = self.conn

    def tearDown(self):
        self.fx.close()
        self.fake.close()

    def connect(self):
        return self.fx.call("POST", "/api/artifactory/connect", {"token": TOKEN, "user": "me@example.com"})

    def test_status_before_and_after_connect_never_contains_the_token(self):
        _, st, _ = self.fx.call("GET", "/api/artifactory")
        self.assertFalse(st["connected"])
        code, body, _ = self.connect()
        self.assertEqual(code, 200)
        self.assertEqual(len(body["repos"]), 3)
        for path in ("/api/artifactory", "/api/config", "/api/settings"):
            _, text, _ = self.fx.call("GET", path, raw=True)
            self.assertNotIn(TOKEN, text)
        _, cfg, _ = self.fx.call("GET", "/api/config")
        self.assertTrue(cfg["artifactory"]["connected"])

    def test_wrong_token_is_422_not_a_console_sign_in(self):
        code, body, _ = self.fx.call("POST", "/api/artifactory/connect", {"token": "nope"})
        self.assertEqual((code, body["error"]["code"]), (422, "AUTH_FAILED"))
        self.assertNotIn("nope", json.dumps(body))

    def test_connect_needs_the_usual_write_guards(self):
        req = urllib.request.Request(self.fx.base + "/api/artifactory/connect", method="POST", data=b'{"token":"x"}',
                                     headers={"Content-Type": "application/json"})   # no X-Requested-With
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req)
        self.assertEqual(cm.exception.code, 400)
        cm.exception.close()

    def test_images_need_a_connection(self):
        code, body, _ = self.fx.call("GET", "/api/artifactory/images?repo=dock-local")
        self.assertEqual((code, body["error"]["code"]), (409, "NOT_CONNECTED"))

    def test_images_listing_sorting_and_paging(self):
        self.connect()
        code, page, _ = self.fx.call("GET", "/api/artifactory/images?repo=dock-local")
        self.assertEqual(code, 200)
        self.assertEqual([r["image"] for r in page["rows"]], ["team/app", "team/web"])   # newest first
        host = self.fake.url.split("//")[1]
        self.assertEqual(page["rows"][0]["target"], f"image:{host}/dock-local/team/app:1.0")
        _, asc, _ = self.fx.call("GET", "/api/artifactory/images?repo=dock-local&sort=pushed&dir=asc&per_page=1&page=2")
        self.assertEqual((asc["total"], asc["pages"], asc["rows"][0]["image"]), (2, 2, "team/app"))
        code, body, _ = self.fx.call("GET", "/api/artifactory/images?repo=rpm-local")
        self.assertEqual((code, body["error"]["code"]), (404, "NOT_FOUND"))

    def test_start_batch_with_images_scans_them_with_the_registry_credentials(self):
        self.connect()
        seen = []
        orig = self.fx.scan

        def spy(target, settings, progress=None, cancel=None):
            seen.append((target, dict(settings.registry_env)))
            return orig(target, settings, progress, cancel)
        self.fx.app.batches.scan_fn = spy
        _, page, _ = self.fx.call("GET", "/api/artifactory/images?repo=dock-local")
        items = [{"source": "artifactory", "repo": r["repo"], "image": r["image"], "tag": r["tag"]} for r in page["rows"]]
        code, b, _ = self.fx.call("POST", "/api/batches", {"targets": items})
        self.assertEqual(code, 201)
        self.assertEqual(b["items"][0]["account_name"], "Artifactory")
        self.assertEqual(b["items"][0]["label"], "team/app:1.0")
        done = self.fx.wait_done(b["id"])
        self.assertEqual(done["counts"], {"done": 2})
        self.assertEqual(sorted(t for t, _ in seen), sorted(r["target"] for r in page["rows"]))
        self.assertTrue(all(env == {"TRIVY_USERNAME": "me@example.com", "TRIVY_PASSWORD": TOKEN} for _, env in seen))
        _, text, _ = self.fx.call("GET", f"/api/batches/{b['id']}", raw=True)
        self.assertNotIn(TOKEN, text)
        _, hist, _ = self.fx.call("GET", "/api/scans?account_id=artifactory")
        self.assertEqual(hist["total"], 2)
        _, p2, _ = self.fx.call("GET", "/api/artifactory/images?repo=dock-local")
        self.assertEqual(p2["rows"][0]["last"]["status"], "done")   # "last scan" column picks the history up

    def test_images_cannot_name_another_registry_host(self):
        self.connect()
        for bad in ({"repo": "dock-local", "image": "team/app", "tag": "1.0@evil"},
                    {"repo": "evil.com/x", "image": "app", "tag": "1"},
                    {"repo": "dock-local", "image": "../x", "tag": "1"}):
            code, body, _ = self.fx.call("POST", "/api/batches", {"targets": [dict(bad, source="artifactory")]})
            self.assertEqual((code, body["error"]["code"]), (400, "BAD_REQUEST"), bad)

    def test_start_batch_without_a_connection_is_refused(self):
        item_ = {"source": "artifactory", "repo": "dock-local", "image": "team/app", "tag": "1.0"}
        code, body, _ = self.fx.call("POST", "/api/batches", {"targets": [item_]})
        self.assertEqual((code, body["error"]["code"]), (409, "NOT_CONNECTED"))

    def test_disconnect_forgets_the_token(self):
        self.connect()
        _, st, _ = self.fx.call("POST", "/api/artifactory/disconnect", {})
        self.assertFalse(st["connected"])
        self.assertEqual(self.fx.call("GET", "/api/artifactory/images?repo=dock-local")[0], 409)

    def test_aws_batches_are_unchanged(self):
        """An item without `source` is an AWS target exactly as before."""
        code, b, _ = self.fx.call("POST", "/api/batches", {"targets": [
            {"image_id": "ami-" + "0" * 17, "account_id": "111111111111", "region": "eu-west-1", "label": "x"}]})
        self.assertEqual(code, 201)
        self.assertEqual(self.fx.wait_done(b["id"])["counts"], {"done": 1})
        code, body, _ = self.fx.call("POST", "/api/batches", {"targets": [{"source": "ftp"}]})
        self.assertEqual(code, 400)


class Cli(unittest.TestCase):
    def run_main(self, argv, env=None):
        calls = []

        def fake_image(target, settings, progress=None, cancel=None, scan_id=None):
            calls.append(("image", target))
            return ScanResult(target=target, scan_id="s1", mode="image", status="done", started_at=time.time())

        def fake_ami(target, settings, progress=None, cancel=None, scan_id=None):
            calls.append(("ami", target))
            return ScanResult(target=target, scan_id="s2", mode="vm", status="done", started_at=time.time())

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(sys, "argv", ["ami_scan.py", *argv, "--outdir", tmp, "--no-db"]), \
                mock.patch("ami_scan.scan_ami", fake_ami), mock.patch("ami_scan.scan_image", fake_image), \
                mock.patch("batch.BatchRunner._prepare_db", lambda self: None):
            try:
                code = ami_scan.main()
            except SystemExit as e:
                code = e.code
        return code, calls

    def test_mixed_batch_routes_each_target(self):
        code, calls = self.run_main(["ami-1", "image:rt.example.com/r/x:1"])
        self.assertEqual(code, 0)
        self.assertEqual(sorted(calls), [("ami", "ami-1"), ("image", "image:rt.example.com/r/x:1")])

    def test_aws_only_runs_never_touch_the_image_path(self):
        code, calls = self.run_main(["ami-1", "ami-2"])
        self.assertEqual((code, sorted(calls)), (0, [("ami", "ami-1"), ("ami", "ami-2")]))

    def test_bad_image_reference_and_ec2_mode_are_argument_errors(self):
        self.assertEqual(self.run_main(["image:--output=/x"])[0], 2)
        self.assertEqual(self.run_main(["image:h/r/x:1", "--mode", "ec2"])[0], 2)


if __name__ == "__main__":
    unittest.main()
