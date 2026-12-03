#!/usr/bin/env python3
"""JFrog Artifactory as a source of scan targets: container images in Docker repositories.  Standard library only.

  AMI_SCAN_ARTIFACTORY_URL           default https://rt.artifactory.tio.systems
  AMI_SCAN_ARTIFACTORY_DOCKER_HOST   registry host in image references. Default '{repo}.<host of the URL>' (Artifactory's
                                     sub-domain method: one registry host per repository, e.g. docker-local.rt.example.com).
                                     '{repo}' is replaced by the repository key. Without '{repo}' the repository path
                                     method is used: <host>/<repo>/<image>:<tag>.
  ARTIFACTORY_TOKEN, ARTIFACTORY_USER  optional: connect at start-up (identity token, user name)

Check a token from a terminal (the token is read from the environment, never from an argument):

  ARTIFACTORY_TOKEN=... python artifactory.py repos
  ARTIFACTORY_TOKEN=... python artifactory.py images my-docker-local --q payments

How it works
  - Connect = GET /artifactory/api/repositories with the identity token as a Bearer token. Docker repositories
    (local, remote, virtual) are kept; the rest are not scannable here.
  - Images are listed with one AQL query for manifest.json files (path = <image>/<tag>), newest first.
  - A scan runs `trivy image --image-src remote <host>/<repo>/<image>:<tag>`; trivy gets the credentials from its
    environment (TRIVY_USERNAME/TRIVY_PASSWORD, or TRIVY_REGISTRY_TOKEN when no user name is known).

Safety
  - The Artifactory URL comes from the server's environment only. A client can never point the server, and so the
    token, at another host. Credentials are handed to trivy only for the configured Docker host.
  - The token lives in this process's memory. It is not written to disk, logged, stored with results or returned by
    the API. Redirects are never followed (urllib would forward the Authorization header to the new host).
  - Whoever can open the console shares the connection that is in memory: it is a single-user tool.
"""
import argparse
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse

DEFAULT_URL = "https://rt.artifactory.tio.systems"
IMAGE_PREFIX = "image:"          # scan target ids for images look like image:<host>/<image>:<tag> (host = <repo>.<domain>) or image:<host>/<repo>/<image>:<tag>
MAX_ROWS = 5000                  # newest images fetched per repository and filter
TIMEOUT_S = 30

REPO_KEY = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
IMAGE_PATH = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$")
TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
FILTER = re.compile(r"^[A-Za-z0-9._/:*-]{1,100}$")
IMAGE_REF = re.compile(r"^[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._/-]+(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(?:@sha256:[0-9a-f]{64})?$")


class ArtifactoryError(Exception):
    """A problem talking to Artifactory. `status` is the HTTP status the console should answer with."""

    def __init__(self, code, message, hint=None, status=502):
        super().__init__(message)
        self.code, self.message, self.hint, self.status = code, message, hint, status


def is_image_target(target):
    return isinstance(target, str) and target.startswith(IMAGE_PREFIX)


def image_ref(target):
    """The image reference inside a target id, e.g. 'image:host/repo/app:1.0' -> 'host/repo/app:1.0'."""
    ref = target[len(IMAGE_PREFIX):] if is_image_target(target) else target
    if not IMAGE_REF.match(ref or ""):
        raise ValueError(f"not a valid image reference: {str(ref)[:80]!r}")
    return ref


def ref_host(ref):
    return ref.split("/", 1)[0].lower()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Client:
    """Read-only calls against one Artifactory. `opener` is replaceable for tests."""

    def __init__(self, base_url, token, opener=None):
        self.base = base_url.rstrip("/")
        self._token = token
        self._open = (opener or urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))).open

    def _request(self, method, path, body=None, ctype=None):
        req = urllib.request.Request(self.base + path, data=body, method=method)
        req.add_header("Authorization", "Bearer " + self._token)
        req.add_header("Accept", "application/json")
        if ctype:
            req.add_header("Content-Type", ctype)
        try:
            with self._open(req, timeout=TIMEOUT_S) as resp:
                return json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as e:
            raise self._http_error(e) from None
        except ssl.SSLError as e:
            raise self._tls_error(e) from None
        except urllib.error.URLError as e:
            if isinstance(e.reason, ssl.SSLError):
                raise self._tls_error(e.reason) from None
            raise ArtifactoryError("UNREACHABLE", f"cannot reach {urlparse(self.base).netloc}: {e.reason}",
                                   "Check the network or VPN, and that the URL is right.") from None
        except (TimeoutError, OSError) as e:
            raise ArtifactoryError("UNREACHABLE", f"cannot reach {urlparse(self.base).netloc}: {e}",
                                   "Check the network or VPN.") from None
        except ValueError:
            raise ArtifactoryError("BAD_RESPONSE", "Artifactory answered with something that is not JSON",
                                   "Is the URL the Artifactory root, e.g. https://host (not a web page behind a login)?") from None

    @staticmethod
    def _http_error(e):
        if e.code == 401:
            return ArtifactoryError("AUTH_FAILED", "Artifactory rejected the token (401)",
                                    "Create a new identity token (Artifactory > your profile > Identity Tokens); "
                                    "it may have expired or been revoked.", status=422)
        if e.code == 403:
            return ArtifactoryError("FORBIDDEN", "Artifactory says this token may not do that (403)",
                                    "The user needs read access to the repositories, and permission to run searches.", status=403)
        if e.code == 404:
            return ArtifactoryError("NOT_FOUND", "Artifactory has no such repository or endpoint (404)",
                                    "Check the repository key and the Artifactory URL.", status=404)
        return ArtifactoryError("HTTP_ERROR", f"Artifactory answered HTTP {e.code}", status=502)

    @staticmethod
    def _tls_error(e):
        return ArtifactoryError("TLS", f"TLS error talking to Artifactory: {e}",
                                "A proxy that inspects traffic (Zscaler) needs its root CA trusted: set SSL_CERT_FILE "
                                "to a bundle that includes it, or in the container mount it at /extra-ca/.")

    # ---- repositories ----
    def docker_repositories(self):
        data = self._request("GET", "/artifactory/api/repositories")
        out = []
        for r in data or []:
            if str(r.get("packageType", "")).lower() != "docker":
                continue
            out.append({"key": r["key"], "type": str(r.get("type", "")).lower(), "description": r.get("description") or ""})
        return sorted(out, key=lambda r: r["key"].lower())

    def physical_repos(self, key, rtype):
        """AQL searches stored items, so remote repos are searched in their cache and virtual ones through their members."""
        if rtype == "remote":
            return [key + "-cache"], []
        if rtype != "virtual":
            return [key], []
        cfg = self._request("GET", "/artifactory/api/repositories/" + quote(key, safe=""))
        members, skipped = [], []
        for m in (cfg or {}).get("repositories", []) or []:
            if not REPO_KEY.match(m):
                continue
            info = self._request("GET", "/artifactory/api/repositories/" + quote(m, safe=""))
            t = str((info or {}).get("rclass", "")).lower()
            if t == "local":
                members.append(m)
            elif t == "remote":
                members.append(m + "-cache")
            else:
                skipped.append(m)   # a virtual repository inside a virtual one
        return members, skipped

    # ---- images ----
    def images(self, key, rtype, q=None):
        """Images (one row per tag) in a Docker repository, newest first. Returns (rows, notes, truncated)."""
        if not REPO_KEY.match(key or ""):
            raise ArtifactoryError("BAD_REQUEST", "bad repository key", status=400)
        if q is not None and not FILTER.match(q):
            raise ArtifactoryError("BAD_REQUEST", "the filter may only contain letters, digits and . _ - / : *", status=400)
        repos, skipped = self.physical_repos(key, rtype)
        notes = [f"virtual repository {m} inside {key} is not searched" for m in skipped]
        if not repos:
            return [], notes + [f"{key} has no repositories to search"], False
        crit = {"repo": repos[0] if len(repos) == 1 else {"$in": repos},
                "$or": [{"name": "manifest.json"}, {"name": "list.manifest.json"}]}
        if q:
            crit["path"] = {"$match": "*" + q.strip("*") + "*"}
        aql = ("items.find(%s).include(\"repo\",\"path\",\"name\",\"modified\",\"created\")"
               ".sort({\"$desc\":[\"modified\"]}).limit(%d)" % (json.dumps(crit), MAX_ROWS))
        data = self._request("POST", "/artifactory/api/search/aql", aql.encode(), "text/plain")
        results = (data or {}).get("results", [])
        return self._rows(key, results), notes, len(results) >= MAX_ROWS

    @staticmethod
    def _rows(key, results):
        by_ref = {}
        for it in results:
            path = it.get("path") or ""
            image, _, tag = path.rpartition("/")
            if not image or tag.startswith("sha256__") or not IMAGE_PATH.match(image) or not TAG.match(tag):
                continue   # not a tagged image (digest-only manifest, or a layout we do not understand)
            row = {"repo": key, "image": image, "tag": tag, "pushed": it.get("modified") or it.get("created"),
                   "multi_arch": it.get("name") == "list.manifest.json"}
            old = by_ref.get((image, tag))
            if old is None or (row["multi_arch"] and not old["multi_arch"]):
                by_ref[(image, tag)] = row   # a tag with a manifest list is scanned through the list
        return list(by_ref.values())


SORT_KEYS = {
    "pushed": lambda r: r["pushed"] or "",
    "image": lambda r: (r["image"].lower(), r["tag"]),
    "tag": lambda r: r["tag"].lower(),
    "last_scanned": lambda r: (r.get("last") or {}).get("started_at") or 0,
    "last_total": lambda r: (r.get("last") or {}).get("total") or 0,
}


def query_images(rows, sort="pushed", desc=True, page=1, per_page=25):
    """Sort (stable, ties by image and tag) and page image rows. Returns {total, page, pages, per_page, rows}."""
    rows = sorted(rows, key=lambda r: (r["image"], r["tag"]))
    rows = sorted(rows, key=SORT_KEYS.get(sort, SORT_KEYS["pushed"]), reverse=bool(desc))
    per_page = max(1, min(int(per_page), 200))
    pages = max(1, -(-len(rows) // per_page))
    page = max(1, min(int(page), pages))
    return {"total": len(rows), "page": page, "pages": pages, "per_page": per_page,
            "rows": rows[(page - 1) * per_page: page * per_page]}


class Connection:
    """The one Artifactory connection of this server process. Thread-safe; the token never leaves this object
    except through `credentials()`, which only the scanner calls."""

    def __init__(self, base_url=None, docker_host=None, environ=None, opener=None):
        env = os.environ if environ is None else environ
        self.base_url = (base_url or env.get("AMI_SCAN_ARTIFACTORY_URL") or DEFAULT_URL).rstrip("/")
        parsed = urlparse(self.base_url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            raise ValueError(f"AMI_SCAN_ARTIFACTORY_URL is not a URL: {self.base_url!r}")
        self.docker_host = (docker_host or env.get("AMI_SCAN_ARTIFACTORY_DOCKER_HOST") or "{repo}." + parsed.netloc).lower()
        if self.docker_host.count("{repo}") > 1 or not re.match(r"^[a-z0-9.{}:-]+$", self.docker_host):
            raise ValueError(f"AMI_SCAN_ARTIFACTORY_DOCKER_HOST is not a host name: {self.docker_host!r}")
        self._host_re = re.compile("^" + re.escape(self.docker_host).replace(re.escape("{repo}"), r"[a-z0-9._-]{1,100}") + "$")
        self._opener = opener
        self._lock = threading.Lock()
        self._token = self._user = self._source = self._since = None
        self._repos = None
        if env.get("ARTIFACTORY_TOKEN"):   # validated on first use, so a bad token shows as an error then
            self._token, self._user = env["ARTIFACTORY_TOKEN"].strip(), (env.get("ARTIFACTORY_USER") or "").strip() or None
            self._source, self._since = "environment", time.time()

    # ---- state ----
    def status(self):
        with self._lock:
            return {"url": self.base_url, "docker_host": self.docker_host, "connected": bool(self._token),
                    "user": self._user, "source": self._source, "since": self._since}

    def connect(self, token, user=None):
        """Check the token against Artifactory and keep it in memory. Returns the Docker repositories."""
        token = (token or "").strip() if isinstance(token, str) else ""
        user = (user or "").strip() if isinstance(user, str) else ""
        if not token or len(token) > 4096 or re.search(r"\s", token):
            raise ArtifactoryError("BAD_REQUEST", "paste the identity token (one line, no spaces)", status=400)
        if len(user) > 200 or re.search(r"[\s:]", user):
            raise ArtifactoryError("BAD_REQUEST", "the user name looks wrong", status=400)
        repos = Client(self.base_url, token, self._opener).docker_repositories()
        with self._lock:
            self._token, self._user, self._source, self._since, self._repos = token, user or None, "console", time.time(), repos
        return repos

    def disconnect(self):
        with self._lock:
            self._token = self._user = self._source = self._since = self._repos = None

    def client(self):
        with self._lock:
            token = self._token
        if not token:
            raise ArtifactoryError("NOT_CONNECTED", "not connected to Artifactory",
                                   "Paste an identity token on the Artifactory page first.", status=409)
        return Client(self.base_url, token, self._opener)

    def repositories(self, refresh=False):
        with self._lock:
            repos = self._repos
        if repos is None or refresh:
            repos = self.client().docker_repositories()
            with self._lock:
                self._repos = repos
        return repos

    def repo_type(self, key):
        return next((r["type"] for r in self.repositories() if r["key"] == key), None)

    # ---- targets ----
    def target_for(self, repo, image, tag):
        """Validated scan target id for one image. Raises ArtifactoryError(BAD_REQUEST) on anything odd."""
        if not (isinstance(repo, str) and REPO_KEY.match(repo) and isinstance(image, str) and IMAGE_PATH.match(image)
                and isinstance(tag, str) and TAG.match(tag)):
            raise ArtifactoryError("BAD_REQUEST", "bad repository, image or tag", status=400)
        if "{repo}" in self.docker_host:   # sub-domain method: the repository is in the host name
            return f"{IMAGE_PREFIX}{self.docker_host.replace('{repo}', repo.lower())}/{image}:{tag}"
        return f"{IMAGE_PREFIX}{self.docker_host}/{repo}/{image}:{tag}"

    def credentials(self, ref):
        """Environment variables for trivy to pull `ref`, or {} when it is not on the Artifactory Docker host."""
        with self._lock:
            token, user = self._token, self._user
        if not token or not self._host_re.match(ref_host(ref)):
            return {}
        if user:
            return {"TRIVY_USERNAME": user, "TRIVY_PASSWORD": token}
        return {"TRIVY_REGISTRY_TOKEN": token}


def credentials_from_env(ref, environ=None):
    """Same rule for the command line: ARTIFACTORY_TOKEN (+ ARTIFACTORY_USER) apply to the configured Docker host only."""
    conn = Connection(environ=environ)
    return conn.credentials(ref)


# --------------------------------------------------------------------------- command line
def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("repos", help="list the Docker repositories this token can see")
    pi = sub.add_parser("images", help="list images in one repository, newest first")
    pi.add_argument("repo")
    pi.add_argument("--q", help="only paths containing this text")
    pi.add_argument("--limit", type=int, default=25)
    a = p.parse_args(argv)
    token = os.environ.get("ARTIFACTORY_TOKEN")
    if not token:
        print("error: set ARTIFACTORY_TOKEN (an identity token) in the environment", file=sys.stderr)
        return 2
    try:
        conn = Connection()
        repos = conn.connect(token, os.environ.get("ARTIFACTORY_USER"))
        if a.cmd == "repos":
            for r in repos:
                print(f"{r['key']:<40}{r['type']:<9}{r['description'][:60]}")
            print(f"\n{len(repos)} Docker repositories at {conn.base_url}")
            return 0
        rtype = conn.repo_type(a.repo)
        if rtype is None:
            print(f"error: {a.repo!r} is not a Docker repository this token can see (python artifactory.py repos)", file=sys.stderr)
            return 2
        rows, notes, truncated = conn.client().images(a.repo, rtype, a.q)
        for r in rows[: a.limit]:
            print(f"{(r['pushed'] or '')[:19]:<21}{r['image']}:{r['tag']}{'  (multi-arch)' if r['multi_arch'] else ''}")
        print(f"\n{len(rows)} images{' (newest %d fetched; narrow with --q)' % MAX_ROWS if truncated else ''}; "
              f"scan one with: ami_scan.py {conn.target_for(a.repo, rows[0]['image'], rows[0]['tag'])}" if rows else "no images")
        for n in notes:
            print("note:", n)
        return 0
    except ArtifactoryError as e:
        print(f"error: {e.message}" + (f"\nhint: {e.hint}" if e.hint else ""), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
