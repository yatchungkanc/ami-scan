"""Which AWS accounts the UI offers, and how to get credentials for them.

Providers (AMI_SCAN_ACCOUNTS, default "auto"):
  profiles   one entry per AWS account that has an Identity Center (SSO) profile in ~/.aws/config.
             If you are signed in (`aws sso login`), names and the full account list come from the
             Identity Center portal; accounts without a local profile are shown but cannot be scanned
             until you run `aws configure sso` for them.
  current    just the account of the current credentials (task role, env vars or default profile).
  <file>     path to a JSON file: [{"id": "123456789012", "name": "dev", "profile": "dev-admin"}]
  auto       "profiles" when SSO profiles exist, otherwise "current".

Scans for an account run with that account's profile (AWS_PROFILE is passed to boto3 and trivy).
"""
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import boto3
import botocore.session
from botocore import UNSIGNED
from botocore.config import Config

ACCOUNT_ID = re.compile(r"^\d{12}$")
ROLE_PREFERENCE = ("enterpriseadmin", "admin", "poweruser", "developer", "readonly")
DEFAULT_REGION = "eu-west-1"


def _role_rank(role):
    r = (role or "").lower()
    for i, p in enumerate(ROLE_PREFERENCE):
        if r.startswith(p):
            return i
    return len(ROLE_PREFERENCE)


def sso_portal_accounts(cache_dir=None):
    """{account_id: name} from the Identity Center portal using the cached CLI login, or {} if not signed in."""
    cache_dir = Path(cache_dir or Path.home() / ".aws" / "sso" / "cache")
    now = datetime.now(timezone.utc)
    best = None
    for f in cache_dir.glob("*.json") if cache_dir.is_dir() else []:
        try:
            d = json.loads(f.read_text())
            exp = datetime.fromisoformat(d["expiresAt"].replace("Z", "+00:00"))
            if "accessToken" in d and exp > now and (best is None or exp > best[0]):
                best = (exp, d)
        except (OSError, ValueError, KeyError):
            continue
    if not best:
        return {}
    d = best[1]
    try:
        client = boto3.client("sso", region_name=d.get("region", DEFAULT_REGION),
                              config=Config(signature_version=UNSIGNED))
        out = {}
        for page in client.get_paginator("list_accounts").paginate(accessToken=d["accessToken"]):
            for a in page["accountList"]:
                out[a["accountId"]] = a.get("accountName", "")
        return out
    except Exception:  # noqa: BLE001  names are a nicety; never block the UI on them
        return {}


class Accounts:
    """Account list plus the region default. Cached for a minute (the portal call is slow)."""

    def __init__(self, kind=None, ttl_s=60):
        self.kind = kind or os.environ.get("AMI_SCAN_ACCOUNTS", "auto")
        self.ttl_s = ttl_s
        self._lock = threading.Lock()
        self._cache = (0.0, [])

    # ---- listing ----
    def list(self, refresh=False):
        with self._lock:
            ts, rows = self._cache
            if not refresh and rows and time.time() - ts < self.ttl_s:
                return rows
        rows = self._load()
        with self._lock:
            self._cache = (time.time(), rows)
        return rows

    def get(self, account_id):
        return next((a for a in self.list() if a["id"] == account_id), None)

    def _load(self):
        kind = self.kind
        if kind == "auto":
            kind = "profiles" if self._sso_profiles() else "current"
        if kind == "profiles":
            return self._from_profiles()
        if kind == "current":
            return self._from_current()
        return self._from_file(kind)

    @staticmethod
    def _sso_profiles():
        """{account_id: [(role, profile_name, region)]} from ~/.aws/config."""
        out = {}
        try:
            cfg = botocore.session.Session().full_config.get("profiles", {})
        except Exception:  # noqa: BLE001
            return out
        for name, p in cfg.items():
            acct = str(p.get("sso_account_id", ""))
            if ACCOUNT_ID.match(acct):
                out.setdefault(acct, []).append((p.get("sso_role_name", ""), name, p.get("region")))
        return out

    def _from_profiles(self):
        profiles = self._sso_profiles()
        names = sso_portal_accounts()
        rows = []
        for acct_id in sorted(set(profiles) | set(names)):
            options = sorted(profiles.get(acct_id, []), key=lambda t: (_role_rank(t[0]), t[1]))
            profile = options[0][1] if options else None
            rows.append({
                "id": acct_id,
                "name": names.get(acct_id) or "",
                "profile": profile,
                "region": next((o[2] for o in options if o[2]), None),
                "usable": bool(profile),
                "hint": None if profile else f"No local profile for this account. Run: aws configure sso (account {acct_id})",
            })
        return rows

    @staticmethod
    def _from_current():
        sts = boto3.client("sts")
        ident = sts.get_caller_identity()
        return [{"id": ident["Account"], "name": "current credentials", "profile": None,
                 "region": os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
                 "usable": True, "hint": None}]

    @staticmethod
    def _from_file(path):
        data = json.loads(Path(path).read_text())
        rows = []
        for a in data:
            if not ACCOUNT_ID.match(str(a.get("id", ""))):
                raise ValueError(f"bad account id in {path}: {a.get('id')!r}")
            rows.append({"id": str(a["id"]), "name": a.get("name", ""), "profile": a.get("profile"),
                         "region": a.get("region"), "usable": True, "hint": None})
        return rows

    # ---- credentials ----
    def default_region(self):
        return (os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
                or next((a["region"] for a in self.list() if a.get("region")), None) or DEFAULT_REGION)

    def session(self, account_id, region):
        a = self.get(account_id)
        if not a:
            raise KeyError(f"unknown account {account_id}")
        if not a["usable"]:
            raise PermissionError(a["hint"])
        return boto3.Session(profile_name=a["profile"], region_name=region)
