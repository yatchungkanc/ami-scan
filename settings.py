"""Runtime settings for the web console, editable from the Settings page.

Precedence, lowest to highest:  built-in default  <  environment variable  <  command-line flag  <  saved from the page.
Saved values live in <results dir>/settings.json (mode 600, written atomically), so they survive restarts when that
folder is kept. New values apply to the NEXT batch; a running batch keeps the settings it started with.

Deliberately not editable here: the results folder, the S3 upload target, the scan mode and the access token.
Anyone who can open the page could otherwise redirect where results are sent.
"""
import json
import os
import re
import sys
import threading
from pathlib import Path

from batch import BatchSettings

REGION = re.compile(r"^[a-z]{2}(-[a-z0-9]+)+-\d$")

# name -> metadata. `min`/`max` are hard limits enforced on the server, whatever the page sends.
SPEC = {
    "max_parallel": dict(type="int", default=4, min=1, max=16, env="AMI_SCAN_MAX_PARALLEL", label="Parallel scans",
                         help="Scans running at the same time. Each one reads a whole disk and needs a lot of memory: "
                              "see the machine panel below before raising this."),
    "max_selection": dict(type="int", default=10, min=1, max=50, env="AMI_SCAN_MAX_SELECTION", label="AMIs per batch",
                          help="The most AMIs you can select for one batch."),
    "retries": dict(type="int", default=1, min=0, max=5, env="AMI_SCAN_RETRIES", label="Retries",
                    help="How many times a scan that failed for a temporary reason (throttling, timeout) is retried."),
    "retry_backoff_s": dict(type="int", default=10, min=0, max=600, env="AMI_SCAN_RETRY_BACKOFF", label="Retry wait (seconds)",
                            help="Seconds to wait before the first retry; it grows with each attempt."),
    "scan_timeout_s": dict(type="int", default=3600, min=300, max=86400, env="AMI_SCAN_TIMEOUT", label="Scan time limit (seconds)",
                           help="A scan still running after this long is stopped and marked failed."),
    "prime_trivy_db": dict(type="bool", default=True, env="AMI_SCAN_PRIME_DB", label="Download the vulnerability DB before each batch",
                           help="Downloads (or refreshes) the database once so parallel scans do not each fetch it. "
                                "Turn off only if the database is already up to date."),
    "db_max_age_h": dict(type="int", default=48, min=0, max=720, env="AMI_SCAN_DB_MAX_AGE", label="Refuse a vulnerability DB older than (hours)",
                         help="If the database is still older than this after the refresh (the download failed), no scan starts. "
                              "The database is rebuilt upstream about every 12 hours. 0 turns the check off."),
    "default_region": dict(type="region", default="", env="AMI_SCAN_DEFAULT_REGION", label="Default region",
                           help="Region pre-filled on the accounts page. Empty means AWS_REGION, the profile's region, or eu-west-1."),
}


class SettingsError(Exception):
    """One or more settings are invalid. `fields` maps setting name -> message."""

    def __init__(self, fields):
        super().__init__("; ".join(f"{k}: {v}" for k, v in fields.items()))
        self.fields = fields


def _check(name, value):
    """Validate one value already in its Python type; return it or raise ValueError with a message for people."""
    spec = SPEC[name]
    t = spec["type"]
    if t == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("must be a whole number")
        if not spec["min"] <= value <= spec["max"]:
            raise ValueError(f"must be between {spec['min']} and {spec['max']}")
    elif t == "bool":
        if not isinstance(value, bool):
            raise ValueError("must be on or off")
    elif t == "region":
        if not isinstance(value, str) or (value and not REGION.match(value)):
            raise ValueError("must look like eu-west-1, or be empty")
    return value


def _from_text(name, raw):
    """Environment variables arrive as text."""
    t = SPEC[name]["type"]
    raw = raw.strip()
    if t == "int":
        try:
            return _check(name, int(raw))
        except ValueError:
            raise ValueError(f"{raw!r} is not valid") from None
    if t == "bool":
        if raw.lower() in ("1", "true", "yes", "on"):
            return True
        if raw.lower() in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"{raw!r} is not valid")
    return _check(name, raw)


class SettingsStore:
    def __init__(self, path, cli=None, env=None):
        self.path = Path(path)
        self._lock = threading.RLock()
        self._env = os.environ if env is None else env
        self._cli = {}
        for k, v in (cli or {}).items():
            if v is None or k not in SPEC:
                continue
            try:
                self._cli[k] = _check(k, v)
            except ValueError as e:
                print(f"ignoring command-line value for {k}: {e}", file=sys.stderr)
        self._saved = self._load()

    # ---- persistence ----
    def _load(self):
        try:
            data = json.loads(self.path.read_text())
            raw = data.get("values", {}) if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as e:
            print(f"ignoring unreadable settings file {self.path}: {e}", file=sys.stderr)
            return {}
        saved = {}
        for k, v in raw.items():
            if k in SPEC:
                try:
                    saved[k] = _check(k, v)
                except ValueError as e:
                    print(f"ignoring saved value for {k}: {e}", file=sys.stderr)
        return saved

    def _write(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"values": self._saved}, f, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    # ---- reading ----
    def _layers(self, name):
        """(value, source) for the highest-precedence layer that defines `name`."""
        if name in self._saved:
            return self._saved[name], "saved"
        if name in self._cli:
            return self._cli[name], "command line"
        raw = self._env.get(SPEC[name]["env"])
        if raw:
            try:
                return _from_text(name, raw), "environment"
            except ValueError as e:
                print(f"ignoring {SPEC[name]['env']}: {e}", file=sys.stderr)
        return SPEC[name]["default"], "default"

    def values(self):
        with self._lock:
            return {k: self._layers(k)[0] for k in SPEC}

    def sources(self):
        with self._lock:
            return {k: self._layers(k)[1] for k in SPEC}

    def get(self, name):
        return self.values()[name]

    def spec(self):
        return {k: {kk: vv for kk, vv in v.items() if kk != "env"} | {"env": v["env"]} for k, v in SPEC.items()}

    def batch_settings(self):
        v = self.values()
        return BatchSettings(max_parallel=v["max_parallel"], max_selection=v["max_selection"], retries=v["retries"],
                             retry_backoff_s=float(v["retry_backoff_s"]), prime_trivy_db=v["prime_trivy_db"],
                             db_max_age_h=v["db_max_age_h"])

    # ---- changing ----
    def update(self, patch):
        """Apply {name: value}. A value of None removes the saved override for that name. All-or-nothing."""
        if not isinstance(patch, dict):
            raise SettingsError({"_": "expected an object of settings"})
        errors, clean = {}, {}
        for k, v in patch.items():
            if k not in SPEC:
                errors[k] = "unknown setting"
                continue
            if v is None:
                clean[k] = None
                continue
            try:
                clean[k] = _check(k, v)
            except ValueError as e:
                errors[k] = str(e)
        if errors:
            raise SettingsError(errors)
        with self._lock:
            for k, v in clean.items():
                if v is None:
                    self._saved.pop(k, None)
                else:
                    self._saved[k] = v
            self._write()

    def reset(self):
        with self._lock:
            self._saved = {}
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass


# ---- machine facts for the memory panel ----
def machine_memory_mb():
    """Memory this process can use: the container limit if there is one, else the machine's RAM."""
    limits = []
    try:
        raw = Path("/sys/fs/cgroup/memory.max").read_text().strip()
        if raw.isdigit():
            limits.append(int(raw) // (1024 * 1024))
    except OSError:
        pass
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                limits.append(int(line.split()[1]) // 1024)
                break
    except (OSError, ValueError, IndexError):
        pass
    if not limits:
        try:
            limits.append(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1024 * 1024))
        except (ValueError, OSError, AttributeError):
            return None
    return min(limits)


def recommended_parallel(machine_mb, peak_mb, headroom=0.8):
    """How many scans of `peak_mb` fit in `machine_mb`, leaving some room. None until a peak has been measured."""
    if not machine_mb or not peak_mb:
        return None
    return max(1, int(machine_mb * headroom // peak_mb))
