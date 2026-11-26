"""Error types for AMI scans, and one place that turns any exception into one of them.

Every failure that leaves a scan carries four things the UI and the logs can use:
  code       stable machine-readable string, e.g. "ACCESS_DENIED"
  stage      where it happened: resolve | scan | parse | cleanup
  message    one line for people
  retryable  True if trying again later could succeed (throttling, timeouts)
"""
import subprocess

from botocore.exceptions import BotoCoreError, ClientError

STAGES = ("queued", "resolve", "scan", "parse", "cleanup", "done")


class ScanError(Exception):
    code = "SCAN_ERROR"
    retryable = False

    def __init__(self, message, *, stage=None, hint=None, detail=None, retryable=None):
        super().__init__(message)
        self.message = message
        self.stage = stage
        self.hint = hint
        self.detail = detail  # long text such as a stderr tail; goes to logs, not to one-line UI
        if retryable is not None:
            self.retryable = retryable

    def to_dict(self):
        return {
            "code": self.code,
            "stage": self.stage,
            "message": self.message,
            "hint": self.hint,
            "retryable": self.retryable,
        }


class TargetError(ScanError):
    """The target id is malformed, missing, or has nothing scannable (e.g. instance-store AMI)."""
    code = "BAD_TARGET"


class AccessError(ScanError):
    """IAM or KMS refused the call."""
    code = "ACCESS_DENIED"


class ThrottledError(ScanError):
    code = "THROTTLED"
    retryable = True


class ScannerError(ScanError):
    """trivy or the remote scan script exited non-zero."""
    code = "SCANNER_FAILED"


class ScanTimeout(ScanError):
    code = "TIMEOUT"
    retryable = True


class Cancelled(ScanError):
    code = "CANCELLED"


class LimitError(ScanError):
    """Batch limits (selection size, parallelism) were violated."""
    code = "LIMIT_EXCEEDED"


_ACCESS_CODES = {
    "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthFailure",
    "UnauthorizedAccess", "KMSAccessDeniedException", "AccessDeniedFault",
}
_THROTTLE_CODES = {
    "Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException",
    "RequestThrottled", "RequestThrottledException",
}
_NOT_FOUND_CODES = {
    "InvalidAMIID.NotFound", "InvalidAMIID.Malformed", "InvalidAMIID.Unavailable",
    "InvalidInstanceID.NotFound", "InvalidInstanceID.Malformed", "InvalidSnapshot.NotFound",
}
_EXPIRED_CODES = {"ExpiredToken", "ExpiredTokenException", "RequestExpired"}


def _tail(text, lines=15):
    if not text:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return "\n".join(text.strip().splitlines()[-lines:])


def classify(exc, stage=None):
    """Return a ScanError for any exception. ScanErrors pass through (stage filled in if empty)."""
    if isinstance(exc, ScanError):
        if exc.stage is None:
            exc.stage = stage
        return exc

    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        code, msg = err.get("Code", ""), err.get("Message", str(exc))
        if code in _NOT_FOUND_CODES:
            return TargetError(f"{code}: {msg}", stage=stage)
        if code in _EXPIRED_CODES:
            return AccessError(
                f"AWS credentials expired: {msg}", stage=stage,
                hint="Sign in again (aws sso login) and retry.")
        if code in _THROTTLE_CODES:
            return ThrottledError(f"{code}: {msg}", stage=stage)
        if code in _ACCESS_CODES or ("kms" in msg.lower() and "denied" in msg.lower()):
            hint = None
            if "kms" in msg.lower() or "decrypt" in msg.lower():
                hint = ("Snapshot is encrypted with a key this role cannot use. The default aws/ebs "
                        "key cannot be shared across accounts: use a customer-managed key and grant "
                        "kms:Decrypt to the scanning role.")
            return AccessError(f"{code}: {msg}", stage=stage, hint=hint)
        return ScanError(f"{code}: {msg}", stage=stage)

    if isinstance(exc, subprocess.TimeoutExpired):
        return ScanTimeout(f"{exc.cmd[0] if exc.cmd else 'command'} timed out after {exc.timeout}s", stage=stage)

    if isinstance(exc, subprocess.CalledProcessError):
        detail = _tail(exc.stderr) or _tail(exc.stdout)
        return ScannerError(
            f"{exc.cmd[0] if exc.cmd else 'command'} exited with code {exc.returncode}",
            stage=stage, detail=detail)

    if isinstance(exc, FileNotFoundError):
        return ScannerError(
            f"required program not found: {exc.filename}", stage=stage,
            hint="Install trivy and make sure it is on PATH.")

    if isinstance(exc, TimeoutError):
        return ScanTimeout(str(exc) or "operation timed out", stage=stage)

    if isinstance(exc, BotoCoreError):
        # network errors, missing credentials, bad region
        name = type(exc).__name__
        retry = name in {"EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError", "ConnectionClosedError"}
        return ScanError(f"{name}: {exc}", stage=stage, retryable=retry)

    return ScanError(f"{type(exc).__name__}: {exc}", stage=stage)
