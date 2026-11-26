#!/usr/bin/env python3
"""Scan AMIs or EC2 instances (running or stopped) for vulnerabilities.

  ami_scan.py ami-0123                          one target
  ami_scan.py ami-0123 ami-0456 i-0789          several, scanned in parallel
  ami_scan.py --batch-file targets.txt          one id per line, '#' starts a comment

Limits (defaults; also settable with AMI_SCAN_MAX_PARALLEL / AMI_SCAN_MAX_SELECTION)
  --max-parallel 4     scans running at once
  --max-selection 10   targets allowed in one batch

Modes
  vm   Local. Runs `trivy vm ebs:<snapshot>` from this machine (EBS Direct APIs).
  ec2  Orchestrates an existing scanner EC2 instance over SSM. Needs --scanner-instance and --bucket.

Exit status: 0 all scans succeeded, 1 at least one failed, 2 bad arguments, 3 results could not be uploaded, 130 cancelled with Ctrl-C.
Logic lives in scanner.py (one scan), batch.py (parallel runner) and errors.py (error types).
"""
import argparse
import os
import signal
import sys
import threading
from pathlib import Path

from batch import BatchRunner, BatchSettings
from errors import ScanError
from publish import upload_results
from scanner import SEVERITIES, ScanSettings, log
from store import DEFAULT_DB, Store


def read_targets(args):
    targets = list(args.targets)
    if args.batch_file:
        for line in Path(args.batch_file).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                targets.append(line)
    return targets


def print_report(results):
    print()
    if len(results) == 1 and results[0].status == "done":
        r = results[0]
        if r.os.get("family"):
            print(f"OS: {r.os['family']} {r.os['name']}{'  (EOSL: end of support!)' if r.eosl else ''}")
        print(f"{'Severity':<10}{'Total':>7}{'Fixable':>9}")
        for s in SEVERITIES:
            print(f"{s:<10}{r.counts.get(s, 0):>7}{r.fixable.get(s, 0):>9}")
        print(f"\nResults in: {r.outdir}")
        return

    w = 8  # wide enough for counts in the tens of thousands
    print(f"{'Target':<24}{'Status':<11}{'Crit':>{w}}{'High':>{w}}{'Med':>{w}}{'Low':>{w}}{'Fixable':>{w}}  Note")
    for r in results:
        c = r.counts
        if r.status == "done":
            notes = []
            if r.eosl:
                notes.append("EOSL")
            if any(x.startswith("OS_NOT_DETECTED") for x in r.warnings):
                notes.append("OS NOT DETECTED: incomplete")
            fixable = sum(r.fixable.values())
            print(f"{r.target:<24}{r.status:<11}{c.get('CRITICAL', 0):>{w}}{c.get('HIGH', 0):>{w}}"
                  f"{c.get('MEDIUM', 0):>{w}}{c.get('LOW', 0):>{w}}{fixable:>{w}}  {', '.join(notes)}")
        else:
            e = r.error or {}
            print(f"{r.target:<24}{r.status:<11}  [{e.get('code', '?')}] {e.get('message', '')}")
            if e.get("hint"):
                print(f"{'':<35}  hint: {e['hint']}")
    for r in results:
        for warning in r.warnings:
            if "LEAKED" in warning:
                print(f"!! {r.target}: {warning}", file=sys.stderr)
            elif warning.startswith("OS_NOT_DETECTED"):
                print(f"!  {r.target}: {warning}", file=sys.stderr)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("targets", nargs="*", help="AMI ids (ami-...) or instance ids (i-...)")
    p.add_argument("--batch-file", help="file with one target id per line")
    p.add_argument("--mode", choices=["vm", "ec2"], default="vm")
    p.add_argument("--region", default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
                   help="AWS region (default: $AWS_REGION, $AWS_DEFAULT_REGION, or the profile)")
    p.add_argument("--profile", help="AWS profile name")
    p.add_argument("--outdir", default="scan-results")
    p.add_argument("--db", help="SQLite result store (default: <outdir>/scans.db)")
    p.add_argument("--upload", metavar="S3_URI", default=os.environ.get("RESULTS_S3_URI"),
                   help="copy results to s3://bucket/prefix when done (default: $RESULTS_S3_URI)")
    p.add_argument("--upload-raw", action="store_true", help="with --upload, also upload findings.json (gzipped)")
    p.add_argument("--no-db", action="store_true", help="do not record results in the result store")
    p.add_argument("--max-parallel", type=int, help="concurrent scans (default 4)")
    p.add_argument("--max-selection", type=int, help="max targets per batch (default 10)")
    p.add_argument("--retries", type=int, help="retries for transient failures (default 1)")
    p.add_argument("--scan-timeout", type=int, default=3600, help="vm mode: seconds before trivy is killed")
    p.add_argument("--scanner-instance", help="ec2 mode: instance id of the scanner")
    p.add_argument("--bucket", help="ec2 mode: S3 bucket for results")
    p.add_argument("--remote-trivy-args", default="",
                   help="ec2 mode: extra trivy args on the scanner, e.g. '--skip-db-update'")
    args = p.parse_args()

    try:
        targets = read_targets(args)
    except OSError as e:
        p.error(f"cannot read batch file: {e}")
    if not targets:
        p.error("give at least one target or --batch-file")

    settings = ScanSettings(
        mode=args.mode, profile=args.profile, region=args.region, outdir=args.outdir,
        scanner_instance=args.scanner_instance, bucket=args.bucket,
        remote_trivy_args=args.remote_trivy_args, scan_timeout_s=args.scan_timeout,
    )
    try:
        batch = BatchSettings.from_env(
            max_parallel=args.max_parallel, max_selection=args.max_selection, retries=args.retries)
        runner = BatchRunner(targets, settings, batch)
    except ScanError as e:
        print(f"error: {e.message}", file=sys.stderr)
        if e.hint:
            print(f"hint: {e.hint}", file=sys.stderr)
        return 2

    # Record each scan in the result store as it reaches a final state (dashboard reads from it).
    store, recorded = None, set()
    if not args.no_db:
        try:
            store = Store(args.db or Path(args.outdir) / DEFAULT_DB.name)
        except Exception as e:  # noqa: BLE001  a broken store must never stop scans
            log(f"result store unavailable, continuing without it: {e!r}")

    def record(snapshot):
        if store:
            store.record_snapshot(snapshot, recorded)

    runner.on_update = record
    log(f"scanning {len(runner.targets)} target(s), up to {batch.max_parallel} at a time (batch {runner.batch_id})")
    runner.start()

    # Ctrl-C asks scans to stop and clean up instead of killing the process mid-attach.
    cancelled = threading.Event()

    def on_sigint(_signum, _frame):
        if cancelled.is_set():
            log("second Ctrl-C: exiting now. Check for leaked volumes/snapshots tagged scanner=ami-vuln.")
            raise SystemExit(130)
        cancelled.set()
        runner.cancel()

    signal.signal(signal.SIGINT, on_sigint)
    results = runner.wait()
    record([r.to_dict() for r in results])  # catches anything finished before on_update was set
    print_report(results)
    if store:
        print(f"Recorded in {store.path}  (python store.py list)")
    upload_failed = False
    if args.upload:
        try:
            if store:
                store.checkpoint()
            keys = upload_results(args.outdir, args.upload, batch_id=runner.batch_id, raw=args.upload_raw)
            log(f"uploaded {len(keys)} file(s) to {args.upload}")
        except Exception as e:  # noqa: BLE001  results on a container disk are lost, so say so loudly
            upload_failed = True
            print(f"error: could not upload results to {args.upload}: {e}", file=sys.stderr)
    if cancelled.is_set():
        return 130
    if upload_failed:
        return 3
    return 0 if all(r.status == "done" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
