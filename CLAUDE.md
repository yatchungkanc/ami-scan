# AMI vulnerability scanner: project context

## Goal
Self-service tool to scan the vulnerabilities of AMIs and EC2 instances (running or stopped) in an AWS account. Scan the disk offline (EBS snapshots), not the running OS, so stopped instances and unused AMIs are covered.

## Constraints and facts
- Single AWS account first. Cross-account sharing needs explicit permissions, so it comes later.
- Fleet is mostly Linux: RHEL (8/9) and Amazon Linux (AL2/AL2023). No Windows path planned.
- Roughly a few hundred AMIs and instances in scope. Account 875143248408 (eu-west-1, non-prod VPCs dev/test/int/uat) owns 344 AMIs.
- Snapshot encryption is mixed. In 875143248408, 307 of 344 AMIs are unencrypted and 37 use the AWS-managed `aws/ebs` key (`...:key/8df351cb-cae7-49d9-99ab-03284e5a323a`). The sampled AMI ami-051329fa0556723d1 (account 078423636308) is unencrypted. **Open:** whether `trivy vm` (EBS Direct) can read `aws/ebs`-encrypted snapshots. AWS docs say account principals can use the default key; untested. Cross-account sharing would need a customer-managed key.
- Developer machine is a Mac (zsh), behind Zscaler TLS inspection. Python in a venv, podman for containers (no docker). macOS cannot attach EBS volumes or mount XFS/ext4.
- Deployment: container on ECS Fargate, plain AWS CLI scripts, no Terraform (decision 2026-11-26). A Backstage template is a possible self-service front end later.

## Current state
Code: `scanner.py` (one scan, `scan_ami()`, never raises, returns `ScanResult`), `batch.py` (`BatchRunner`: parallel cap 4, selection cap 10, retries, cancel, per-target isolation, Trivy DBs primed once and checked), `trivydb.py` (trivy version, DB freshness, detection canary, refresh), `errors.py` (typed errors + `classify()`), `store.py` (SQLite result store), `publish.py` (upload results to S3, `StatusReporter` progress file), `fargate_scan.py` (one scan as a Fargate task, same contract as `scan_ami`; not yet wired into the console), `ami_scan.py` (CLI: targets or `--batch-file`; records each finished scan in `<outdir>/scans.db`, `--no-db` to skip; `--upload s3://...`; one-scan task options `--scan-id --batch-id --meta --status-uri`, SIGTERM = Ctrl-C), plus the web console: `webapp.py` (stdlib HTTP server, JSON API, `BatchManager`), `accounts.py` (account list), `inventory.py` (AMI listing, sorting, paging) and `web/` (index.html, app.css, app.js). Tests: `.venv/bin/python -m unittest discover -s tests` (148, AWS and trivy mocked).
The earlier design mockup is published as an Artifact called "AMI Scan Console"; the real console follows it.

- `--mode vm` (the supported mode): resolves AMI or instance to its root snapshot, runs `trivy vm ebs:<snap>` with a private `--cache-dir` per scan (DB symlinked from the shared cache, removed afterwards). Instance targets are snapshotted first (works when stopped); the temporary snapshot is deleted afterwards.
- `--mode ec2` (legacy, unused): code still exists in `scanner.py` (attach a volume to a scanner EC2 instance, mount, `trivy rootfs` over SSM) with its unit tests and the `--scanner-instance`, `--bucket`, `--remote-trivy-args` flags. Never run against AWS. Containers cannot attach EBS volumes, and the EC2 and Terraform deployment files were removed. Remove this code if nothing needs it.
- Output per scan: `findings.json`, `findings.csv`, `result.json` (summary, warnings, error), `trivy.log`.
- Result store: tables `scans` (one row per attempt incl. failures) and `findings` (one row per CVE per package). Idempotent ingest, whitelisted sort columns, `history()`, `compare()`. CLI: `python store.py ingest|list|findings|summary`.
- Resources the scanner creates are tagged `scanner=ami-vuln`, `scan-id`, `scan-target`.

**Real runs done (vm mode from the Mac, SSO profile, eu-west-1, 2026-11-25):** RHEL 8.10 AMIs scan fine. Two AMIs in parallel (`--max-parallel 2`) took about 17-18 min each; one alone about 14 min. Trivy log shows ~13m40s of that is the filesystem walk reading blocks over EBS Direct from the Mac (the DB match and report take ~3 s). Expect in-region to be faster; not yet measured.

## Web console (built 2026-11-26)
`python webapp.py` -> http://127.0.0.1:8080, or `ami-scan serve` in the container. Flow: accounts -> AMIs (newest first, paged, sort on every column, filter, selection kept across pages, cap 10) -> review -> start -> live dashboard (polls every 2 s, 4-slot indicator, cancel) -> History and per-scan findings (severity chips, fixable-only, CVE and package filters, sorting, paging, CSV download, other scans of the same AMI with change).
- Accounts (`accounts.py`): `AMI_SCAN_ACCOUNTS=auto|profiles|current|<json file>`. `profiles` = every account with an SSO profile in `~/.aws/config` (role preference EnterpriseAdmin > Admin > PowerUser > others), names from the Identity Center portal when `aws sso login` is current; each scan runs with that profile via `Target(profile, region)`. `current` = the credentials' own account (container).
- API (all JSON, `X-Requested-With: ami-scan` on writes): `/api/config`, `/api/accounts`, `/api/amis`, `/api/batches` (+ `/<id>`, `/<id>/cancel`), `/api/scans` (+ `/<id>`, `/<id>/findings`, `/<id>/findings.csv`).
- One batch at a time (409 otherwise) so the parallel cap holds. Scans run in the web process (not Fargate tasks). `store.record_snapshot` ingests each scan as it ends, with batch, account, region and label (the store migrates old databases).
- Security: loopback only unless `AMI_SCAN_UI_TOKEN` is set (the server refuses to start otherwise), Host header allow-list, same-origin and JSON-only writes, strict CSP, all dynamic text HTML-escaped (a `<img onerror>` in a finding title renders as text; browser-tested). No authentication beyond the shared token: never expose the port publicly.
- Verified: 16 API tests; a 38-check Playwright run in Chrome against fake data (light, dark, 390 px phone, cancel, sorting, filters, CSV, XSS); real AWS read-only listing of the 344 AMIs in 875143248408; one real batch with a nonexistent AMI id through the live server (queued while the DB primed, failed `BAD_TARGET`, recorded in history). **Not verified:** a real full scan started from the UI, Identity Center names (the portal login had expired), the container console reaching a second account.
- **Settings page** (`settings.py`, `#/settings`): parallel scans (1-16), AMIs per batch (1-50), retries (0-5), retry wait, scan time limit, vulnerability-DB refresh, default region. Precedence default < env < CLI flag < saved; saved in `<outdir>/settings.json` (mode 600, atomic), applies to the next batch only, per-field validation on the server, null removes one override, reset deletes the file. NOT editable (security): results dir, S3 upload target, mode, token. A machine panel shows RAM, the largest measured scan memory (`scans.peak_mem_mb`) and a recommended parallel value (80% of RAM / peak); a warning shows on Settings and Review when parallel is above it. API: `GET /api/settings`, `POST /api/settings`, `POST /api/settings/reset`.
- Failures are explained: `scanner.diagnose_trivy_log` turns a failed trivy run into a reason and hint (TLS inspection, DB download, expired token, access denied, KMS, disk, network); the console has a **Show scanner log** button (`/api/scans/<id>/log`, results dir only). The container trusts extra root CAs mounted at `/extra-ca/*.pem` (entrypoint builds a bundle for `SSL_CERT_FILE`/`AWS_CA_BUNDLE`). First real scan from the container failed on exactly this (Zscaler, DB download).
- **Memory:** the default podman machine (2 GiB) OOM-killed 3 of 4 parallel scans (`trivy exited with code -9`, cgroup `oom_kill 3`). `scanner.diagnose_exit` now explains signal exits; each scan records `peak_mem_mb` (read from /proc, Linux only) and logs `trivy peak memory N MB`. Per-scan memory is NOT yet measured: run a real scan in a bigger VM and record the peak here, then size podman and the Fargate task (MEMORY=16384 for 4 parallel is an unverified guess). Mount `-v $PWD/scan-results:/data/results` so results survive `--rm` (works on this Mac, SQLite WAL included).
- **Trivy and DB handling** (`trivydb.py`): the vulnerability DB (trivy-db, rebuilt upstream ~12 h, `metadata.json` has UpdatedAt/NextUpdate) and the Java index DB come from `mirror.gcr.io` then `ghcr.io`; trivy re-downloads only after NextUpdate. Each batch start runs `trivydb.prime` (both DBs), then a canary (an old Alpine root with openssl 1.1.1a scanned offline; must find CVEs). `BatchRunner._prepare_db` blocks the batch (all targets fail `DB_STALE` / `DB_UNAVAILABLE`) if the DB is older than `db_max_age_h` (setting, default 48 h, 0 = off) or the canary fails; a failed download with a recent DB is accepted. Scans use `--skip-db-update` and `--skip-java-db-update` against the shared DBs (each only when linked). Provenance per scan: `trivy_version`, `db_updated_at`, `java_db_updated_at` in `result.json` and the `scans` table. Settings page has a Vulnerability database panel (+ `GET /api/db`, `POST /api/db/refresh`, refused while a batch runs; batches refused while a refresh runs). CLI: `python trivydb.py status|selftest` (`ami-scan db ...` in the container). Not done: mirroring the DB into ECR, a scheduled image rebuild.
- Known gaps: no instance targets in the UI (API accepts `i-` ids); the dashboard shows "queued" for ~10 s while the Trivy DB is primed; stopping the server cancels scans without cleaning up temporary snapshots; no S3 upload tested from the UI; the Playwright test is a scratch script, not in the repo.

## Deployment
The scanner ships as a Docker image (`Dockerfile`, `container/entrypoint.sh`) and runs as short-lived Fargate tasks in `vm` mode: no privileges, no mounts, no EC2 host. AWS resources come from AWS CLI scripts in `deploy/aws/`: `setup.sh` (ECR repo, S3 bucket, 2 IAM roles, log group, ECS cluster, security group, task definition), `push_image.sh`, `run.sh`, `teardown.sh`. `DRY_RUN=1` previews; teardown is a dry run unless `--yes`. Full steps, verification and troubleshooting: `deploy/RUNBOOK.md`.
- Image: python 3.12-slim + newest trivy at build time (NOT pinned; `ARG TRIVY_VERSION=latest`, `push_image.sh` uses `--pull`; the build's smoke stage runs `trivydb.py selftest`, so a trivy that cannot detect fails the build; rebuild weekly), ARM64 (the task definition is ARM64), non-root, 342 MB. Built with podman. Zscaler root certs in `extra-ca/*.pem` are trusted at build time only. Local runs behind Zscaler need the CA bundle mounted with `SSL_CERT_FILE`.
- Entrypoint: arguments are scan targets and `ami_scan.py` options; also `test`, `store ...`, `shell`. Env: `AWS_REGION`, `RESULTS_S3_URI` (set by the task definition), `AMI_SCAN_MAX_PARALLEL`, `AMI_SCAN_MAX_SELECTION`, `AMI_SCAN_RETRIES`.
- `--upload` / `RESULTS_S3_URI`: copies result.json, findings.csv, trivy.log, the batch summary and the scans db to S3 when a run ends; exit code 3 if the upload fails (results on the task disk are lost). Exit codes: 0 all ok, 1 a scan failed, 2 bad args, 3 upload failed, 130 cancelled.
- **Verified:** image runs; 45 tests pass inside it; reaches AWS with credentials; error classification; upload-failure path; setup, push and teardown dry runs; generated IAM policy has no Access Analyzer findings.
- **Not verified:** ECR push, a real Fargate scan, scan speed in-region, 4 parallel scans in 16 GiB, scanning encrypted snapshots via EBS Direct.

## Lessons from real runs
- **Trivy cache lock:** two `trivy vm` processes sharing one cache fail with "cache may be in use by another process". Fixed by a private cache per scan. Cost: no warm-cache reuse, so a repeat scan of the same snapshot is no longer ~3 s.
- **Poisoned cache:** after a cancelled run, a rescan reported "OS is not detected" and 9 findings in seconds. A clean rescan of the same AMI found ~50,000. Cause suspected (not proven): half-written shared cache entry. Any scan with an `OS_NOT_DETECTED` warning is incomplete: re-scan.
- **Finding volume on RHEL 8.10 is mostly noise:** ~50k rows, but only ~1.3k have a fix; ~37k are `affected`, ~7k `end_of_life`, ~4.5k `will_not_fix`. Each kernel sub-package repeats the same CVEs, so only ~6.4k unique CVEs. Report fixable and unique-CVE counts alongside raw totals (the store keeps both).
- Counts reach five digits: keep table columns wide.
- Corporate TLS inspection breaks `pip` and `trivy` downloads inside containers on the Mac; it does not affect tasks running in AWS through a NAT.

## Known limits
- Root volume only. LVM layouts are unsupported or unverified.
- No entitlement checks: anyone who can open the console can scan every account it has profiles for.
- `vm` mode progress is stage-level only (trivy gives no percentage).
- The console is not deployed as an AWS service (needs real authentication in front first); Fargate tasks started by `run.sh` have no UI.

## Next steps (in order)
1. Run the container route for real: `setup.sh`, `push_image.sh`, `run.sh ami-051329fa0556723d1`; record the scan time. Then one `aws/ebs`-encrypted AMI.
2. Validate on RHEL 8/9 and AL2/AL2023 AMIs plus one stopped instance.
3. Diff CVE-per-package results against the existing Tanium data for the same AMIs; document expected differences (RHEL backports, unfixed CVEs). Consider OpenSCAP with Red Hat OVAL as a cross-check for RHEL.
4. Fixable-only and unique-CVE views in the CLI and store.
5. Run a full real scan from the web console; host the console in AWS behind real authentication (e.g. ALB + OIDC); instance targets in the UI.
6. Janitor for orphaned tagged snapshots (older than 2 hours); `teardown.sh --delete-leftovers` does it by hand today.
7. Productionise: internally mirrored Trivy DB, Athena over the S3 results, multi-account roles.
8. Self-service layer: entitlement check (caller may only scan resources in accounts they can access), Jira ticket creation, Slack notifications.

## Security notes
- Disks can contain secrets; restrict access to raw outputs. The results bucket blocks public access; keep it private.
- Task role is least-privilege: describe, snapshot create/delete limited to scanner-tagged snapshots, EBS block reads, S3 put on the results bucket, KMS only for the listed key.
- Never execute or mount anything from a scanned disk (vm mode only reads blocks).
