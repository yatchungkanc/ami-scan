# AMI Vulnerability Scanner: system specification

Snapshot: git commit `3443d29` (2026-11-27), 116 automated tests passing.
This describes the system as it exists in that commit. It does not include the proposed AWS deployment of the web console (see `deploy/PLAN-console-deployment.md`), which is not built.

## 1. Purpose and scope

A self-service tool to find known vulnerabilities (CVEs) in the disks of AMIs and EC2 instances, including stopped ones, without running or logging in to them.

In scope
- Targets: AMIs (`ami-…`) and EC2 instances (`i-…`), root volume only.
- Offline scan of an EBS snapshot with Trivy; findings, history and comparison between scans.
- Three ways to use it: a command-line tool, a local web console, and a container image that runs either (optionally as an ECS Fargate task).

Out of scope (not built)
- Windows targets, non-root volumes, LVM layouts.
- Remediation of findings.
- Per-user access control; the console has a shared token only.
- Running the web console as an AWS service.
- Scanning accounts other than those the caller's credentials can reach.

Intended environment: a Linux fleet, mostly RHEL 8/9 and Amazon Linux 2/2023, a few hundred AMIs per account (account 875143248408, eu-west-1, has 344), developers on Macs behind Zscaler TLS inspection, AWS Identity Center (SSO) for access.

## 2. Architecture

```
 browser --HTTP (localhost)--> webapp.py ----> BatchManager --> BatchRunner --> scan_ami() x N (threads)
                                  |                                               |  resolve target -> snapshot (EC2 API)
 CLI ami_scan.py ---------------- | --> BatchRunner (same)                        |  run `trivy vm ebs:<snap>` (EBS Direct API)
                                  |                                               |  parse findings.json -> findings.csv, result.json
                                  v                                               v
                              store.py (SQLite scans.db) <----- results folder (per-scan directories)
                                                                       |
                                                              publish.py --> S3 (optional)
```

| Module | Responsibility |
|---|---|
| `scanner.py` | One scan: resolve, run trivy, parse, clean up. `scan_ami()` never raises. Also the legacy `ec2` mode. |
| `batch.py` | `BatchRunner`: many scans with a parallel cap, retries, cancel, isolation, DB preparation. |
| `errors.py` | Typed errors and `classify()`, which turns any exception into one. |
| `trivydb.py` | Trivy version, vulnerability DB status and freshness, refresh, detection self-test. |
| `store.py` | SQLite store of scans and findings; queries for the console and CLI. |
| `publish.py` | Copies results to S3. |
| `ami_scan.py` | Command-line entry point. |
| `accounts.py` | Which AWS accounts are offered and how to get credentials for each. |
| `inventory.py` | AMI listing for the console: normalise, cache, filter, sort, page. |
| `settings.py` | Runtime settings with validation, precedence and persistence. |
| `webapp.py` + `web/` | HTTP server, JSON API, single-page UI (HTML, CSS, vanilla JS). |
| `Dockerfile`, `container/entrypoint.sh` | The container image. |
| `deploy/aws/*.sh`, `deploy/RUNBOOK.md` | AWS CLI scripts for ECR, S3, IAM, ECS; the runbook. |

Dependencies: Python 3.12 standard library plus `boto3` (the only line in `requirements.txt`); Trivy binary; browsers need no build step.

## 3. Scanning

### 3.1 Targets and resolution
- A target is `ami-<hex>` or `i-<hex>`. Anything else fails `BAD_TARGET`.
- AMI: `describe_images`; the snapshot is the root device mapping's EBS snapshot. No EBS root (instance-store AMI) fails `BAD_TARGET`.
- Instance: its root EBS volume is snapshotted (`create_snapshot`, tagged), the scan waits for completion (up to 240 polls of 15 s), and that temporary snapshot is deleted afterwards, also when the scan fails or is cancelled. A running instance adds the warning "snapshot of a running instance is crash-consistent only".
- Created resources are tagged `scanner=ami-vuln`, `scan-id`, `scan-target`.

### 3.2 The scan (`vm` mode, the supported mode)
1. Create `<outdir>/<target>-<scan_id>/` (scan id: 8 hex characters).
2. Give the scan a private Trivy cache directory with symbolic links to the shared `db` and `java-db` (a shared cache makes parallel scans fail with a lock error). The links are removed before the directory, so the shared DBs are never touched.
3. Run `trivy vm --scanners vuln --format json --output findings.json --aws-region <r> --cache-dir <private> --debug [--skip-db-update] [--skip-java-db-update] ebs:<snapshot>`; with `AWS_PROFILE` set when the target has a profile. Trivy scans OS packages and language packages (jar, Go binaries, Python, Ruby, …).
4. Supervise the process once a second: sample peak resident memory from `/proc` (Linux only), honour cancel, enforce the time limit (default 3600 s; terminate, then kill after 15 s).
5. Record provenance (Trivy version, DB build dates) from the scan's own cache before removing it.
6. On a non-zero exit, build a reason and hint from the exit code and the end of the log (section 3.5).
7. Parse `findings.json` into `findings.csv` and counts. Write `result.json` always (also for failures).

Stages and progress: `queued`, `resolve` (2/5/10 %), `scan`, `cleanup`, `parse` (95 %), `done` (100 %). Trivy gives no progress percentage, so `scan` has none.

### 3.3 Outputs per scan (in the results folder)
| File | Content |
|---|---|
| `findings.json` | Trivy's raw report |
| `findings.csv` | One row per CVE per package: `target, package, installed, cve, severity, fixed_version, status, title` |
| `result.json` | The `ScanResult`: `target, scan_id, mode, status, stage, pct, message, error, warnings, outdir, snapshot_id, os{family,name}, eosl, counts{CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN}, fixable{same keys}, total, attempts, started_at, finished_at, duration_s, peak_mem_mb, trivy_version, db_updated_at, java_db_updated_at` |
| `trivy.log` | Trivy debug output |

`status` is one of `queued, running, done, failed, cancelled`. `fixable` counts rows that have a `fixed_version`. Unique CVEs are counted when the result is stored.

### 3.4 Result quality rules
- If Trivy detects no operating system, the result carries the warning `OS_NOT_DETECTED` and must be read as incomplete (only language packages were checked). Re-scan.
- A scan on an end-of-support OS sets `eosl`.
- On RHEL 8.10 a scan yields about 50,000 rows but about 1,300 with a fix, and about 6,400 unique CVEs; most rows are `affected`, `end_of_life` or `will_not_fix`. Consumers should report fixable and unique counts next to raw totals.
- Cleanup problems never turn a successful scan into a failure: they add a warning beginning `LEAKED` naming the snapshot to delete by hand.

### 3.5 Errors
Every failure carries `code, stage, message, hint, retryable`.

| Code | Meaning | Retried |
|---|---|---|
| `BAD_TARGET` | malformed or unknown id, no EBS root, no region | no |
| `ACCESS_DENIED` | IAM or KMS refused; expired credentials; hints for KMS and `aws sso login` | no |
| `THROTTLED` | AWS throttling | yes |
| `TIMEOUT` | scan or API timeout | yes |
| `SCANNER_FAILED` | trivy missing or exited non-zero; reason from the log (TLS inspection, DB download, expired token, access denied, KMS, disk full, network) or from the signal (exit −9 = killed, usually out of memory) | no |
| `DB_STALE` | the vulnerability DB is older than the limit after the refresh | no |
| `DB_UNAVAILABLE` | no DB, or the detection self-test failed | no |
| `LIMIT_EXCEEDED` | batch limits | n/a |
| `CANCELLED` | cancelled by the user | n/a |
| `SCAN_ERROR` | anything else, including unclassified AWS errors | no |

## 4. Trivy and its databases (`trivydb.py`)
- Trivy is installed in the image at the newest release at build time; it is not pinned. The build runs a smoke test and fails if it cannot download its DBs and detect the built-in sample.
- Two DBs: the vulnerability DB (rebuilt upstream about every 12 hours) and the Java index DB. Sources: `mirror.gcr.io/aquasec/…`, then `ghcr.io/aquasecurity/…`. Trivy re-downloads only after the DB's `NextUpdate`.
- At the start of each batch (if "prime" is on, the default): download both DBs, read their dates, run the **canary** (an old Alpine root with a vulnerable openssl, scanned offline, must produce findings and be recognised as Alpine). The batch is blocked if the DB is missing, older than `db_max_age_h` (default 48 h, 0 = no check), or the canary fails; then every target fails with `DB_UNAVAILABLE` or `DB_STALE` and no scan starts. A failed download with a recent enough DB is accepted. With priming off, no check is made and Trivy updates by itself.
- Scans then run with `--skip-db-update`, and `--skip-java-db-update` when the Java DB is linked.
- Each scan records `trivy_version`, `db_updated_at`, `java_db_updated_at`.
- `python trivydb.py status|selftest` (`ami-scan db …` in the container).

## 5. Batches (`batch.py`)
- Limits: at most `max_selection` targets (default 10, 1–50), at most `max_parallel` scans at once (default 4, 1–16). Duplicates (same profile, region, id) are dropped. Over the limit raises `LIMIT_EXCEEDED`.
- Isolation: each target is scanned independently; no failure or bug stops the others (internal errors become a failed result).
- Retry: a failed scan whose error is retryable is retried up to `retries` times (default 1), waiting `retry_backoff_s × attempt` (default 10 s).
- Cancel: queued scans do not start; running scans stop and clean up. Cancelling during the retry wait stops the wait.
- Each target may carry its own AWS profile and region.
- `snapshot()` returns the live state of every scan. When a batch ends `batch-<id>.json` (summary and all results) is written to the results folder.
- Batch id: 8 hex characters.

## 6. Result store (`store.py`)
SQLite file, normally `<results>/scans.db`; WAL mode; one lock serialises access; old files are migrated by adding missing columns.
- `scans`: one row per scan attempt, including failures. Columns: `scan_id` (primary key), `target, mode, status, stage, snapshot_id, os_family, os_name, eosl, critical, high, medium, low, unknown, fixable, total, unique_cves, attempts, started_at, finished_at, duration_s, outdir, error_json, warnings_json, batch_id, account_id, region, label, peak_mem_mb, trivy_version, db_updated_at, java_db_updated_at`.
- `findings`: `scan_id, package, installed, cve, severity, fixed_version, status, title, target`, indexed by scan and by CVE.
- Ingest is idempotent: ingesting a scan again replaces its findings. Only whitelisted columns can be sorted on; values from the UI never reach SQL text.
- Queries: scan history (paged, filtered by target, status, account, batch, free text; sortable), latest scan per target, history of a target, findings (severity, fixable-only, CVE, package; sortable; paged), top fixable packages, comparison of two scans, largest recent peak memory.
- `store.py ingest <folder>` rebuilds the store from result folders; `list`, `findings`, `summary` print from the shell.
- The store never stops a scan: failures to record are logged and ignored.

## 7. Publishing to S3 (`publish.py`)
When `--upload s3://bucket/prefix` or `RESULTS_S3_URI` is set, the CLI copies, after the batch: per-scan `result.json`, `findings.csv`, `trivy.log` under `<target>-<scan_id>/`, `batch-<id>.json`, and `scans-<id>.db`; with `--upload-raw` also `findings.json.gz`. Trivy cache folders are never uploaded. The web console uploads only the folders of the finished batch. An upload failure is reported loudly (CLI exit 3), because results on a container's disk disappear when it stops.

## 8. Command line (`ami_scan.py`)
`ami_scan.py <ids…> [--batch-file F] [options]`

Options: `--mode vm|ec2` (default vm), `--region` (default `$AWS_REGION`, `$AWS_DEFAULT_REGION`, or the profile's), `--profile`, `--outdir` (default `scan-results`), `--db`, `--upload`, `--upload-raw`, `--no-db`, `--max-parallel`, `--max-selection`, `--retries`, `--scan-timeout`, and the `ec2`-mode options. The batch file has one id per line; `#` starts a comment.

Environment: `AMI_SCAN_MAX_PARALLEL`, `AMI_SCAN_MAX_SELECTION`, `AMI_SCAN_RETRIES`, `AMI_SCAN_DB_MAX_AGE`, `RESULTS_S3_URI`.
Output: a table of results (single successful target: OS, severity table, results folder); warnings on stderr; the batch is recorded in the store.
Exit codes: 0 all scans succeeded; 1 at least one failed; 2 bad arguments or limits; 3 upload failed; 130 cancelled (first Ctrl-C cancels and cleans up, second exits immediately).

## 9. Accounts (`accounts.py`)
`AMI_SCAN_ACCOUNTS` selects the source: `auto` (default: `profiles` if SSO profiles exist, else `current`), `profiles`, `current`, or a JSON file `[{"id","name","profile","region"}]`.
- `profiles`: every account with an Identity Center profile in `~/.aws/config` (when several roles exist for an account the preference is EnterpriseAdmin, Admin, PowerUser, Developer, ReadOnly, then others). When the user is signed in (`aws sso login`) the Identity Center portal supplies names and the full list; accounts without a local profile are listed as not usable with the hint to run `aws configure sso`.
- `current`: the one account of the process's credentials.
- Each account entry: `id, name, profile, region, usable, hint`. The list is cached for 60 s. A scan runs with the account's profile (`AWS_PROFILE` for boto3 and trivy).

## 10. AMI inventory (`inventory.py`)
`describe_images(Owners=["self"])` per account and region, normalised into rows: `image_id, account_id, region, name, description, created, arch, platform, state, snapshot_id, size_gb, encrypted, scannable, unscannable_reason`. An AMI is not scannable if its state is not `available` or it has no EBS root snapshot. Rows are cached per (account, region) for 120 s. Filtering is a case-insensitive match on id, name or description. Sort keys: created (default, newest first), name, image_id, account, arch, platform, size_gb, encrypted, last_scanned, last_total; ties break on id. Pages are 1–200 rows (default 25). Each row also carries the latest stored scan of that AMI.

## 11. Settings (`settings.py`)
Precedence, lowest to highest: built-in default, environment variable, command-line flag, value saved from the page. Saved values live in `<results>/settings.json` (mode 600, written atomically); only changed values are saved; they apply to the next batch only. The server validates every value and answers per-field messages; a null removes a saved override; reset deletes the file.

| Setting | Range | Default | Environment variable |
|---|---|---|---|
| Parallel scans (`max_parallel`) | 1–16 | 4 | `AMI_SCAN_MAX_PARALLEL` |
| AMIs per batch (`max_selection`) | 1–50 | 10 | `AMI_SCAN_MAX_SELECTION` |
| Retries (`retries`) | 0–5 | 1 | `AMI_SCAN_RETRIES` |
| Retry wait seconds (`retry_backoff_s`) | 0–600 | 10 | `AMI_SCAN_RETRY_BACKOFF` |
| Scan time limit seconds (`scan_timeout_s`) | 300–86400 | 3600 | `AMI_SCAN_TIMEOUT` |
| Refresh the DB before each batch (`prime_trivy_db`) | on/off | on | `AMI_SCAN_PRIME_DB` |
| Refuse a DB older than hours (`db_max_age_h`) | 0–720 | 48 | `AMI_SCAN_DB_MAX_AGE` |
| Default region (`default_region`) | region or empty | automatic | `AMI_SCAN_DEFAULT_REGION` |

Not editable from the page (security): results folder, upload target, scan mode, access token.
Machine facts: memory available (cgroup limit or RAM), the largest `peak_mem_mb` of the 100 most recent scans, and a recommended parallel value of `floor(80 % × memory ÷ peak)` (at least 1), shown only after a peak has been measured.

## 12. Web console API (`webapp.py`)
Standard-library `ThreadingHTTPServer`; JSON in and out. Default `127.0.0.1:8080`.

### 12.1 Routes
| Method and path | Purpose |
|---|---|
| `GET /` , `/app.js`, `/app.css` | the single-page UI |
| `GET /api/config` | `max_parallel, max_selection, default_region, mode, accounts_source, upload, auth, memory` |
| `GET /api/settings`, `POST /api/settings` (`{"values": {…}}`), `POST /api/settings/reset` | settings: values, sources, spec, read-only facts, memory facts, database facts, running batch |
| `GET /api/db`, `POST /api/db/refresh` | Trivy version and DB dates and freshness, last refresh result; refresh now (refused while a batch runs) |
| `GET /api/accounts[?refresh=1]` | account list |
| `GET /api/amis?accounts=a,b&region=&q=&sort=&dir=&page=&per_page=&scannable=1&refresh=1` | AMI page plus per-account `errors`; up to 20 accounts, 4 loaded in parallel |
| `GET /api/batches`, `GET /api/batches/<id>` | recent batches (20 kept in memory); one batch with each scan's live state |
| `POST /api/batches` (`{"targets":[{"image_id","account_id","region","label"}]}`) → 201 | start a batch |
| `POST /api/batches/<id>/cancel` | cancel |
| `GET /api/scans?target=&status=&account_id=&batch_id=&q=&sort=&dir=&page=&per_page=` | stored scans |
| `GET /api/scans/<id>` | one scan plus `top_packages` and the target's `history` |
| `GET /api/scans/<id>/findings?severity=&fixable=1&cve=&package=&sort=&dir=&page=&per_page=` | findings page (`total, page, per_page, pages, rows`) |
| `GET /api/scans/<id>/findings.csv` | all findings as CSV |
| `GET /api/scans/<id>/log?lines=` | end of the scan's `trivy.log` (only files inside the results folder) |

Validation: image id `^(ami|i)-[0-9a-f]{8,17}$`, account id 12 digits, region pattern; the account must be in the list and usable; request body at most 256 KiB.

### 12.2 Behaviour
- One batch at a time (`BATCH_RUNNING`, 409); no batch starts during a DB refresh (`DB_REFRESHING`, 409). A batch uses the settings read at its start.
- Scans run inside the web process, as threads. Each finished scan is recorded in the store as it ends; the batch's results are uploaded to S3 if an upload target is set.
- Batches live in memory: after a restart they are gone from the dashboard, but their scans remain in the store.
- Errors: `{"error": {"code", "message", "hint", "fields"?}}` with codes `BAD_HOST` 403, `UNAUTHORIZED` 401, `BAD_REQUEST` 400, `BAD_ORIGIN` 403, `TOO_LARGE` 413, `NOT_FOUND` 404, `BATCH_RUNNING` 409, `DB_REFRESHING` 409, `LIMIT_EXCEEDED` 400, `UNKNOWN_ACCOUNT` 400, `NO_PROFILE` 400, `INVALID_SETTING` 400, `NO_LOG` 404, `INTERNAL` 500. AMI listing problems (expired SSO, no access) are reported per account without failing the page, with the hint `aws sso login --profile <p>`.

### 12.3 Security controls
- Listens on loopback by default. Any other address requires a shared token (`AMI_SCAN_UI_TOKEN`, sent as `X-Token`, compared in constant time); the server refuses to start otherwise.
- The `Host` header must be `localhost`, `127.0.0.1`, `[::1]` or a name given with `--allowed-host` (protection against DNS rebinding); the message names the rejected host.
- POST needs `Content-Type: application/json` and `X-Requested-With: ami-scan`; an `Origin` that differs from `Host` is refused.
- Every response: `Cache-Control: no-store`, a strict Content-Security-Policy (`default-src 'none'`, scripts, styles and connections from the same origin only, no framing), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
- All dynamic text is HTML-escaped in the UI (a script tag in a finding title renders as text).
- Not provided: user identity, per-account authorisation, TLS. The token is not an AWS credential. The console exposes vulnerability data for every account it holds credentials for and must not be exposed beyond localhost or a trusted network.

## 13. Web console UI (`web/`)
Hash-routed single page; light, dark and automatic themes; works at phone width.

| Route | View |
|---|---|
| `#/accounts` | account cards with a region field, refresh; sortable; unusable accounts greyed with the reason |
| `#/amis` | AMIs of the chosen accounts: newest first, paged, sortable on every column, search, scannable-only filter, selection kept across pages and capped at `max_selection`, last scan column with severity buttons |
| `#/review` | the selection, with a memory warning when parallel is above the recommended value; Start |
| `#/batch/<id>` | live dashboard (polls every 2 s), slot indicator, per-scan stage and progress, cancel (needs a second click), upload state |
| `#/history` | stored scans: search, status filter, sort, paging |
| `#/scan/<id>` | summary facts (OS, times, duration, account, snapshot, trivy version and DB date, attempts, counts), warnings and error with hint, **Show scanner log**, severity chips, filters (fixable-only, CVE, package), sortable paged findings, CSV download, other scans of the same AMI with change |
| `#/settings` | settings form with source and range per field, per-field errors, vulnerability database panel (version, DB dates, last refresh and self-test, Refresh now), machine memory panel, read-only server facts, reset to defaults |

## 14. Packaging and deployment

### 14.1 Image
Multi-stage build on `python:3.12-slim`; Trivy copied from `ghcr.io/aquasecurity/trivy:${TRIVY_VERSION}` (default `latest`); a smoke stage runs `trivydb.py selftest`; ARM64 for Fargate; runs as uid 10001; `EXPOSE 8080`; the Zscaler root certificates in `extra-ca/*.pem` are trusted during the build only. The image contains the code, `web/`, tests, `/etc/trivy-version`, and the label `org.opencontainers.image.created`.

Entrypoint (`container/entrypoint.sh`): when `*.pem` files are mounted at `/extra-ca` it builds a CA bundle and exports `SSL_CERT_FILE`, `AWS_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`. Subcommands: `shell`, `test`, `serve` (console on 0.0.0.0:8080, results in `/data/results`, needs a token), `db status|selftest`, `store …`; anything else runs `ami_scan.py --mode vm --outdir /data/results`.

### 14.2 Credentials
Local: AWS profiles; in a container started on a Mac, exported environment credentials. In Fargate: the task role through the container credentials endpoint; no keys are stored.

### 14.3 AWS scripts (`deploy/aws/`, AWS CLI only, no Terraform)
`setup.sh` creates, idempotently: ECR repository, S3 bucket (private, encrypted, tagged), two IAM roles (execution, task), CloudWatch log group (30 days), ECS cluster, a security group with no inbound, and an ARM64 task definition (default 4 vCPU, 16 GiB, 50 GB ephemeral storage). `push_image.sh` builds with `--pull` and pushes. `run.sh <ids…>` starts one Fargate task that scans the targets and waits. `teardown.sh` removes all of it (dry run unless `--yes`; keeps the bucket unless `--delete-bucket`; scanner-tagged snapshots only with `--delete-leftovers`). `DRY_RUN=1` prints every command. All resources are tagged `app=ami-scan`.

Task role permissions: `ec2:Describe{Images,Instances,Snapshots,Volumes}`, `ec2:CreateSnapshot`, tag-on-create for snapshots, `ec2:DeleteSnapshot` only on snapshots tagged `scanner=ami-vuln`, `ebs:ListSnapshotBlocks/GetSnapshotBlock/ListChangedBlocks`, S3 put and list on the results bucket, and KMS decrypt only for a key given as `KMS_KEY_ARN`.

Local runs need equivalent permissions on the account's profile (listing images, reading snapshot blocks, and for instance targets creating and deleting snapshots).

## 15. Non-functional characteristics
- **Concurrency:** threads inside one process; no shared mutable state between scans except the store and the DB cache; per-scan private Trivy cache.
- **Performance (measured):** one RHEL 8.10 AMI took about 14 minutes from a Mac and 17–18 minutes with two in parallel; about 11 minutes in a container on the Mac. About 13 minutes of that is Trivy reading blocks over the EBS Direct API; matching and reporting take seconds.
- **Memory:** a scan needs substantial RAM; a scan that the kernel kills for lack of memory ends with exit −9. Per-scan peak memory is recorded on Linux (`peak_mem_mb`) and drives the recommended parallel value. The default Fargate task is 16 GiB.
- **Observability:** timestamped log lines on stderr per target; per-scan `trivy.log`; scan history and failure reasons in the store; the console's scanner-log button.
- **Reliability:** failures are classified; temporary snapshots are always deleted when possible; results are written before the process ends; recording and uploading failures do not hide scan results.
- **Data sensitivity:** disks can contain secrets, but only package metadata is extracted; findings and logs still describe the estate and must be access-controlled. The results bucket blocks public access.
- **Testing:** `.venv/bin/python -m unittest discover -s tests` (116 tests; AWS, Trivy and the network are mocked). The test suite runs inside the image with `ami-scan test`.

## 16. Legacy `ec2` mode
`--mode ec2` attaches a volume made from the snapshot to a scanner EC2 instance, mounts it read-only and runs `trivy rootfs` over SSM, uploading to S3. The code and its unit tests remain; it has never been run against AWS, the supporting EC2 and Terraform files were removed, and containers cannot attach volumes. It is not part of the supported system.
