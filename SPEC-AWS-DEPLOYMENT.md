# AMI Vulnerability Scanner: AWS deployment specification (option B)

Target system. Not built yet.
Builds on `SPEC.md` (the system at commit `3443d29`). Everything in `SPEC.md` applies unless this document changes it. With `AMI_SCAN_RUNNER=local` (the default) the system behaves exactly as `SPEC.md` describes. Order of work: `deploy/PLAN-console-deployment.md`.

## Delivery phases

The domain name, ACM certificate and identity provider app (section 9) are not available yet, so delivery is split:

- **Phase 1 (no external inputs):** scanner tasks on Fargate, state in S3, and `AMI_SCAN_RUNNER=fargate` with the console still running locally. Sections 4 and 5 except sign-in, and the scanner-side scripts. Needs only the existing `setup.sh`, `push_image.sh`, `run.sh`.
- **Phase 2 (blocked on section 9):** console service, load balancer, OIDC sign-in, `console_setup.sh`, `console_teardown.sh`, `deploy.sh`, `redeploy.sh`.

Network inputs for account 875143248408, VPC `vpc-040e7ac1a315cba70` (eu-west-1), whose subnet names are `opsbank2.dev.sn.*`:

| Subnet | Kind | AZ | CIDR |
|---|---|---|---|
| subnet-0c9d4cf178f55a740 | private | eu-west-1a | 10.138.206.0/25 |
| subnet-05450d040db128452 | private | eu-west-1b | 10.138.206.128/25 |
| subnet-02c6d2822e28bd661 | public | eu-west-1a | 10.138.207.0/25 |
| subnet-0ff7d056fcf4fb125 | public | eu-west-1b | 10.138.207.128/25 |

Scanner tasks use the two private subnets. Whether they have a NAT route (needed for ECR, S3, EBS Direct and the trivy DB download) is not yet checked; `preflight.sh` must verify it.

## 1. Purpose and scope

Run the web console as an always-on AWS service, and run every scan as its own short-lived ECS Fargate task started by the console. Users reach the console through an internal load balancer that signs them in with the company identity provider.

In scope
- Console service, scanner tasks, their IAM roles, network, load balancer, sign-in, state in S3.
- Scripts that create and remove every AWS resource this needs.
- One AWS account and one region per deployment (first deployment: account 875143248408, eu-west-1).

Out of scope
- Scanning accounts other than the one the deployment lives in.
- Per-user or per-account authorisation beyond "may sign in" and an optional allow-list.
- More than one console task; multi-region.
- Remediation of findings.
- Creating the DNS zone, the certificate or the identity provider application (they are inputs).

## 2. Architecture

```
 user --(VPN/Zscaler)--> internal ALB :443 --authenticate-oidc--> console service (1 Fargate task, 1 vCPU / 2 GiB)
                                                                     |  RunTask / DescribeTasks / StopTask
                                                                     |  read/write state, read results
                                                                     v
          scanner task (Fargate, one per scan, 4 vCPU / 16 GiB default) ----writes----> S3 bucket
          trivy vm over the EBS Direct API, task role: snapshot + EBS read + S3 put      results/  state/
```

- One image for both. The console runs `serve` with `AMI_SCAN_RUNNER=fargate`; a scanner task runs `ami_scan.py` for one target.
- The console holds no disk or snapshot permissions. A scanner task has no inbound network access and no UI.
- S3 is the source of truth. The console's SQLite file is a cache that is rebuilt at start. Stopping or redeploying the console never stops a scanner task.
- Single writer: exactly one console task exists at any time.

## 3. AWS resources

All resources are tagged `app=ami-scan` and `component=console` or `scanner`, and named with the prefix `$NAME` (default `ami-scan`).

| Resource | Name | Layer | Specification |
|---|---|---|---|
| ECR repository | `ami-scan` | base | one image |
| S3 bucket | `ami-scan-<account>-results` | base | private, SSE-S3, TLS-only bucket policy, lifecycle rules (section 3.1) |
| Execution role | `ami-scan-exec-role` | base | AWS-managed `AmazonECSTaskExecutionRolePolicy`; shared by both task types |
| Scanner task role | `ami-scan-task-role` | base | section 3.2 |
| Log group | `/ami-scan` | base | 30 days; streams `scan/…` and `console/…` |
| ECS cluster | `ami-scan` | base | runs service and tasks |
| Scanner security group | `ami-scan-sg` | base | no inbound, all outbound |
| Scanner task definition | `ami-scan` | base | ARM64, 4096 CPU / 16384 MiB, 50 GiB ephemeral, `stopTimeout` 120 s, env `AWS_REGION`, `RESULTS_S3_URI=s3://<bucket>/results` |
| Console task role | `ami-scan-console-role` | console | section 3.3 |
| Console security group | `ami-scan-console-sg` | console | inbound TCP 8080 from the ALB group only; outbound all |
| ALB security group | `ami-scan-alb-sg` | console | inbound TCP 443 from `ALLOWED_CIDRS` (and TCP 80 from the same, for the redirect); outbound TCP 8080 to the console group |
| Console task definition | `ami-scan-console` | console | ARM64, 1024 CPU / 2048 MiB, command `serve`, port 8080, env in section 3.4 |
| Application load balancer | `ami-scan-alb` | console | internal, subnets in 2 or more AZs, idle timeout 120 s, `drop_invalid_header_fields` on, no deletion protection |
| Target group | `ami-scan-tg` | console | HTTP 8080, target type `ip`, health check `GET /healthz` expecting 200 (interval 15 s, healthy 2, unhealthy 3), deregistration delay 30 s |
| Listener 443 | | console | certificate `CERT_ARN`, TLS policy `ELBSecurityPolicy-TLS13-1-2-2021-06`; default action 1: `authenticate-oidc` (scope `openid email profile`, session timeout 28800 s, unauthenticated requests are redirected to sign in); action 2: forward to the target group |
| Listener 80 | | console | permanent redirect to HTTPS on 443 |
| ECS service | `ami-scan-console` | console | desired count 1, minimum healthy 0 %, maximum 100 % (never two consoles), deployment circuit breaker with rollback, health check grace period 90 s |
| Route 53 alias record | `DOMAIN` | console, optional | created only when `HOSTED_ZONE_ID` is given |

### 3.1 Bucket layout and rules

| Prefix | Content | Written by | Lifecycle |
|---|---|---|---|
| `results/<target>-<scan_id>/` | `findings.csv`, `trivy.log`, `result.json` | scanner task | expire after 365 days (configurable) |
| `state/scans/<scan_id>.json` | live progress of a running scan | scanner task | expire after 7 days |
| `state/batches/<batch_id>.json` | batch record | console | expire after 365 days |
| `state/settings.json` | saved settings | console | none |

All prefixes abort incomplete multipart uploads after 1 day.

### 3.2 Scanner task role
As `SPEC.md` section 14.3, with S3 narrowed to `s3:PutObject`, `s3:AbortMultipartUpload`, `s3:ListMultipartUploadParts` on `<bucket>/results/*` and `<bucket>/state/scans/*` only, and `s3:ListBucket`, `s3:GetBucketLocation` on the bucket.

### 3.3 Console task role
| Statement | Actions | Resource and condition |
|---|---|---|
| Start scans | `ecs:RunTask` | task definition `ami-scan:*`, condition `ecs:cluster` equals the cluster |
| Manage scans | `ecs:StopTask`, `ecs:DescribeTasks`, `ecs:TagResource` | tasks in the cluster |
| Resolve | `ecs:DescribeTaskDefinition` | `*` |
| Hand over roles | `iam:PassRole` | execution role and scanner task role only, condition `iam:PassedToService` = `ecs-tasks.amazonaws.com` |
| State and results | `s3:GetObject`, `s3:PutObject` | `<bucket>/state/*`; `s3:GetObject` on `<bucket>/results/*` |
| List | `s3:ListBucket` | the bucket, conditioned to the prefixes `state/` and `results/` |
| AMI list | `ec2:DescribeImages` | `*` |

The console role has no EBS, snapshot, or KMS permission.

### 3.4 Console environment
`AWS_REGION`, `RESULTS_S3_URI=s3://<bucket>/results`, `AMI_SCAN_STATE_S3_URI=s3://<bucket>/state`, `AMI_SCAN_RUNNER=fargate`, `AMI_SCAN_ACCOUNTS=current`, `SCANNER_CLUSTER`, `SCANNER_TASK_FAMILY`, `SCANNER_SUBNETS` (comma list), `SCANNER_SECURITY_GROUP`, `SCANNER_ASSIGN_PUBLIC_IP` (`DISABLED`), `AMI_SCAN_AUTH=alb-oidc`, `AMI_SCAN_ALB_ARN`, `AMI_SCAN_OIDC_ISSUER`, `AMI_SCAN_ALLOWED_HOSTS` (the console name), optional `AMI_SCAN_ALLOWED_USERS`, optional `AMI_SCAN_FINDINGS_CACHE_SCANS` (default 200).

### 3.5 Network
Two or more private subnets in different AZs with a NAT route (or the VPC endpoints for ECR, S3, logs, ECS and the EC2 and EBS APIs). The ALB must also reach the identity provider's token and user-info endpoints through that route. The console and scanner tasks need outbound access to AWS APIs, ECR, and (scanner tasks only) `mirror.gcr.io` or `ghcr.io` for the Trivy databases.

## 4. Scanner task

Command started by the console, one target per task:
`ami_scan.py <target> --region <r> --scan-id <id> --batch-id <b> --meta account_id=… --meta account_name=… --meta region=… --meta label=… --no-db --max-parallel 1 --retries 0 --scan-timeout <s> --upload s3://<bucket>/results --status-uri s3://<bucket>/state/scans/<id>.json`

Task-level overrides: `cpu` and `memory` (from Settings), container environment `AMI_SCAN_DB_MAX_AGE`. RunTask tags: `app=ami-scan`, `component=scanner`, `scan-id`, `batch-id`; `startedBy` = batch id.

### 4.1 Changes to `ami_scan.py`
- `--scan-id ID`: use this scan id (valid only with exactly one target); `--batch-id ID`; `--meta key=value` (repeatable), copied into `result.json` under `meta`; `--status-uri s3://…`.
- A task runs its own DB preparation and self-test (`SPEC.md` section 4); failure ends the task with the scan failed `DB_STALE` or `DB_UNAVAILABLE` and a `result.json`.
- SIGTERM is handled like the first Ctrl-C: cancel, clean up temporary snapshots, write the result, upload, exit 130. ECS gives the container 120 s.
- Exit codes unchanged (0, 1, 2, 3, 130).

### 4.2 Changes to results
- `result.json` gains `unique_cves` (computed by the scanner) and `meta`.
- Upload order is `findings.csv`, `trivy.log`, then `result.json` last. The console treats the presence of `result.json` as the scan being complete.
- With `--scan-id` and `--no-db`, only that scan's three files are uploaded (no database, no batch file).

### 4.3 Status file
`state/scans/<scan_id>.json` is the scan's `ScanResult` as in `result.json` plus `updated_at` (epoch seconds). It is written at every stage change and every 30 s while the scan runs. A write failure is logged and ignored.

## 5. Console

### 5.1 Runner
`AMI_SCAN_RUNNER` is `local` (default) or `fargate`. In `fargate` mode the console does not prepare Trivy DBs and does not run trivy; `BatchManager` hands `BatchRunner` the Fargate scan function. `BatchRunner` is otherwise unchanged: limits, retries with backoff, cancel, isolation and the one-batch-at-a-time rule all apply. `max_parallel` now limits concurrent tasks.

### 5.2 Fargate scan function (`fargate_scan.py`)
Same contract as `scan_ami`: returns a `ScanResult`, never raises. For each attempt:
1. Generate a scan id. Start the task (`RunTask`, Fargate, the latest active revision of the family, the configured subnets and security group, overrides and tags as in section 4). Result stage is `queued` with the message "starting Fargate task" until the scan reports its own stage.
2. Every 5 s, `DescribeTasks` and read the status file; pass the status to the progress callback.
3. Cancel: `StopTask` with a reason, wait up to 150 s for the task to stop, return a `cancelled` result.
4. Watchdog: if the task is still running `scan_timeout_s + 900` s after start, stop it and fail `TIMEOUT` (retryable).
5. When the task stops, read `results/<target>-<scan_id>/result.json`. If present, download `findings.csv` and `trivy.log` to `<results>/<target>-<scan_id>/`, return the result; the existing `store.record_snapshot` ingests it.
6. If `result.json` is absent, build a failed result from ECS data:

| Cause | Code | Retryable | Message and hint |
|---|---|---|---|
| `RunTask` failure reporting no capacity | `TASK_START_FAILED` | yes | Fargate has no capacity right now |
| `RunTask` access denied | `ACCESS_DENIED` | no | the console role lacks `ecs:RunTask` or `iam:PassRole` |
| bad subnet, security group or task definition | `TASK_START_FAILED` | no | the reason ECS gave |
| container exit 137 / out-of-memory stop reason | `SCANNER_FAILED` | no | the scanner task ran out of memory; raise the scanner task memory in Settings |
| `CannotPullContainerError` | `TASK_FAILED` | no | image missing or no route to ECR |
| exit 3 (upload failed) or any other stop without a result | `TASK_FAILED` | yes for exit 3, otherwise no | the ECS stop reason and exit code, with the log stream name |

Every attempt is a new task with a new scan id. A scan row carries the attempt's `task_id`.

### 5.3 State and recovery
**Settings.** With `AMI_SCAN_STATE_S3_URI` set, `SettingsStore` reads `state/settings.json` at start and writes through on every change. If S3 cannot be read at start the console uses defaults and shows a banner.

**Batch records.** `state/batches/<batch_id>.json` is written when a batch is created and rewritten at every change:
`{batch_id, created_at, finished_at, status (running|done|cancelled), started_by, settings{max_parallel, retries, retry_backoff_s, scan_timeout_s, task_cpu, task_memory_mb, db_max_age_h}, items[{image_id, account_id, account_name, region, label, scan_id, task_arn, attempt, status, results_uri}]}`.

**Start-up sequence.**
1. Start listening (`/healthz` answers at once).
2. Load settings.
3. Load the 20 newest batch records. For a batch still `running`: items with a task ARN are reattached (a watcher polls the task and ingests its result as in section 5.2); items without a task ARN that had not started are marked `cancelled` with code `INTERRUPTED` ("the console restarted before this scan started"). The reattached batch counts as the active batch.
4. Sync history: list `results/*/result.json`, insert rows for scan ids missing from the local SQLite cache (concurrently, small objects). The `config` payload reports `sync: {state, done, total}` and the UI shows a banner while it runs.

**Console shutdown** (SIGTERM during a deployment): batch records are saved, scanner tasks are not touched.

**Findings cache.** The local database's `scans` table is complete; `findings` rows are a cache. A scan that finishes while watched is loaded at once. For any other scan, findings are downloaded from `findings.csv` in S3 and ingested the first time they are requested (findings page, CSV, top packages), once at a time per scan. At most `AMI_SCAN_FINDINGS_CACHE_SCANS` scans keep findings rows; the least recently viewed are evicted. If the object has expired the request fails `FINDINGS_UNAVAILABLE` (502).

**Store changes.** New `scans` columns: `results_uri`, `task_id`, `started_by`, `findings_loaded` (default 1), `viewed_at`; migrated in place. `unique_cves` comes from `result.json` when present. The scan log endpoint reads the local file, otherwise `results/<target>-<scan_id>/trivy.log` from S3.

### 5.4 Authentication (`AMI_SCAN_AUTH=alb-oidc`)
For every request except `GET /healthz`:
1. Read `x-amzn-oidc-data`. Missing or malformed: 401 `UNAUTHORIZED`.
2. Decode the header; require algorithm `ES256` and `signer` equal to `AMI_SCAN_ALB_ARN`. The payload uses standard padded base64, which the decoder accepts.
3. Fetch the public key from `https://public-keys.auth.elb.<region>.amazonaws.com/<kid>` over verified TLS; cache by `kid`.
4. Verify the signature, `exp` (60 s clock skew allowed) and that `iss` equals `AMI_SCAN_OIDC_ISSUER`.
5. The user is the `email` claim, otherwise `sub`. If `AMI_SCAN_ALLOWED_USERS` is set (comma list of addresses or `@domain` suffixes) and the user does not match: 403 `FORBIDDEN`.

Other rules in this mode: the token mechanism is not used; the server refuses to start unless `AMI_SCAN_ALB_ARN`, `AMI_SCAN_OIDC_ISSUER` and `AMI_SCAN_ALLOWED_HOSTS` are set; the Host header and POST rules of `SPEC.md` section 12.3 still apply, with the console name in the allowed hosts; `GET /healthz` returns `{"status":"ok"}` with no authentication, no Host check and no AWS call.

Audit: one JSON line to stdout (CloudWatch) per batch start, cancel, settings change and findings download: `{"audit":true,"time","user","action","detail"}`. `started_by` is stored on each batch and scan.

### 5.5 API changes
| Change | Detail |
|---|---|
| `GET /healthz` | new, unauthenticated |
| `GET /api/config` | adds `runner`, `user` (null in local mode), `sync`, and in fargate mode `scanner {cpu, memory_mb}`; `memory` is omitted |
| `GET /api/settings`, `POST /api/settings` | new keys `task_cpu` (1024, 2048, 4096, 8192, 16384) and `task_memory_mb`; the pair is validated against Fargate's allowed combinations and the server answers per-field messages. `memory` facts are replaced by `scanner_task` facts: the largest recorded `peak_mem_mb`, and a recommended memory of peak × 1.3 rounded up to a valid size |
| `GET /api/db`, `settings.database` | in fargate mode returns `{runner: "fargate", last_scan: {trivy_version, db_updated_at, java_db_updated_at}}`; `POST /api/db/refresh` returns 400 `NOT_AVAILABLE` |
| `GET /api/batches/<id>` | items gain `task_id` and `attempt`; works for reattached batches |
| `POST /api/sync` | re-run the S3 history sync |
| `GET /api/scans`, `/api/scans/<id>` | rows gain `started_by`, `results_uri`, `task_id` |
| new errors | `UNAUTHORIZED` 401 (missing or invalid identity), `FORBIDDEN` 403, `NOT_AVAILABLE` 400, `FINDINGS_UNAVAILABLE` 502, `TASK_START_FAILED`, `TASK_FAILED`, `INTERRUPTED` |

### 5.6 UI changes (fargate mode)
- The header shows the signed-in user.
- Settings: task CPU and memory fields; a Scanner tasks panel (current size, largest recorded memory, recommended memory) replaces the machine memory panel; the Vulnerability database panel shows the last scan's Trivy version and DB date with a note that each task prepares its own database, and has no Refresh button.
- Review: no memory warning.
- Dashboard: shows the task id per scan and "starting Fargate task" until the task reports; a reattached batch shows a note that it was recovered.
- A "syncing history" banner while the start-up sync runs.

## 6. Scripts (`deploy/aws/`)

Conventions as today: idempotent, `DRY_RUN=1` prints every command and creates nothing, resources are found by name and tag (no state file), every deletion is listed first, secrets never appear on a command line or in output (the OIDC client secret goes through a mode-600 temporary file that is removed afterwards).

### 6.1 Inputs
| Variable | Required | Meaning |
|---|---|---|
| `SUBNETS` | yes | comma list of private subnets, 2 or more AZs |
| `ALB_SUBNETS` | no | defaults to `SUBNETS` |
| `ALLOWED_CIDRS` | yes | comma list of CIDRs allowed to reach the ALB (no default of 0.0.0.0/0; refused if given) |
| `CERT_ARN` | yes | ACM certificate in status ISSUED covering `DOMAIN` |
| `DOMAIN` | yes | console DNS name; becomes the allowed host and the printed URL |
| `HOSTED_ZONE_ID` | no | create the alias record |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` (or `OIDC_CLIENT_SECRET_FILE`) | yes | identity provider application |
| `ENTRA_TENANT_ID` | one of | derives the Entra ID v2 issuer and endpoints |
| `OIDC_ISSUER`, `OIDC_AUTH_ENDPOINT`, `OIDC_TOKEN_ENDPOINT`, `OIDC_USERINFO_ENDPOINT` | one of | explicit endpoints for another provider |
| `ALLOWED_USERS` | no | passed to `AMI_SCAN_ALLOWED_USERS` |
| `CONSOLE_CPU`, `CONSOLE_MEMORY`, `TASK_CPU`, `TASK_MEMORY`, `KMS_KEY_ARN`, `NAME`, `IMAGE_TAG`, `AWS_REGION` | no | defaults as in section 3 |

### 6.2 Scripts
| Script | Behaviour | Exit codes |
|---|---|---|
| `preflight.sh` | read-only; checks tools, account and region, subnets (existence, 2 AZs, NAT route), certificate ISSUED and covering `DOMAIN`, CIDRs, OIDC inputs, image present in ECR, name clashes, permissions of the caller; prints every problem | 0 ok, 2 problems |
| `setup.sh` | base layer (unchanged resources, S3 policy and lifecycle added, task role narrowed, `stopTimeout` set) | 0, 1 |
| `console_setup.sh` | console layer in the order: security groups, ALB, target group, listeners, console role, console task definition, service, optional DNS record | 0, 1, 2 |
| `deploy.sh` | `preflight.sh`, `setup.sh`, `push_image.sh`, `console_setup.sh`, wait until the service is stable and the target is healthy, print the URL | 0, 1, 2 |
| `redeploy.sh` | force a new deployment of the console service with the current image; the circuit breaker rolls back on failure; waits for stability | 0, 1 |
| `status.sh` | lists resources tagged `app=ami-scan` (tagging API plus name checks for IAM roles) with component and state; `--expect-empty` exits 3 if anything exists | 0, 3 |
| `console_teardown.sh` | scale the service to 0 and delete it, delete listeners, ALB, wait for its network interfaces to disappear, delete target group, console task definitions, security groups (retry up to 10 minutes), console role, DNS record | 0, 1 |
| `teardown.sh` | base layer (as today); results bucket kept unless `--delete-bucket` | 0, 1 |
| `decommission.sh` | dry run by default; `--yes` deletes. Order: stop running scanner tasks, `console_teardown.sh`, `teardown.sh`, then `status.sh --expect-empty`. `--delete-bucket`, `--delete-leftovers` pass through | 0, 1, 3 |

Rules for `decommission.sh` and the teardown scripts: only resources carrying `app=ami-scan` or the exact names above are touched; a second run after a partial failure completes the job; the results bucket and scanner-tagged snapshots are never deleted without their explicit flag.

### 6.3 Manual steps (outside the scripts)
Create the ACM certificate and DNS name; register the application in the identity provider with redirect URI `https://<DOMAIN>/oauth2/idpresponse` and, in Entra ID, require user assignment; provide the VPC and subnets. `preflight.sh` checks what it can of each, and the runbook documents them.

## 7. Non-functional requirements
- **Availability:** one console task; a redeploy or crash causes a short outage only; running scans continue; the console is usable again, with batches reattached, within 3 minutes of its task starting.
- **Capacity:** up to 16 scanner tasks at once, 50 targets per batch, typical task start 30 to 90 seconds.
- **Security:** no path to the console except through the ALB (security groups); identity verified in the console as well as at the ALB; least-privilege roles as in sections 3.2 and 3.3; bucket private with TLS-only access; the OIDC client secret exists only in the listener configuration; audit lines in CloudWatch.
- **Data:** results retained per the lifecycle rules; history rebuilt from S3 at every console start.
- **Observability:** console logs in `/ami-scan` stream `console/…`; scanner logs stream `scan/scan/<task-id>`; per-scan `trivy.log` in S3; audit lines.
- **Compatibility:** `AMI_SCAN_RUNNER=local` and the command line behave as in `SPEC.md`; the one image serves both.

## 8. Acceptance criteria
1. `deploy.sh` on a clean account creates the base and console layers and prints a URL; running it again changes nothing.
2. An unauthenticated request to the URL redirects to the identity provider; a forged `x-amzn-oidc-data` sent directly to the task is rejected 401; `/healthz` answers without credentials.
3. Starting a batch of 3 AMIs in the console runs 3 Fargate tasks (up to `max_parallel`), shows live progress, and ends with findings visible in History.
4. Restarting the console during a running scan loses nothing: the batch is reattached and finishes; targets not yet started are marked `INTERRUPTED`.
5. Cancel stops the tasks and leaves no temporary snapshot.
6. A scanner task killed for memory produces a failed scan with the out-of-memory message and hint.
7. A stale or broken Trivy DB makes the task's scan fail `DB_STALE` or `DB_UNAVAILABLE`, visibly in the console.
8. After a console restart with an empty local database, History lists all scans from S3 and a scan's findings open on first view.
9. `decommission.sh --yes --delete-bucket` followed by `status.sh --expect-empty` exits 0.
10. The existing test suite passes unchanged, and new tests cover the Fargate scan function, state recovery, header verification and the scripts' dry runs.

## 9. Open items
- DNS name and ACM certificate (inputs `DOMAIN`, `CERT_ARN`): to be confirmed.
- The identity provider application (Entra ID assumed) and its redirect URI.
- Subnets and CIDR ranges for the first deployment in account 875143248408.
