# Plan: deploy the web console and the scanners in AWS (option B)

Status: PLAN ONLY. Nothing here is built. The target system is specified in `SPEC-AWS-DEPLOYMENT.md`; where the two differ, the spec wins.

## 1. Target design

```
 user (VPN / Zscaler) --HTTPS--> internal ALB --(OIDC sign-in at the ALB)--> console service (Fargate, 1 task)
                                                                                  |
                          RunTask / DescribeTasks / StopTask                      | reads/writes state + results
                                                                                  v
                                      scanner tasks (Fargate, one per AMI) ----> S3 results bucket
                                      read EBS snapshots, run trivy
```

- One image for both. The console runs `serve`; a scanner task runs `ami_scan.py` for one target.
- The console never reads disks and holds no scanner permissions. Scanner tasks never see the UI.
- S3 is the record of truth. The console's SQLite database is a cache that can be rebuilt, so a console restart or redeploy loses nothing and does not stop running scans.

## 2. AWS resources

Everything gets the tags `app=ami-scan` and `component=console|scanner`, so one query finds all of it.

| # | Resource | Layer | Created / removed by | Notes |
|---|---|---|---|---|
| 1 | ECR repository `ami-scan` | exists | `setup.sh` / `teardown.sh` | one image for both roles |
| 2 | S3 bucket `ami-scan-<acct>-results` | exists | `setup.sh` / `teardown.sh --delete-bucket` | gains prefixes `results/`, `state/` (settings, batch records, live scan status); add TLS-only bucket policy and a lifecycle rule (abort incomplete uploads, expire after N days) |
| 3 | IAM exec role | exists | `setup.sh` / `teardown.sh` | shared by both task types (pull image, write logs) |
| 4 | IAM scanner task role | exists | `setup.sh` / `teardown.sh` | unchanged: snapshots, EBS reads, S3 put |
| 5 | CloudWatch log group `/ami-scan` | exists | `setup.sh` / `teardown.sh` | console uses stream prefix `console`, no new group |
| 6 | ECS cluster `ami-scan` | exists | `setup.sh` / `teardown.sh` | runs the service and the scanner tasks |
| 7 | Scanner security group (no inbound) | exists | `setup.sh` / `teardown.sh` | |
| 8 | Scanner task definition | exists | `setup.sh` / `teardown.sh` | cpu/memory can be overridden per scan at RunTask |
| 9 | **IAM console task role** | new | `console_setup.sh` / `console_teardown.sh` | `ecs:RunTask/StopTask/DescribeTasks` on the scanner task family and this cluster only; `iam:PassRole` for the scanner and exec roles only, `iam:PassedToService=ecs-tasks`; S3 read/write on the bucket; `ec2:DescribeImages`; later `sts:AssumeRole` into scan roles. No EBS, no snapshot create/delete |
| 10 | **Console security group** | new | same | inbound 8080 from the ALB group only; outbound all |
| 11 | **ALB security group** | new | same | inbound 443 from `ALLOWED_CIDRS` (required, no default of 0.0.0.0/0); outbound 8080 to the console group |
| 12 | **Console task definition** | new | same | ARM64, 1 vCPU / 2 GiB, command `serve`, port 8080, environment below |
| 13 | **Internal ALB** (2 subnets in 2 AZs, idle timeout 120 s) | new | same | no deletion protection, so teardown works |
| 14 | **Target group** (IP, 8080, health check `/healthz`) | new | same | |
| 15 | **Listeners**: 443 (OIDC authenticate, then forward), 80 (redirect to 443) | new | same | the OIDC client secret is passed through a mode-600 temp file, never on a command line or in the log |
| 16 | **ECS service** (1 task, circuit breaker with rollback) | new | same | exactly one task: batch state is single-writer |
| 17 | Route 53 alias record | optional | same, only if `HOSTED_ZONE_ID` given | otherwise a manual DNS step, documented |

Needed but NOT created by the scripts (checked by `preflight.sh`, documented in the runbook):
- **ACM certificate** for the console name (`CERT_ARN`, status ISSUED). Validation depends on where your DNS lives.
- **Identity provider app registration** (client id and secret, redirect URI `https://<name>/oauth2/idpresponse`). This is created in Entra ID (or your IdP), not in AWS.
- **VPC, two private subnets in different AZs, NAT route.** The ALB must also reach the IdP's token endpoint through that route, a common surprise with internal ALBs.
- **The deploying user's permissions.** The minimum policy is documented, and preflight checks it with read-only calls.

Rough running cost (to be priced precisely before deploying): ALB about USD 20 a month, console task about USD 25 to 35 a month, scan tasks only while they run, one shared NAT already assumed. Use the price lookup skill for an exact figure.

## 3. Setup and teardown facilities

Same conventions as today: idempotent, `DRY_RUN=1` previews every command, teardown is a dry run unless `--yes`, no state file (resources are found by name and tag).

| Script | Does |
|---|---|
| `preflight.sh` | read-only: tools, credentials and account, subnets (two AZs, NAT route), certificate issued, OIDC settings present, CIDRs given, image present, name clashes, quotas; prints what is missing and exits non-zero |
| `deploy.sh` | orchestrator: preflight, `setup.sh`, `push_image.sh`, `console_setup.sh`, wait until the service is healthy, call `/healthz` through the ALB, print the URL |
| `console_setup.sh` | resources 9 to 17 only |
| `redeploy.sh` | roll a new image to the service (force new deployment; the circuit breaker rolls back on failure) |
| `status.sh` | lists every resource tagged `app=ami-scan` (tagging API plus name checks for IAM), with component and state; `--expect-empty` exits 1 if anything is left |
| `decommission.sh` | orchestrator, dry run by default: stop running scanner tasks, `console_teardown.sh`, `teardown.sh`, then `status.sh --expect-empty`. `--yes` deletes; `--delete-bucket` also removes results; `--delete-leftovers` removes scanner-tagged snapshots |
| `console_teardown.sh` | reverse order: scale the service to 0 and delete it, listeners, ALB, wait for its network interfaces to go, target group, console task definitions, security groups (retry loop), console role, DNS record |

Teardown rules: results bucket is kept unless asked; every delete is listed first; the script never deletes anything without `app=ami-scan` on it; a second run after a partial failure finishes the job.

## 4. Code changes

1. **Fargate scan function** (`fargate_scan.py`). For each target: `RunTask` with a command override (target, region, batch id, retries, timeout, DB age limit) and optional cpu/memory override; poll the task and a small status file in S3 to feed live progress; on stop, read `result.json` and `findings.csv` from S3 and ingest them. A task that dies without writing a result (exit 137 out of memory, image pull failure, stopped by ECS) becomes a failed scan with a clear reason. Cancel calls `StopTask`. `BatchRunner` is unchanged and its parallel limit now caps concurrent tasks.
2. **Scanner side**: `ami_scan.py` gains `--batch-id` and writes a progress file to S3 at each stage. Result keys become predictable (`results/<batch>/<target>/...`).
3. **State in S3**: settings and batch records (so a restarted console picks up its running batches). The local database is rebuilt at start from the small `result.json` files in S3; findings rows are loaded on first view and kept in a bounded cache, so there is no database snapshot to upload.
4. **Authentication** (`AMI_SCAN_AUTH=alb-oidc`): verify the ALB's signed identity header (ES256, signer must be this ALB, issuer and expiry checked, public keys from the regional key endpoint), add a crypto dependency, show who is signed in, and record `started_by` on each batch. The token mode stays for local use. A non-local listen address needs the token or this mode. `/healthz` is exempt from auth and from the Host check; the console's own name is allowed through `AMI_SCAN_ALLOWED_HOSTS`.
5. **UI**: a "runs in AWS" mode. The Settings memory panel becomes a scanner task size panel; the DB Refresh button is hidden, because each task refreshes and self-tests its own DB (the last scan's trivy version and DB date are shown instead); new settings for scanner task cpu and memory, limited to valid Fargate combinations.

Console environment: `AWS_REGION`, `RESULTS_S3_URI`, `AMI_SCAN_RUNNER=fargate`, `SCANNER_CLUSTER`, `SCANNER_TASK_FAMILY`, `SCANNER_SUBNETS`, `SCANNER_SG`, `AMI_SCAN_AUTH=alb-oidc`, `AMI_SCAN_ALB_ARN`, `AMI_SCAN_ALLOWED_HOSTS`.

## 5. Order of work and verification

| Step | Work | Proof it works |
|---|---|---|
| 1 | Scanner-side changes (`--batch-id`, progress file) and `fargate_scan.py`, against fake ECS and S3 clients | unit tests: success, OOM kill, image pull failure, cancel, console restart mid-batch |
| 2 | State in S3 (settings, batch records, history rebuild from `result.json`, lazy findings cache) | tests: rebuild from an empty database, reattach after restart, eviction, expired object |
| 3 | ALB header authentication, `/healthz`, `started_by` | tests with a generated EC key: valid, wrong signer, expired, missing header, forged header on a direct request |
| 4 | UI mode | browser test against the demo server in Fargate mode |
| 5 | Scripts: preflight, console_setup, console_teardown, deploy, redeploy, decommission, status | dry runs, then a real create and full teardown in the non-prod account with `status.sh --expect-empty` as the pass mark |
| 6 | Integration in the non-prod account | sign in, scan one real AMI through the console, restart the console during the scan (the scan must survive), then decommission |
| 7 | Docs: RUNBOOK section for the AWS console deployment, `CLAUDE.md`, the minimum permissions for the deployer | read-through |

Each step ends with the unit tests passing and a commit. Nothing is created in AWS until step 5, and then only in the account you name, after a dry run you have seen.

## 6. Assumptions to confirm

1. First deployment goes in the non-prod account 875143248408, in eu-west-1, one region.
2. The identity provider is Entra ID (OIDC through the ALB). If it is something else, only the OIDC settings change.
3. The ALB is internal, reached over VPN or Zscaler, with a certificate you already have or can issue.
4. A domain name is available for the console. Without it the load balancer's own name cannot carry a valid certificate.
5. One console task is acceptable (a short outage while it redeploys; scans are not affected).

## 7. Known gaps this does not close

- Everyone who can sign in can scan everything the scan roles allow: no per-account entitlement yet.
- Scanning other accounts needs per-account roles. The plan leaves room for it (`sts:AssumeRole` on the console role), not the implementation.
- Scanner task memory is still a guess until a real scan's peak is measured; per-scan overrides make it easy to fix once it is known.
- An orphaned-snapshot janitor is still manual (`--delete-leftovers`).
