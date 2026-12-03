# AMI Vulnerability Scanner

Self-service tool to scan the vulnerabilities of AMIs and EC2 instances (running or stopped) in an AWS account. It scans the **disk offline** (EBS snapshots) with [Trivy](https://trivy.dev), not the running OS, so stopped instances and unused AMIs are covered too.

> Status: working CLI, web console and container. Real runs done from a Mac in `vm` mode. A real Fargate scan, in-region scan speed and `aws/ebs`-encrypted snapshots are **not yet verified**. See [CLAUDE.md](CLAUDE.md) for the detailed state.

## How it works

1. Resolve the target (AMI id `ami-...` or instance id `i-...`) to its root EBS snapshot. Instances are snapshotted first (works when stopped); the temporary snapshot is deleted afterwards.
2. Run `trivy vm ebs:<snapshot>`, which reads blocks over EBS Direct. Nothing is attached, mounted or executed from the scanned disk.
3. Write results: `findings.json`, `findings.csv`, `result.json` (summary, warnings, error), `trivy.log`.
4. Optionally record each scan in a SQLite store and upload results to S3.

Resources the scanner creates are tagged `scanner=ami-vuln`, `scan-id`, `scan-target`.

## Scope and limits

- Single AWS account first; cross-account comes later.
- Linux only (RHEL 8/9, Amazon Linux 2/2023). No Windows path.
- Root volume only. LVM layouts are unsupported or unverified.
- No entitlement checks: anyone who can open the console can scan every account it has profiles for.
- Raw finding counts are noisy (on RHEL 8.10 about 50k rows, ~1.3k fixable, ~6.4k unique CVEs). Use the fixable and unique-CVE counts alongside raw totals.

## Prerequisites

- Python 3.12 and [Trivy](https://trivy.dev) on `PATH` (podman for the container route).
- AWS CLI v2 with an SSO profile in `~/.aws/config` for each account to scan. Needed permissions: describe, snapshot create/delete, EBS block reads, and KMS use for encrypted snapshots (see the security notes).
- **A current AWS SSO login.** Log in before scanning and whenever the session expires:

  ```bash
  aws sso login --profile my-profile
  aws sts get-caller-identity --profile my-profile   # confirm the token works
  ```

  SSO sessions are short-lived. When the token expires, scans fail with an expired-token error (the console shows it as a failure reason with a hint) and the console cannot show Identity Center account names. Run `aws sso login` again and start a new batch; already-finished scans are kept. A long scan can outlive the token, so log in fresh before a big batch.
- The web console uses each account's SSO profile from `~/.aws/config`, so log in to every profile you want to scan.
- Behind TLS inspection (e.g. Zscaler), `pip` and Trivy downloads need your corporate root CA trusted (see the container section).

## Quick start (CLI)

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt

# one AMI
.venv/bin/python ami_scan.py ami-0123456789abcdef0 --region eu-west-1 --profile my-profile

# many targets
.venv/bin/python ami_scan.py --batch-file targets.txt --max-parallel 2
```

Useful options: `--outdir`, `--no-db` (skip the result store), `--upload s3://bucket/prefix`, `--max-parallel`. Exit codes: `0` all ok, `1` a scan failed, `2` bad args, `3` upload failed, `130` cancelled.

A scan of one RHEL 8.10 AMI takes about 14 minutes from a laptop (almost all of it reading blocks over EBS Direct); in-region should be faster.

## Web console

```bash
.venv/bin/python webapp.py        # http://127.0.0.1:8080
```

The first page asks what to scan: **AWS** (AMIs and instances) or **Artifactory** (container images). Both end in the same review, dashboard and results.

AWS flow: accounts, AMIs (sortable, filterable, paged, up to 10 selected), review, start, live dashboard (with cancel), then History and per-scan findings (severity chips, fixable-only, CVE and package filters, CSV download, comparison with other scans of the same AMI). A Settings page controls parallelism, retries, time limit, database freshness and default region.

- Accounts come from `AMI_SCAN_ACCOUNTS=auto|profiles|current|<json file>`.
- One batch runs at a time; scans run inside the web process.
- Binds to loopback only unless `AMI_SCAN_UI_TOKEN` is set. There is no other authentication: **never expose the port publicly.**

## Artifactory (container images)

Sign in to Artifactory in the console with an identity token (Artifactory, your profile, Identity Tokens), pick a Docker repository, select images and tags, and scan them. Each scan runs `trivy image --image-src remote`: layers are read from the registry, nothing is run.

```bash
export ARTIFACTORY_TOKEN=...                       # identity token; never a command-line argument
.venv/bin/python artifactory.py repos              # Docker repositories this token can see
.venv/bin/python artifactory.py images my-docker-local --q payments
.venv/bin/python ami_scan.py image:my-docker-local.rt.artifactory.tio.systems/team/app:1.4.2   # CLI scan; can be mixed with ami- ids
```

- `AMI_SCAN_ARTIFACTORY_URL` (default `https://rt.artifactory.tio.systems`) and `AMI_SCAN_ARTIFACTORY_DOCKER_HOST` (registry host in image references; default `{repo}.<host of the URL>`, Artifactory's sub-domain method, i.e. `my-docker-local.rt.artifactory.tio.systems/team/app:1.4.2`; a value without `{repo}` selects the repository-path method `<host>/<repo>/<image>`) are set on the server, never by the browser, so a token can only be sent to that host.
- The token is held in the server's memory only (not written to disk, logs or results). `ARTIFACTORY_TOKEN` / `ARTIFACTORY_USER` in the server environment connect at start-up. Whoever can open the console shares that connection.
- Docker repositories only (local, remote, virtual). Other package types are not listed.

## Container and AWS deployment

The scanner ships as an ARM64 image (`Dockerfile`, `container/entrypoint.sh`) that runs as short-lived Fargate tasks in `vm` mode: no privileges, no mounts, no EC2 host. Infrastructure is created with plain AWS CLI scripts, no Terraform.

```bash
deploy/aws/setup.sh                       # ECR, S3, IAM roles, log group, ECS cluster, SG, task definition
deploy/aws/push_image.sh                  # build with podman and push
deploy/aws/run.sh ami-0123456789abcdef0   # run one scan as a Fargate task
deploy/aws/teardown.sh                    # dry run; add --yes to delete
```

`DRY_RUN=1` previews the scripts. Full steps and troubleshooting: [deploy/RUNBOOK.md](deploy/RUNBOOK.md). Locally: `ami-scan serve` runs the console in the container; mount `-v $PWD/scan-results:/data/results` so results survive `--rm`. Behind TLS inspection (e.g. Zscaler), mount root CAs at `/extra-ca/*.pem`. Give the podman machine enough RAM (the default 2 GiB OOM-kills parallel scans).

## Trivy database

`trivydb.py` manages the vulnerability DB: each batch primes it, runs a detection canary, and refuses to scan if the DB is older than the limit (default 48 h) or the canary fails. Every scan records the Trivy version and DB timestamps. CLI: `python trivydb.py status|selftest`.

## Result store

SQLite (`<outdir>/scans.db`) with `scans` (one row per attempt, failures included) and `findings` (one row per CVE per package). Ingest is idempotent. CLI: `python store.py ingest|list|findings|summary`.

## Code map

| File | Purpose |
|---|---|
| `ami_scan.py` | CLI entry point |
| `scanner.py` | One scan, `scan_ami()`; never raises, returns `ScanResult` |
| `batch.py` | `BatchRunner`: parallelism, retries, cancel, per-target isolation |
| `trivydb.py` | Trivy version, DB freshness, canary, refresh |
| `errors.py` | Typed errors and `classify()` |
| `store.py` | SQLite result store |
| `publish.py` | S3 upload and progress file |
| `fargate_scan.py` | One scan as a Fargate task (not yet wired into the console) |
| `artifactory.py` | Artifactory client and connection (repositories, images, credentials); `python artifactory.py repos` |
| `webapp.py`, `accounts.py`, `inventory.py`, `settings.py`, `web/` | Web console |
| `deploy/aws/` | AWS CLI deployment scripts |

The legacy `--mode ec2` code in `scanner.py` is unused and never run against AWS.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests
```

AWS and Trivy are mocked.

## Security notes

- Disks can contain secrets: restrict access to raw outputs and keep the results bucket private (public access is blocked by the setup script).
- The task role is least-privilege: describe, snapshot create/delete limited to scanner-tagged snapshots, EBS block reads, S3 put on the results bucket, KMS only for the listed key.
- Never execute or mount anything from a scanned disk.

## More documentation

- [CLAUDE.md](CLAUDE.md): project context, lessons from real runs, next steps
- [SPEC.md](SPEC.md) and [SPEC-AWS-DEPLOYMENT.md](SPEC-AWS-DEPLOYMENT.md): system and deployment specs
- [deploy/RUNBOOK.md](deploy/RUNBOOK.md) and [deploy/PLAN-console-deployment.md](deploy/PLAN-console-deployment.md)
