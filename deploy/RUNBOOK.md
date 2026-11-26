# AMI scanner in a container on AWS: setup, use and teardown

For the engineer who deploys and removes the scanner (Mac, AWS SSO, podman or docker).
The scanner runs as a Docker image on ECS Fargate in your AWS account, in `vm` mode: `trivy vm` reads EBS snapshots through the EBS Direct API, so the container needs no privileges, no volume attach and no EC2 host. Each run is one short-lived Fargate task. Nothing runs, and nothing is billed for compute, between runs.

Status: the image and the web console are built and tested locally (62 unit tests, plus a 38-check browser test of the console against fake data, reaches AWS with credentials, error paths, upload failure exits 3). The setup scripts were only dry-run. **Not yet verified:** pushing to ECR, a real Fargate scan, and scanning encrypted snapshots from the container. Lines that say "Expect" are predictions.

What setup creates (all tagged `app=ami-scan`): ECR repository, S3 results bucket, two IAM roles, CloudWatch log group `/ami-scan`, ECS cluster `ami-scan`, security group `ami-scan-sg` (no inbound), task definition `ami-scan`.

---------------------------------------------------------------------------------------------------

## 0. Prerequisites (Mac)

    aws --version               # v2
    podman --version            # or docker; podman needs a running machine: podman machine start
    python3 --version

Sign in and confirm the account:

    aws sso login --profile <profile> && export AWS_PROFILE=<profile>     # skip if already signed in
    aws sts get-caller-identity

## 1. Settings

    export AWS_REGION=eu-west-1
    export SUBNET=subnet-0c9d4cf178f55a740     # PRIVATE subnet whose 0.0.0.0/0 route is a NAT gateway
    export KMS_KEY_ARN=arn:aws:kms:eu-west-1:875143248408:key/8df351cb-cae7-49d9-99ab-03284e5a323a   # key of encrypted snapshots; omit if none
    cd ~/ObservabilityAutomation/ami-scan

Other overrides (defaults in `deploy/aws/config.sh`): `BUCKET` (default `ami-scan-<account>-results`), `CPU` 4096, `MEMORY` 16384, `EPHEMERAL_GB` 50, `ASSIGN_PUBLIC_IP` (only for a public subnet without NAT).

Check the subnet has outbound access (the task must reach ghcr.io for the vulnerability DB, ECR, S3, CloudWatch and the EC2/EBS APIs):

    aws ec2 describe-route-tables --filters Name=association.subnet-id,Values=$SUBNET \
        --query 'RouteTables[].Routes[?DestinationCidrBlock==`0.0.0.0/0`].[NatGatewayId]' --output text    # expect nat-...

## 2. Setup

### 2.1 Preview, then create

    DRY_RUN=1 deploy/aws/setup.sh      # prints every command, changes nothing
    deploy/aws/setup.sh                # creates the resources; safe to run again

### 2.2 Build and push the image

    deploy/aws/push_image.sh           # builds linux/arm64 (matches the Fargate task), pushes to ECR

Behind a TLS-inspecting proxy (Zscaler) the build trusts the certificates in `extra-ca/*.pem`, for the build only; they are not in the final image.

Trivy is not pinned: the build uses the newest release (`push_image.sh` passes `--pull` so the tag is re-fetched). A pinned trivy eventually cannot read the vulnerability DB (its schema changes) and misses new operating system releases, so **rebuild and push at least weekly** (a scheduled job is not set up; run it by hand or from your CI). The build also runs a smoke test: it downloads the databases and scans a built-in sample with a known vulnerable package, and fails if nothing is detected, so a bad trivy release never reaches the image. To roll back to a specific release: `TRIVY_VERSION=0.76.2 deploy/aws/push_image.sh` (for a local build, `podman build --build-arg TRIVY_VERSION=0.76.2 ...`). The version in the image: `podman run --rm --entrypoint cat ami-scan /etc/trivy-version`; each scan also records it.

### 2.3 First scan

    deploy/aws/run.sh ami-051329fa0556723d1

It starts a Fargate task, waits for it, and prints the exit status and the log tail. Expect about a minute of startup (image pull, vulnerability DB download) and then the scan. Compare the scan time with the 14 minutes it took from the Mac. Follow the logs live from another terminal:

    aws logs tail /ami-scan --follow

Then an **encrypted** AMI, since that path is unproven (the key must be passed as `KMS_KEY_ARN` in step 1, then `deploy/aws/setup.sh` re-run):

    aws ec2 describe-images --owners self \
        --query 'Images[?BlockDeviceMappings[0].Ebs.Encrypted==`true`].[ImageId,Name]' --output text | head -3

If it fails with `ACCESS_DENIED` and a KMS hint, the key policy or the task role is missing a permission; read the error and see the troubleshooting table.

## 3. Using it

| Task | Command |
|---|---|
| Scan several | `deploy/aws/run.sh ami-A ami-B ami-C --max-parallel 2` |
| Start without waiting | `NOWAIT=1 deploy/aws/run.sh ami-A` |
| Follow logs | `aws logs tail /ami-scan --follow` |
| Update the scanner code | `deploy/aws/push_image.sh`. The next task pulls the new image; nothing else to change. |
| Change CPU, memory or disk | set `CPU` / `MEMORY` / `EPHEMERAL_GB`, re-run `deploy/aws/setup.sh` (registers a new task definition revision) |
| Stop a task | `aws ecs stop-task --cluster ami-scan --task <task-id>` |

Limits: at most 10 targets per run and 4 in parallel (change with `--max-selection` and `--max-parallel`). Four parallel scans on 16 GiB has not been tested; if a task ends with exit 137 it ran out of memory, so lower `--max-parallel` or raise `MEMORY`.

Cost: Fargate is billed per vCPU-second and GiB-second only while a task runs. As a rough guide an ARM task of 4 vCPU and 16 GiB costs on the order of 0.2 USD per hour, so a 20-minute batch costs a few cents. Check current eu-west-1 pricing. Idle cost is ECR image storage and any S3 data.

## 4. Web console

A browser UI over the same scanner: choose accounts, choose AMIs (newest first, paged, sortable), review, start, then watch live results, history and findings. It runs on your Mac (or in the container) and starts the scans itself, so there is no `run.sh` step.

    aws sso login --profile <any-profile>          # signed-in profiles are how it reaches your accounts
    python webapp.py                                # then open http://127.0.0.1:8080
    # or in the container (needs a token, because the container listens beyond localhost).
    # The container has no ~/.aws, so give it temporary credentials from your SSO session first:
    aws configure list-profiles                                                   # list your profiles; pick one, e.g. EnterpriseAdmin-875143248408
    aws sso login --profile <profile>                                             # if that profile's session has expired
    eval "$(aws configure export-credentials --profile <profile> --format env)"   # sets AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN
    podman build --platform linux/arm64 -t ami-scan .      # once, and again after any code change (the image is only built locally, not pulled from anywhere)
    export AMI_SCAN_UI_TOKEN=$(openssl rand -hex 16)      # a password for the console; run `echo $AMI_SCAN_UI_TOKEN` to see it, paste it into the sign-in box
    podman run --rm -p 127.0.0.1:8080:8080 \
        -v "$PWD/extra-ca:/extra-ca:ro" -v "$PWD/scan-results:/data/results" \
        -e AMI_SCAN_MAX_PARALLEL=2 -e AMI_SCAN_UI_TOKEN -e AWS_REGION=eu-west-1 \
        -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN ami-scan serve
    # extra-ca: for networks that inspect TLS (Zscaler), see "TLS inspection" below. Harmless elsewhere.
    # scan-results: keeps results and history on your disk. Without it they vanish when the container stops (--rm).
    # AMI_SCAN_MAX_PARALLEL=2: scans at once. Raise it only after giving podman more memory (next block).
    # Open http://127.0.0.1:8080 in the browser (not 0.0.0.0, which the server rejects).
    # (-e NAME with no value copies NAME from your shell. The token lasts only for this shell: a new shell needs a new token. The AWS credentials expire, usually within an hour; refresh them and restart the container.)

Settings page: **Settings** in the top bar edits the values that decide how scans run, without restarting anything. They apply to the next batch (a running batch keeps the settings it started with) and are saved in `<results folder>/settings.json`, so mount the results folder (`-v "$PWD/scan-results:/data/results"`) to keep them across restarts.

| Setting | Range | Default | Meaning |
|---|---|---|---|
| Parallel scans | 1 to 16 | 4 | scans at once; needs a lot of memory (see below) |
| AMIs per batch | 1 to 50 | 10 | selection limit |
| Retries | 0 to 5 | 1 | retries for temporary failures |
| Retry wait | 0 to 600 s | 10 | wait before the first retry |
| Scan time limit | 300 to 86400 s | 3600 | a scan running longer is stopped |
| Download the vulnerability DB first | on/off | on | refresh the DB once before each batch |
| Refuse a DB older than | 0 to 720 hours | 48 | if the vulnerability DB is still older than this after the refresh, no scan starts (0 = no check) |
| Default region | region or empty | automatic | pre-filled on the accounts page |

Order of precedence, lowest to highest: built-in default, environment variable (`AMI_SCAN_MAX_PARALLEL`, `AMI_SCAN_MAX_SELECTION`, `AMI_SCAN_RETRIES`, `AMI_SCAN_RETRY_BACKOFF`, `AMI_SCAN_TIMEOUT`, `AMI_SCAN_PRIME_DB`, `AMI_SCAN_DB_MAX_AGE`, `AMI_SCAN_DEFAULT_REGION`), command-line flag, then a value saved from the page. Each setting shows where its current value comes from. Only values you change are saved. **Reset to defaults** removes the saved file. The server enforces the ranges, whatever the browser sends.

The page also has a **This machine** panel: it shows the memory available, the largest memory a scan has used so far (measured by the scanner, so it fills in after your first batch), and how many scans in parallel should fit. A warning appears on the Settings and Review pages when Parallel scans is higher than that.

Vulnerability database: the **Vulnerability database** panel on the Settings page shows the trivy version, when the vulnerability DB was built upstream (it is rebuilt about every 12 hours), when trivy will next look for a newer one, when it was downloaded here, the Java index DB, and the outcome of the last refresh. **Refresh now** downloads it on demand (not while a batch runs). Every batch start refreshes both databases and then runs a self-test: a built-in sample root filesystem with a known vulnerable package must produce findings. If the DB is older than the limit after the refresh (the download failed and an old copy was reused), or the self-test finds nothing, no scan starts and every target fails with `DB_STALE` or `DB_UNAVAILABLE` and a reason, instead of silently reporting too little. A failed download with a recent enough DB is accepted. Each scan records the trivy version and the DB build date (shown on the scan page, stored in `scans.trivy_version` / `db_updated_at`), so a change between two scans of the same snapshot can be told apart from a change on the AMI. From a shell: `podman run --rm ... ami-scan db status` and `db selftest`.

Not editable from the page, on purpose: the results folder, the S3 upload target, the scan mode and the access token. They decide where results go and who can open the console, so they are set when the server starts.

Memory: each scan reads a whole disk and needs a lot of RAM. The default podman machine has only 2 GiB, so several parallel scans are killed by the kernel (`trivy exited with code -9`). Give it more once, then restart your container:

    podman machine stop && podman machine set --memory 8192 && podman machine start     # 8 GiB; leave room for macOS (this Mac has 16 GiB)

Start with 2 scans in parallel and watch the container log: every finished scan prints `trivy peak memory N MB` (also saved as `peak_mem_mb` in its `result.json`). Size the machine at about parallel x the largest peak you see, plus a little for the web server. Stopping the machine stops the container, so copy out results you want first if you did not mount `scan-results` (`podman cp <container>:/data/results ./saved-results`).

TLS inspection (Zscaler or similar): on such a network, scans started from a container fail with `trivy exited with code 1: a TLS certificate could not be verified`, because trivy cannot download its vulnerability database. The `-v "$PWD/extra-ca:/extra-ca:ro"` option above fixes it: put your proxy's root CA certificate(s) as `*.pem` files in the project's `extra-ca/` folder and the container trusts them for python, trivy and the AWS SDKs. Run the command from the project folder (so `$PWD/extra-ca` exists). You do not need this inside AWS, and `python webapp.py` on your Mac uses the system trust store. When a scan fails, open it in the console and press **Show scanner log** to read trivy's own output.

How accounts work: with Identity Center profiles in `~/.aws/config` (made by `aws configure sso`), every account that has a profile is offered, and a scan of that account runs with its profile. Names come from the Identity Center portal while you are signed in; otherwise the profile name is shown. Accounts without a local profile are greyed out. In the container there is no `~/.aws`, so it offers the one account of the credentials it was given. Set `AMI_SCAN_ACCOUNTS` to `profiles`, `current` or the path of a JSON file `[{"id":"123456789012","name":"dev","profile":"dev-admin"}]` to force a source.

Rules it enforces (set in `webapp.py` / environment): at most `AMI_SCAN_MAX_SELECTION` (10) AMIs per batch, `AMI_SCAN_MAX_PARALLEL` (4) at a time, one batch at a time. Results are recorded in `<outdir>/scans.db` (default `./scan-results`; `/data/results` in the container) and appear under History. Add `--upload s3://bucket/prefix` (or `RESULTS_S3_URI`) to copy each finished batch to S3.

Safety: it listens on 127.0.0.1 only, unless you give it a token (`AMI_SCAN_UI_TOKEN`, a shared password you make up; the container refuses to start without one), in which case the browser asks for the token once per tab. It is not an AWS credential and is not encrypted on the wire, so use it only on localhost or a trusted network. It checks the Host header, requires JSON plus a custom header on writes, and sets a strict Content-Security-Policy. It shows vulnerability data for your estate, so **do not expose its port to the internet or a shared network.** Running it as an always-on service in AWS needs real authentication in front (for example an ALB with your identity provider); that is not set up.

Scans started here run in the web process, not as Fargate tasks. From a Mac they take as long as `vm` mode does from a Mac (about 14 minutes for a RHEL 8 AMI). Stop the server and running scans are cancelled; their temporary snapshots (instance targets only) are not cleaned up in that case.

## 5. Results

Each task uploads its results when it finishes. If the upload fails the task exits with code 3 and `run.sh` says so (the results are lost with the task, so rerun).

    aws s3 ls s3://ami-scan-<account>-results/results/ --recursive | head
    aws s3 sync s3://ami-scan-<account>-results/results ~/ami-scan-results

Per scan: `<ami>-<scan_id>/result.json`, `findings.csv`, `trivy.log`. Per run: `batch-<id>.json` and `scans-<id>.db` (SQLite store). Add `--upload-raw` to also upload `findings.json.gz`.

Load the downloaded results into one store and query it:

    .venv/bin/python store.py --db ~/ami-scan-results/all.db ingest ~/ami-scan-results
    .venv/bin/python store.py --db ~/ami-scan-results/all.db list

Raw findings can reveal what is installed on your AMIs. Keep the bucket private (the setup blocks public access).

## 6. Teardown

The teardown script is a **dry run unless you add `--yes`**: first run it with no flags and read the list.

    deploy/aws/teardown.sh                                 # lists what it would remove
    deploy/aws/teardown.sh --yes                           # removes everything except the results bucket
    deploy/aws/teardown.sh --yes --delete-bucket           # also empties and deletes the results bucket
    deploy/aws/teardown.sh --yes --delete-leftovers        # also deletes snapshots tagged scanner=ami-vuln

Before using `--delete-bucket`, download what you want to keep (section 5); the bucket is not versioned, so deletion is final. `--delete-leftovers` only matters if a scan of an *instance* was cancelled, which can leave its temporary snapshot; the script lists them first. Your AMI snapshots never carry that tag.

Order inside the script: stop running tasks, snapshots (if asked), task definitions, cluster, log group, security group, IAM roles, ECR repository with its images, then the bucket (if asked).

### Verify nothing is left

    aws ecs describe-clusters --clusters ami-scan --query 'clusters[0].status' --output text      # INACTIVE or MISSING
    aws ecr describe-repositories --repository-names ami-scan 2>&1 | head -1                         # RepositoryNotFound
    aws iam get-role --role-name ami-scan-task-role 2>&1 | head -1                                    # NoSuchEntity
    aws iam get-role --role-name ami-scan-exec-role 2>&1 | head -1                                    # NoSuchEntity
    aws ec2 describe-security-groups --filters Name=group-name,Values=ami-scan-sg --query 'SecurityGroups[].GroupId' --output text   # empty
    aws logs describe-log-groups --log-group-name-prefix /ami-scan --query 'logGroups[].logGroupName' --output text                  # empty
    aws s3api head-bucket --bucket ami-scan-<account>-results 2>&1 | head -1                          # 404 (if you deleted it)
    aws ec2 describe-snapshots --owner-ids <account> --filters Name=tag:scanner,Values=ami-vuln --query 'Snapshots[].SnapshotId' --output text   # empty

On your Mac: `podman rmi ami-scan:latest` and delete `extra-ca/*.pem` if you no longer need them.

## 7. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `push_image.sh` fails at login or push | engine not running, or not signed in to AWS | `podman machine start`; `aws sts get-caller-identity` |
| `Token has expired and refresh failed` (any aws command, or an account error in the console) | SSO session expired | `aws sso login --sso-session els` (one sign-in covers all profiles that use that session) or `aws sso login --profile <profile>`; then re-export credentials if you use the container |
| `podman run`: `requested access to the resource is denied` / `reading manifest latest in docker.io/library/ami-scan` | no local image named `ami-scan`, so podman tried Docker Hub | build it: `podman build --platform linux/arm64 -t ami-scan .` (from the project folder); check with `podman images` |
| Console shows `BAD_HOST: unexpected Host header` | you browsed to a name the server does not accept, usually `0.0.0.0` | open `http://127.0.0.1:8080` or `http://localhost:8080` |
| Scan fails: `trivy exited with code 1: a TLS certificate could not be verified` (or log shows `x509: certificate signed by unknown authority`) | a TLS-inspecting proxy; the container does not trust its CA | add `-v "$PWD/extra-ca:/extra-ca:ro"` to the `podman run` command and restart the container; see "TLS inspection" in section 4 |
| Scan fails with another `trivy exited with code 1: ...` message | see the reason after the colon, then the scanner log | open the scan in the console and press **Show scanner log** |
| Scan fails: `trivy exited with code -9` / `trivy was killed (SIGKILL) ... ran out of memory` | the machine ran out of memory (several scans at once, small podman VM or small Fargate task) | podman: `podman machine set --memory 8192` and lower `AMI_SCAN_MAX_PARALLEL`; Fargate: raise `MEMORY` in `deploy/aws/config.sh` and rerun `setup.sh`; check `trivy peak memory` in the log to size it |
| Build fails with certificate errors | TLS-inspecting proxy | put the proxy root CA `.pem` in `extra-ca/` and rebuild |
| Task stops at once, `CannotPullContainerError` | image not pushed, or no route to ECR | run `push_image.sh`; check the subnet's NAT route |
| Scan fails `DB_STALE: the vulnerability database was built N hours ago` | the refresh failed and the only copy is old | check egress to `mirror.gcr.io` and `ghcr.io` (and the TLS inspection CA); see the last refresh check on the Settings page; `Refresh now` retries |
| Scan fails `DB_UNAVAILABLE` | no DB could be downloaded, or the detection self-test found nothing | same network checks; if the self-test failed, rebuild the image (newest trivy) or retry later |
| Task log: vulnerability DB download problem | no route to ghcr.io / mirror.gcr.io | check NAT and firewall egress; a recent enough DB is still used, otherwise the batch fails with `DB_STALE` |
| Target `ACCESS_DENIED` | task role lacks a permission | read the action in the error; add it in `deploy/aws/setup.sh`; re-run setup |
| Target `ACCESS_DENIED` with a KMS hint | key not granted to the role | set `KMS_KEY_ARN`, re-run setup; check the key policy allows the task role |
| Target `BAD_TARGET` | id not in this account/region, or an instance-store AMI | check the id and `AWS_REGION` |
| Exit 137 | out of memory | lower `--max-parallel` or raise `MEMORY` |
| Exit 3 | results could not be uploaded | check the task role's S3 permissions and the bucket name; rerun |
| `OS_NOT_DETECTED` warning | incomplete scan | rescan; see CLAUDE.md "Lessons from real runs" |
| Scan slow | EBS Direct reads over the network | in-region should beat the Mac; if not, send the log |
