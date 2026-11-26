# deploy/

Container on ECS Fargate. Steps, teardown and troubleshooting: [RUNBOOK.md](RUNBOOK.md).

| Script | Does |
|---|---|
| `aws/setup.sh` | creates ECR repo, S3 bucket, IAM roles, log group, ECS cluster, security group, task definition (idempotent; `DRY_RUN=1` previews) |
| `aws/push_image.sh` | builds the ARM64 image with podman or docker and pushes it to ECR |
| `aws/run.sh <ids...>` | starts a Fargate task scanning the targets and waits for it |
| `aws/teardown.sh` | removes everything; dry run unless `--yes` |
| `aws/config.sh` | shared settings, sourced by the others |

The web console is not deployed by these scripts: run it locally (`python webapp.py`) or in the image (`serve`). See RUNBOOK section 4.
