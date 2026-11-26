# Shared settings, sourced by the other scripts. Override any of these with environment variables.
set -euo pipefail
export AWS_REGION=${AWS_REGION:-${AWS_DEFAULT_REGION:-eu-west-1}}
export AWS_DEFAULT_REGION=$AWS_REGION
NAME=${NAME:-ami-scan}
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
BUCKET=${BUCKET:-ami-scan-$ACCOUNT-results}
SUBNET=${SUBNET:-}            # required by setup.sh and run.sh: a PRIVATE subnet with a NAT route (or a public one with ASSIGN_PUBLIC_IP=ENABLED)
ASSIGN_PUBLIC_IP=${ASSIGN_PUBLIC_IP:-DISABLED}
CPU=${CPU:-4096}              # Fargate: 4096 CPU units = 4 vCPU
MEMORY=${MEMORY:-16384}       # MiB
EPHEMERAL_GB=${EPHEMERAL_GB:-50}
KMS_KEY_ARN=${KMS_KEY_ARN:-}  # customer-managed key of the snapshots to scan; empty = no KMS permissions
IMAGE_TAG=${IMAGE_TAG:-latest}
CLUSTER=$NAME
REPO=$NAME
LOG_GROUP=/$NAME
SG_NAME=$NAME-sg
TASK_ROLE=$NAME-task-role
EXEC_ROLE=$NAME-exec-role
TASK_FAMILY=$NAME
REGISTRY=$ACCOUNT.dkr.ecr.$AWS_REGION.amazonaws.com
IMAGE=$REGISTRY/$REPO:$IMAGE_TAG
TAGS_KV="Key=app,Value=ami-scan"

# Print a command and run it, unless DRY_RUN is set.
x() { echo "+ $*" >&2; if [ -z "${DRY_RUN:-}" ]; then "$@"; fi; }
need_subnet() { [ -n "$SUBNET" ] || { echo "set SUBNET=subnet-... (private subnet with NAT)" >&2; exit 2; }; }
sg_id() { aws ec2 describe-security-groups --filters Name=group-name,Values=$SG_NAME --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null | sed 's/^None$//'; }
