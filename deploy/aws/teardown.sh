#!/usr/bin/env bash
# Remove everything setup.sh made. DRY RUN by default: it only lists what it would delete.
#   ./deploy/aws/teardown.sh                         list
#   ./deploy/aws/teardown.sh --yes                   delete (keeps the results bucket)
#   ./deploy/aws/teardown.sh --yes --delete-bucket   also empty and delete the results bucket (export results first)
#   add --delete-leftovers to also delete scanner-tagged snapshots
. "$(dirname "$0")/config.sh"
YES="" ; BUCKET_DEL="" ; LEFT=""
for a in "$@"; do case "$a" in --yes) YES=1;; --delete-bucket) BUCKET_DEL=1;; --delete-leftovers) LEFT=1;; *) echo "unknown option $a" >&2; exit 2;; esac; done
[ -n "$YES" ] || { DRY_RUN=1; echo "(dry run: nothing will be deleted; add --yes to delete)"; }

echo "== running tasks"
TASKS=$(aws ecs list-tasks --cluster $CLUSTER --desired-status RUNNING --query 'taskArns' --output text 2>/dev/null || true)
echo "${TASKS:-none}"
for t in $TASKS; do x aws ecs stop-task --cluster $CLUSTER --task "$t" --reason teardown >/dev/null; done

echo "== scanner-tagged snapshots (left by cancelled or crashed scans)"
SNAPS=$(aws ec2 describe-snapshots --owner-ids $ACCOUNT --filters Name=tag:scanner,Values=ami-vuln --query 'Snapshots[].SnapshotId' --output text)
echo "${SNAPS:-none}"
if [ -n "$LEFT" ]; then for s in $SNAPS; do x aws ec2 delete-snapshot --snapshot-id $s; done
elif [ -n "$SNAPS" ]; then echo "(kept; add --delete-leftovers to delete them)"; fi

echo "== task definitions"
for td in $(aws ecs list-task-definitions --family-prefix $TASK_FAMILY --query 'taskDefinitionArns' --output text 2>/dev/null); do
  x aws ecs deregister-task-definition --task-definition $td >/dev/null
done

echo "== cluster, log group, security group"
[ "$(aws ecs describe-clusters --clusters $CLUSTER --query 'clusters[0].status' --output text 2>/dev/null)" = ACTIVE ] && x aws ecs delete-cluster --cluster $CLUSTER >/dev/null
aws logs describe-log-groups --log-group-name-prefix $LOG_GROUP --query "logGroups[?logGroupName=='$LOG_GROUP'].logGroupName" --output text | grep -q . && x aws logs delete-log-group --log-group-name $LOG_GROUP
SG=$(sg_id); [ -n "$SG" ] && x aws ec2 delete-security-group --group-id $SG

echo "== IAM roles"
if aws iam get-role --role-name $TASK_ROLE >/dev/null 2>&1; then
  x aws iam delete-role-policy --role-name $TASK_ROLE --policy-name $NAME-policy
  x aws iam delete-role --role-name $TASK_ROLE
fi
if aws iam get-role --role-name $EXEC_ROLE >/dev/null 2>&1; then
  x aws iam detach-role-policy --role-name $EXEC_ROLE --policy-arn arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy
  x aws iam delete-role --role-name $EXEC_ROLE
fi

echo "== ECR repository (and its images)"
aws ecr describe-repositories --repository-names $REPO >/dev/null 2>&1 && x aws ecr delete-repository --repository-name $REPO --force >/dev/null

echo "== results bucket $BUCKET"
if aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null; then
  aws s3 ls s3://$BUCKET/ --recursive --summarize 2>/dev/null | tail -2
  if [ -n "$BUCKET_DEL" ]; then x aws s3 rm s3://$BUCKET/ --recursive --only-show-errors; x aws s3api delete-bucket --bucket "$BUCKET"
  else echo "(kept; add --delete-bucket to empty and delete it)"; fi
else echo "not found"; fi
[ -n "$YES" ] && echo "Teardown finished. Verify with the commands in deploy/RUNBOOK.md."
exit 0
