#!/usr/bin/env bash
# Start one Fargate task that scans the given targets, wait for it, and show the result.
#   SUBNET=subnet-0abc ./deploy/aws/run.sh ami-0123 ami-0456 [--max-parallel 2 ...]
# Everything after the first option-looking argument is passed to ami_scan.py unchanged.
# Env: NOWAIT=1 start the task and return immediately.
. "$(dirname "$0")/config.sh"
need_subnet
[ $# -ge 1 ] || { echo "usage: run.sh <ami-or-instance-id>... [ami_scan options]" >&2; exit 2; }
SG=$(sg_id); [ -n "$SG" ] || { echo "security group $SG_NAME not found: run setup.sh" >&2; exit 1; }

CMD=$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@")
OVERRIDES="{\"containerOverrides\":[{\"name\":\"scan\",\"command\":$CMD}]}"
TASK=$(aws ecs run-task --cluster $CLUSTER --launch-type FARGATE --task-definition $TASK_FAMILY \
  --network-configuration "awsvpcConfiguration={subnets=[$SUBNET],securityGroups=[$SG],assignPublicIp=$ASSIGN_PUBLIC_IP}" \
  --overrides "$OVERRIDES" --tags key=app,value=ami-scan \
  --query 'tasks[0].taskArn' --output text) || exit 1
[ "$TASK" != None ] && [ -n "$TASK" ] || { echo "task did not start" >&2; aws ecs run-task --help >/dev/null; exit 1; }
ID=${TASK##*/}
echo "started $ID"
echo "logs:    aws logs tail $LOG_GROUP --follow --log-stream-names scan/scan/$ID"
echo "results: s3://$BUCKET/results/"
[ -n "${NOWAIT:-}" ] && exit 0

echo "waiting for the task to stop (a scan takes minutes to tens of minutes)..."
aws ecs wait tasks-stopped --cluster $CLUSTER --tasks "$TASK" 2>/dev/null || true
DESC=$(aws ecs describe-tasks --cluster $CLUSTER --tasks "$TASK" --query 'tasks[0].[lastStatus,stopCode,stoppedReason,containers[0].exitCode]' --output text)
echo "task: $DESC"
aws logs tail $LOG_GROUP --log-stream-names scan/scan/$ID 2>/dev/null | tail -20
CODE=$(echo "$DESC" | awk '{print $NF}')
case "$CODE" in
  0) echo "all scans succeeded" ;;
  1) echo "some scans failed (see the table above)" ;;
  3) echo "scans ran but results could NOT be uploaded to S3: they are lost with the task" ;;
  *) echo "task ended abnormally (exit $CODE)" ;;
esac
exit 0
