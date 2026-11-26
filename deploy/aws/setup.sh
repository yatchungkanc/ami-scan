#!/usr/bin/env bash
# Create everything the scanner needs in the current AWS account (idempotent: safe to run again).
#   SUBNET=subnet-0abc ./deploy/aws/setup.sh            create
#   DRY_RUN=1 SUBNET=subnet-0abc ./deploy/aws/setup.sh  print what it would do
# Creates: ECR repo, S3 bucket, 2 IAM roles, CloudWatch log group, ECS cluster, security group, task definition.
# Does not push the image (see push_image.sh) and does not start any scan.
. "$(dirname "$0")/config.sh"
need_subnet
TMP=$(mktemp -d)
echo "account $ACCOUNT, region $AWS_REGION, bucket $BUCKET, subnet $SUBNET"

echo "== ECR repository"
aws ecr describe-repositories --repository-names $REPO >/dev/null 2>&1 \
  || x aws ecr create-repository --repository-name $REPO --image-scanning-configuration scanOnPush=true --tags $TAGS_KV

echo "== S3 bucket"
if ! aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null; then
  if [ "$AWS_REGION" = us-east-1 ]; then x aws s3api create-bucket --bucket "$BUCKET"
  else x aws s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration LocationConstraint=$AWS_REGION; fi
  x aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  x aws s3api put-bucket-encryption --bucket "$BUCKET" --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
  x aws s3api put-bucket-tagging --bucket "$BUCKET" --tagging 'TagSet=[{Key=app,Value=ami-scan}]'
fi

echo "== IAM roles"
cat > $TMP/trust.json <<JSON
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:SourceAccount":"$ACCOUNT"}}}]}
JSON
KMS_STATEMENT=""
if [ -n "$KMS_KEY_ARN" ]; then
  KMS_STATEMENT=",{\"Sid\":\"Kms\",\"Effect\":\"Allow\",\"Action\":[\"kms:Decrypt\",\"kms:DescribeKey\",\"kms:GenerateDataKey*\"],\"Resource\":\"$KMS_KEY_ARN\"}"
fi
cat > $TMP/task-policy.json <<JSON
{"Version":"2012-10-17","Statement":[
 {"Sid":"Resolve","Effect":"Allow","Action":["ec2:DescribeImages","ec2:DescribeInstances","ec2:DescribeSnapshots","ec2:DescribeVolumes"],"Resource":"*"},
 {"Sid":"SnapshotInstanceTargets","Effect":"Allow","Action":["ec2:CreateSnapshot"],"Resource":"*"},
 {"Sid":"TagOnCreate","Effect":"Allow","Action":["ec2:CreateTags"],"Resource":"arn:aws:ec2:$AWS_REGION::snapshot/*","Condition":{"StringEquals":{"ec2:CreateAction":"CreateSnapshot"}}},
 {"Sid":"DeleteOwnSnapshots","Effect":"Allow","Action":["ec2:DeleteSnapshot"],"Resource":"arn:aws:ec2:$AWS_REGION::snapshot/*","Condition":{"StringEquals":{"aws:ResourceTag/scanner":"ami-vuln"}}},
 {"Sid":"ReadSnapshotBlocks","Effect":"Allow","Action":["ebs:ListSnapshotBlocks","ebs:GetSnapshotBlock","ebs:ListChangedBlocks"],"Resource":"arn:aws:ec2:$AWS_REGION::snapshot/*"},
 {"Sid":"Results","Effect":"Allow","Action":["s3:PutObject","s3:AbortMultipartUpload","s3:ListMultipartUploadParts"],"Resource":"arn:aws:s3:::$BUCKET/*"},
 {"Sid":"ResultsRead","Effect":"Allow","Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":"arn:aws:s3:::$BUCKET"}
 $KMS_STATEMENT
]}
JSON
created_role=""
if ! aws iam get-role --role-name $EXEC_ROLE >/dev/null 2>&1; then
  x aws iam create-role --role-name $EXEC_ROLE --assume-role-policy-document file://$TMP/trust.json --tags $TAGS_KV >/dev/null
  x aws iam attach-role-policy --role-name $EXEC_ROLE --policy-arn arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy
  created_role=1
fi
if ! aws iam get-role --role-name $TASK_ROLE >/dev/null 2>&1; then
  x aws iam create-role --role-name $TASK_ROLE --assume-role-policy-document file://$TMP/trust.json --tags $TAGS_KV >/dev/null
  created_role=1
fi
x aws iam put-role-policy --role-name $TASK_ROLE --policy-name $NAME-policy --policy-document file://$TMP/task-policy.json
[ -n "$created_role" ] && [ -z "${DRY_RUN:-}" ] && { echo "waiting 15s for IAM to propagate"; sleep 15; }

echo "== log group and cluster"
aws logs describe-log-groups --log-group-name-prefix $LOG_GROUP --query "logGroups[?logGroupName=='$LOG_GROUP'].logGroupName" --output text | grep -q . \
  || { x aws logs create-log-group --log-group-name $LOG_GROUP --tags app=ami-scan; x aws logs put-retention-policy --log-group-name $LOG_GROUP --retention-in-days 30; }
[ "$(aws ecs describe-clusters --clusters $CLUSTER --query 'clusters[0].status' --output text 2>/dev/null)" = ACTIVE ] \
  || x aws ecs create-cluster --cluster-name $CLUSTER --tags key=app,value=ami-scan >/dev/null

echo "== security group (no inbound, all outbound)"
if [ -z "$(sg_id)" ]; then
  VPC=$(aws ec2 describe-subnets --subnet-ids $SUBNET --query 'Subnets[0].VpcId' --output text)
  x aws ec2 create-security-group --group-name $SG_NAME --description "AMI scanner tasks: no inbound" --vpc-id $VPC \
     --tag-specifications "ResourceType=security-group,Tags=[{Key=app,Value=ami-scan},{Key=Name,Value=$SG_NAME}]" >/dev/null
fi

echo "== task definition"
cat > $TMP/taskdef.json <<JSON
{"family":"$TASK_FAMILY","networkMode":"awsvpc","requiresCompatibilities":["FARGATE"],
 "cpu":"$CPU","memory":"$MEMORY","ephemeralStorage":{"sizeInGiB":$EPHEMERAL_GB},
 "runtimePlatform":{"cpuArchitecture":"ARM64","operatingSystemFamily":"LINUX"},
 "executionRoleArn":"arn:aws:iam::$ACCOUNT:role/$EXEC_ROLE","taskRoleArn":"arn:aws:iam::$ACCOUNT:role/$TASK_ROLE",
 "containerDefinitions":[{"name":"scan","image":"$IMAGE","essential":true,
   "environment":[{"name":"AWS_REGION","value":"$AWS_REGION"},{"name":"RESULTS_S3_URI","value":"s3://$BUCKET/results"}],
   "logConfiguration":{"logDriver":"awslogs","options":{"awslogs-group":"$LOG_GROUP","awslogs-region":"$AWS_REGION","awslogs-stream-prefix":"scan"}}}],
 "tags":[{"key":"app","value":"ami-scan"}]}
JSON
x aws ecs register-task-definition --cli-input-json file://$TMP/taskdef.json --query 'taskDefinition.taskDefinitionArn' --output text
[ -n "${KEEP_TMP:-}" ] && echo "generated files kept in $TMP" || rm -rf $TMP

echo
echo "Setup done. Next: ./deploy/aws/push_image.sh   then   SUBNET=$SUBNET ./deploy/aws/run.sh ami-0123 ami-0456"
[ -z "$KMS_KEY_ARN" ] && echo "Note: no KMS_KEY_ARN given, so the task role has no KMS permissions. Unencrypted snapshots work; for encrypted ones set KMS_KEY_ARN and re-run setup.sh, then test one encrypted AMI first."
exit 0
