#!/usr/bin/env bash
# Build the image (ARM64, matches the Fargate task definition) and push it to ECR. Uses podman, or docker if present.
#   ./deploy/aws/push_image.sh
. "$(dirname "$0")/config.sh"
ENGINE=$(command -v podman || command -v docker || { echo "install podman or docker" >&2; exit 1; })
cd "$(dirname "$0")/../.."
x $ENGINE build --platform linux/arm64 -t $NAME:$IMAGE_TAG .
echo "+ aws ecr get-login-password | $ENGINE login ... $REGISTRY"
if [ -z "${DRY_RUN:-}" ]; then aws ecr get-login-password | $ENGINE login --username AWS --password-stdin $REGISTRY; fi
x $ENGINE tag $NAME:$IMAGE_TAG $IMAGE
x $ENGINE push $IMAGE
