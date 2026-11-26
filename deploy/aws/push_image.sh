#!/usr/bin/env bash
# Build the image (ARM64, matches the Fargate task definition) and push it to ECR. Uses podman, or docker if present.
#   ./deploy/aws/push_image.sh
. "$(dirname "$0")/config.sh"
ENGINE=$(command -v podman || command -v docker || { echo "install podman or docker" >&2; exit 1; })
cd "$(dirname "$0")/../.."
# --pull re-fetches the newest trivy (the Dockerfile does not pin it). To roll back: TRIVY_VERSION=0.76.2 ./deploy/aws/push_image.sh
x $ENGINE build --pull --platform linux/arm64 --build-arg "TRIVY_VERSION=${TRIVY_VERSION:-latest}" \
  --build-arg "BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)" -t $NAME:$IMAGE_TAG .
echo "+ aws ecr get-login-password | $ENGINE login ... $REGISTRY"
if [ -z "${DRY_RUN:-}" ]; then aws ecr get-login-password | $ENGINE login --username AWS --password-stdin $REGISTRY; fi
x $ENGINE tag $NAME:$IMAGE_TAG $IMAGE
x $ENGINE push $IMAGE
