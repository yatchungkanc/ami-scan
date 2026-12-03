# AMI scanner image. Runs `trivy vm` (EBS Direct API), so it needs no privileges, no mounts, no EC2 host.
#   podman build --platform linux/arm64 -t ami-scan .
#   podman run --rm -e AWS_REGION=eu-west-1 -e AWS_ACCESS_KEY_ID ... ami-scan ami-0123 ami-0456
#   podman run --rm -p 127.0.0.1:8080:8080 -e AMI_SCAN_UI_TOKEN=... -e AWS_... ami-scan serve     (web console)
# Trivy is NOT pinned: `latest` is whatever is newest when you build (use --pull so the tag is re-fetched). A pinned trivy
# eventually cannot read the vulnerability DB (its schema changes) and misses new OS releases. Rebuild at least weekly.
# To roll back a bad release: --build-arg TRIVY_VERSION=0.76.2
ARG TRIVY_VERSION=latest
FROM ghcr.io/aquasecurity/trivy:${TRIVY_VERSION} AS trivy

# Build stage: installs python packages. Extra CA certs (extra-ca/*.pem) are trusted here only.
FROM python:3.12-slim AS build
COPY extra-ca/ /tmp/extra-ca/
COPY requirements.txt /tmp/requirements.txt
RUN set -eu; \
    cp /etc/ssl/certs/ca-certificates.crt /tmp/ca-bundle.crt; \
    for f in /tmp/extra-ca/*.pem; do [ -e "$f" ] && cat "$f" >> /tmp/ca-bundle.crt; done; \
    PIP_CERT=/tmp/ca-bundle.crt pip install --no-cache-dir --prefix=/install -r /tmp/requirements.txt

# Smoke test: the build fails if this trivy cannot download its databases and detect a known vulnerability.
FROM python:3.12-slim AS smoke
COPY --from=build /install /usr/local
COPY --from=build /tmp/ca-bundle.crt /tmp/ca-bundle.crt
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /smoke
COPY errors.py scanner.py trivydb.py ./
RUN SSL_CERT_FILE=/tmp/ca-bundle.crt AWS_CA_BUNDLE=/tmp/ca-bundle.crt TRIVY_CACHE_DIR=/tmp/trivy-cache \
    python trivydb.py selftest \
 && trivy --version | head -1 > /trivy-version

FROM python:3.12-slim
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.title="ami-scan" org.opencontainers.image.created="${BUILD_DATE}"
COPY --from=build /install /usr/local
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=smoke /trivy-version /etc/trivy-version

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin app \
 && mkdir -p /app /data/results /var/cache/trivy \
 && chown -R app:app /data /var/cache/trivy

WORKDIR /app
COPY ami_scan.py batch.py errors.py scanner.py store.py publish.py webapp.py accounts.py inventory.py settings.py trivydb.py fargate_scan.py artifactory.py ./
COPY web ./web
COPY tests ./tests
COPY container/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh

USER app
ENV TRIVY_CACHE_DIR=/var/cache/trivy \
    PYTHONUNBUFFERED=1 \
    TRIVY_NO_PROGRESS=true
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["--help"]
