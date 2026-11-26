#!/bin/sh
# Container entrypoint: arguments are scan targets and ami_scan.py options, e.g.
#   ami-0123 ami-0456 --max-parallel 2
# db status|selftest: trivy version, vulnerability DB dates, detection self-test.
# serve: web console on :8080 (needs AMI_SCAN_UI_TOKEN because it listens beyond localhost).
# Defaults: vm mode, results in /data/results, upload to $RESULTS_S3_URI when set.
# Environment: AWS_REGION (required), RESULTS_S3_URI, AMI_SCAN_MAX_PARALLEL, AMI_SCAN_MAX_SELECTION, AMI_SCAN_RETRIES.
set -eu
# Networks that inspect TLS (e.g. Zscaler) need their root CA trusted. Mount a folder of *.pem files at /extra-ca
# (-v "$PWD/extra-ca:/extra-ca:ro") and python, trivy and the AWS SDKs will all use it. Not needed inside AWS.
if ls /extra-ca/*.pem >/dev/null 2>&1; then
  cat /etc/ssl/certs/ca-certificates.crt /extra-ca/*.pem > /tmp/ca-bundle.crt
  export SSL_CERT_FILE=/tmp/ca-bundle.crt AWS_CA_BUNDLE=/tmp/ca-bundle.crt REQUESTS_CA_BUNDLE=/tmp/ca-bundle.crt
fi
if [ "${1:-}" = "shell" ]; then exec sh; fi
if [ "${1:-}" = "test" ]; then exec python -m unittest discover -s /app/tests; fi
if [ "${1:-}" = "serve" ]; then shift; exec python /app/webapp.py --host 0.0.0.0 --port 8080 --outdir /data/results "$@"; fi
if [ "${1:-}" = "db" ]; then shift; exec python /app/trivydb.py "$@"; fi   # db status | db selftest
if [ "${1:-}" = "store" ]; then shift; exec python /app/store.py "$@"; fi
exec python /app/ami_scan.py --mode vm --outdir /data/results "$@"
