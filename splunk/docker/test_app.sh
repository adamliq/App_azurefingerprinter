#!/usr/bin/env bash
# Install the entraprint Splunk app in a fresh Splunk container and test it end to end.
#
#   splunk/docker/test_app.sh          # about 15 minutes; removes the container at the end
#   KEEP=1 splunk/docker/test_app.sh   # keep it: http://localhost:8000, admin / $SPLUNK_PASSWORD
#
# The container keeps Splunk's default limits. Nothing is configured but the `azure`
# index, so the test sees what a stock Splunk sees. Needs docker and python3; the
# dashboard check also needs node with playwright (skipped otherwise).
set -euo pipefail
cd "$(dirname "$0")/../.."
NAME=${NAME:-entraprint-app-test}
IMAGE=${IMAGE:-splunk/splunk:latest}
export SPLUNK_PASSWORD=${SPLUNK_PASSWORD:-Entraprint-test-1}
export SPLUNK_HEC_TOKEN=${SPLUNK_HEC_TOKEN:-00000000-0000-0000-0000-000000000001}
WORK=${WORK:-$(mktemp -d)}
API=https://localhost:8089
rest() { curl -sk -u "admin:$SPLUNK_PASSWORD" "$@"; }

python3 -m entraprint.cli splunk-app --out "$WORK/app"
PKG=$(ls "$WORK"/app/entraprint-*.spl)

docker run -d --name "$NAME" -p 8000:8000 -p 8088:8088 -p 8089:8089 \
  -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_PASSWORD -e SPLUNK_HEC_TOKEN "$IMAGE" >/dev/null
echo "waiting for Splunk to start..."
for _ in $(seq 1 90); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ] && break
  sleep 10
done
[ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ] || { docker logs --tail 30 "$NAME"; exit 1; }

# the index the searches default to, then the app, installed from its package as an admin would
rest "$API/services/data/indexes" -d name=azure -o /dev/null
docker cp "$PKG" "$NAME:/tmp/entraprint.spl"
docker exec -u root "$NAME" chmod 644 /tmp/entraprint.spl
rest "$API/services/apps/local" -d name=/tmp/entraprint.spl -d filename=true -d update=true -o /dev/null -w "app install: HTTP %{http_code}\n"
# ES_STUB=1: also install the Enterprise Security stand-in (indexes notable, risk, threat_activity with
# sample events, an ip_intel lookup, the notable macro chain) for page.cjs's ES context checks, then
# restart so its indexes exist. Without it page.cjs checks the "not available" path.
if [ -n "${ES_STUB:-}" ]; then
  tar -C splunk/docker -czf "$WORK/entraprint_es_stub.tgz" entraprint_es_stub
  docker cp "$WORK/entraprint_es_stub.tgz" "$NAME:/tmp/entraprint_es_stub.tgz"
  docker exec -u root "$NAME" chmod 644 /tmp/entraprint_es_stub.tgz
  rest "$API/services/apps/local" -d name=/tmp/entraprint_es_stub.tgz -d filename=true -d update=true -o /dev/null -w "ES stub install: HTTP %{http_code}\n"
  rest -X POST "$API/services/server/control/restart" -o /dev/null || true
  sleep 30
  for _ in $(seq 1 60); do rest "$API/services/server/info" -o /dev/null -w "%{http_code}" | grep -q 200 && break; sleep 5; done
  export ES_STUB
fi

python3 -m entraprint.cli synth --out "$WORK/demo"
python3 splunk/docker/load.py "$WORK/demo/baseline.jsonl" "$WORK/demo/live.jsonl"
sleep 20
python3 splunk/docker/replay.py --spl splunk/spl --out "$WORK/plain" || true
status=0
python3 splunk/docker/test_app.py --plain "$WORK/plain/results.json" --demo "$WORK/demo" --out "$WORK/app-results" || status=$?
if node -e 'require("playwright")' 2>/dev/null; then
  SHOT="$WORK/app-results/entraprint_overview.png" node splunk/docker/dashboard.cjs || status=1
  # the page (fortiprint's UI on the engine's commands): build a baseline, detect, open every tab
  PAGE_ENV="$WORK/app-results/page_env.json"
  # a Report JSON written by the CLI from the same demo tenant, for the page's import check
  # (detect exits 2 when it finds anomalies, so the report file decides, not the exit status)
  rm -f "$WORK/cli-report.json"
  python3 -m entraprint.cli baseline "$WORK/demo/baseline.jsonl" --state "$WORK/cli-state" >/dev/null \
    && { python3 -m entraprint.cli detect "$WORK/demo/live.jsonl" --state "$WORK/cli-state" --ui-report "$WORK/cli-report.json" >/dev/null || true; }
  [ -s "$WORK/cli-report.json" ] && export UI_REPORT="$WORK/cli-report.json"
  CUT=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["cut"])' "$PAGE_ENV") \
  EXPECT_ANOMALIES=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["anomalies"])' "$PAGE_ENV") \
  OUT="$WORK/app-results/page" node splunk/docker/page.cjs || status=1
else
  echo "playwright not found: dashboard and page checks skipped"
fi
echo "results: $WORK/app-results/APP_RESULTS.md"
[ -n "${KEEP:-}" ] || docker rm -f "$NAME" >/dev/null
exit "$status"
