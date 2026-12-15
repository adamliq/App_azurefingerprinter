#!/usr/bin/env bash
# Run entraprint's generated searches against its demo tenant in a throwaway Splunk container.
#
#   splunk/docker/run.sh            # start Splunk, load the demo tenant, replay every search
#   KEEP=1 splunk/docker/run.sh     # leave the container running afterwards (web UI on :8000)
#
# Needs docker and python3. Uses the splunk/splunk image (Splunk Enterprise, trial licence).
set -euo pipefail
cd "$(dirname "$0")/../.."
NAME=${NAME:-entraprint-splunk}
IMAGE=${IMAGE:-splunk/splunk:latest}
export SPLUNK_PASSWORD=${SPLUNK_PASSWORD:-Entraprint-test-1}
export SPLUNK_HEC_TOKEN=${SPLUNK_HEC_TOKEN:-00000000-0000-0000-0000-000000000001}
WORK=${WORK:-$(mktemp -d)}

if ! docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  # the index, sourcetype and limits the searches need, installed by the image at start-up
  mkdir -p "$WORK"
  tar -C splunk/docker -czf "$WORK/entraprint_test.tgz" entraprint_test
  docker run -d --name "$NAME" -p 8000:8000 -p 8088:8088 -p 8089:8089 \
    -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com -e SPLUNK_START_ARGS=--accept-license \
    -e SPLUNK_PASSWORD -e SPLUNK_HEC_TOKEN -e SPLUNK_APPS_URL=/tmp/entraprint_test.tgz \
    -v "$WORK/entraprint_test.tgz:/tmp/entraprint_test.tgz:ro" "$IMAGE" >/dev/null
fi
echo "waiting for Splunk to start (a few minutes on first run)..."
for _ in $(seq 1 90); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ] && break
  sleep 10
done
[ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ] || { docker logs --tail 30 "$NAME"; exit 1; }

python3 -m entraprint.cli synth --out "$WORK/demo"
python3 splunk/docker/load.py "$WORK/demo/baseline.jsonl" "$WORK/demo/live.jsonl"
sleep 20   # let the indexer make the events searchable
python3 splunk/docker/replay.py --spl splunk/spl --out "$WORK/results" || status=$?
echo "results: $WORK/results/RESULTS.md"
[ -n "${KEEP:-}" ] || docker rm -f "$NAME" >/dev/null
exit "${status:-0}"
