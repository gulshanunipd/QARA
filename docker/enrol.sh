#!/bin/sh
# One-shot enrolment of the demo nodes (runs after the verifier is healthy).
set -eu
TOKEN=$(cat /var/aisemes/admin.token)
S=https://verifier:8443
CA=/deploy/certs/ca.crt
for n in $NODES; do
  d=/deploy/nodes/$n
  mkdir -p "$d"
  if [ -f "$d/agent.yaml" ]; then echo "$n already enrolled"; continue; fi
  aisemes keygen --out "$d/node.key" >/dev/null
  aisemes enrol --server $S --ca $CA --token "$TOKEN" --node-id "$n" --root /srv/node --key "$d/node.key" \
      --owner lab --platform alpine-3.21-x86_64 --config "$d/agent.yaml"
  aisemes manifest --server $S --ca $CA --token "$TOKEN" --node-id "$n" --root /srv/node \
      --services /app/services.yaml --version 1
  cat >> "$d/agent.yaml" <<YAML
mqtt:
  host: mosquitto
  port: 8883
  cert: /deploy/certs/$n.crt
  key: /deploy/certs/$n.key
YAML
done
