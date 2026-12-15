#!/usr/bin/env bash
# Verify the protocol and each weakened variant; logs in ../results/proverif_<v>.log
set -u; cd "$(dirname "$0")"; mkdir -p ../results build
for v in BASE NONONCE NOCTX NOVSIG; do
  python3 pp.py aisemes.pv "$v" > "build/aisemes_$v.pv"
  docker run --rm -v "$PWD/build":/w -w /w aisemes-proverif:2.05 "aisemes_$v.pv" > "../results/proverif_$v.log" 2>&1
  echo "== $v"; grep -E "^RESULT|Error" "../results/proverif_$v.log"
done
