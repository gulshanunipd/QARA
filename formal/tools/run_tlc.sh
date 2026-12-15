#!/usr/bin/env bash
# Run TLC on one config: run_tlc.sh <Module> <cfg-basename>
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
jar="$here/tools/tla2tools.jar"
if [ ! -f "$jar" ]; then  # TLA+ tools v1.7.4 (MIT licence), fetched on first use and checksum-verified
  curl -fsSL -o "$jar" https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
  echo "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88  $jar" | shasum -a 256 -c - >/dev/null \
    || { rm -f "$jar"; echo "tla2tools.jar checksum mismatch" >&2; exit 1; }
fi
docker run --rm -v "$here":/w -w /w/tla eclipse-temurin:21-jre \
  java -XX:+UseParallelGC -cp /w/tools/tla2tools.jar tlc2.TLC -workers auto -deadlock \
  -config "$2.cfg" -metadir "/tmp/tlc-$2" "$1.tla"
