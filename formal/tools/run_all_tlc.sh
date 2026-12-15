#!/usr/bin/env bash
# Model-check every configuration; logs in formal/results/tlc_<cfg>.log
here="$(cd "$(dirname "$0")/.." && pwd)"; mkdir -p "$here/results"; cd "$here/tla"
for cfg in *.cfg; do
  b="${cfg%.cfg}"; mod=AttestationProtocol; [[ $b == Consensus* ]] && mod=QuorumConsensus
  start=$(date +%s); "$here/tools/run_tlc.sh" "$mod" "$b" > "$here/results/tlc_$b.log" 2>&1; rc=$?
  verdict=$(grep -q "No error has been found" "$here/results/tlc_$b.log" && echo PASS || (grep -qE "is violated|Temporal properties were violated" "$here/results/tlc_$b.log" && echo VIOLATION || echo ERROR))
  states=$(grep -oE "[0-9,]+ distinct states found" "$here/results/tlc_$b.log" | tail -1)
  echo "$b rc=$rc $verdict ($states) $(( $(date +%s)-start ))s"
done
