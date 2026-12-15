"""Formal-model regression (SRS 13): TLC and ProVerif via Docker; skipped without Docker."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "formal"
pytestmark = [pytest.mark.slow,
              pytest.mark.skipif(shutil.which("docker") is None, reason="docker not available")]

EXPECT_TLC = {
    "Attestation_ok": "PASS", "Attestation_mut_noNonceCheck": "INV2_Freshness",
    "Attestation_mut_aiOverride": "INV3_Baseline", "Attestation_mut_noRevocation": "INV1_Authentication",
    "Consensus_N4_ok": "PASS", "Consensus_N7_ok": "PASS", "Consensus_N4_live": "PASS",
    "Consensus_N4_mut_noSlotLock": "INV6_NoConflict", "Consensus_N4_mut_majorityQuorum": "INV6_NoConflict",
    "Consensus_N4_mut_tooManyFaults": "INV6_NoConflict",
}


@pytest.mark.parametrize("cfg,expected", list(EXPECT_TLC.items()))
def test_tlc(cfg, expected):
    mod = "QuorumConsensus" if cfg.startswith("Consensus") else "AttestationProtocol"
    out = subprocess.run([str(ROOT / "tools" / "run_tlc.sh"), mod, cfg], capture_output=True, text=True,
                         timeout=900).stdout
    if expected == "PASS":
        assert "No error has been found" in out, out[-2000:]
    else:
        assert f"Invariant {expected} is violated" in out, out[-2000:]


def test_proverif_queries_and_mutants():
    out = subprocess.run([str(ROOT / "proverif" / "run.sh")], capture_output=True, text=True, timeout=900).stdout
    blocks = dict(re.findall(r"== (\w+)\n(.*?)(?=\n== |\Z)", out, re.S))
    res = {k: re.findall(r"is (true|false)\.$", v, re.M) for k, v in blocks.items()}
    # Q1 auth, Q2 injective agreement, Q3 challenge authenticity, Q4 reachability (false = reachable)
    assert res["BASE"] == ["true", "true", "true", "false"]
    assert res["NONONCE"][:2] == ["false", "false"]
    assert res["NOCTX"][:2] == ["false", "false"]
    assert res["NOVSIG"][2] == "false"
