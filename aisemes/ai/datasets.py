"""Loaders and leakage-aware splits for the public datasets (SRS section 11).

Datasets (all public; see data/README.md for provenance and checksums):

* N-BaIoT (UCI #442, CC BY 4.0): 115 damped-window traffic statistics from 9
  commercial IoT devices, benign plus Mirai/BASHLITE(Gafgyt) attacks.
* CICIoT2023 (UNB CIC): 39 flow features, 33 attacks + benign, 105 devices.
* TON_IoT (UNSW Canberra): Train_Test network (Zeek) table and Linux host
  process / memory telemetry tables.

Split policy (SRS 10.5 / 11.2):
* time-aware: each capture file (device x class) is cut in time order into
  60 % train / 20 % validation / 20 % test; rows are sampled only within a
  segment, so no test window precedes its training data in the same capture;
* TON_IoT Train_Test tables carry no timestamps, so exact duplicates are
  removed first (on the modelled features) and a stratified random split is
  used; feature-identical rows with conflicting labels are dropped;
* identifiers (IP addresses, PIDs, process names, ephemeral ports, free-text
  fields) are excluded to prevent shortcut learning.
"""

from __future__ import annotations

import glob
import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

DATA_ROOT = Path(os.environ.get("AISEMES_DATA", Path(__file__).resolve().parents[2] / "data" / "raw"))


@dataclass
class Split:
    X: pd.DataFrame
    y: np.ndarray          # 0 benign / 1 attack
    cls: np.ndarray        # class name (str)
    group: np.ndarray      # device / capture group


@dataclass
class DatasetSplits:
    name: str
    train: Split
    val: Split
    test: Split
    features: list[str]
    notes: dict = field(default_factory=dict)

    def version(self) -> str:
        h = hashlib.sha256()
        for s in (self.train, self.val, self.test):
            h.update(pd.util.hash_pandas_object(s.X, index=False).values.tobytes())
            h.update(s.y.tobytes())
        return f"{self.name}:{h.hexdigest()[:16]}"


def _clean(X: pd.DataFrame) -> pd.DataFrame:
    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)
    return X.astype(np.float32)


def _temporal_segments(n: int, frac=(0.6, 0.2, 0.2)) -> tuple[slice, slice, slice]:
    a = int(n * frac[0])
    b = int(n * (frac[0] + frac[1]))
    return slice(0, a), slice(a, b), slice(b, n)


def _sample(idx: np.ndarray, cap: int | None, rng: np.random.Generator) -> np.ndarray:
    if cap is None or len(idx) <= cap:
        return idx
    return np.sort(rng.choice(idx, size=cap, replace=False))


def _concat(parts: list[tuple[pd.DataFrame, int, str, str]]) -> Split:
    X = pd.concat([p[0] for p in parts], ignore_index=True)
    y = np.concatenate([np.full(len(p[0]), p[1], dtype=np.int8) for p in parts])
    c = np.concatenate([np.full(len(p[0]), p[2], dtype=object) for p in parts])
    g = np.concatenate([np.full(len(p[0]), p[3], dtype=object) for p in parts])
    return Split(X, y, c, g)


# ---------------------------------------------------------------- N-BaIoT
NBAIOT_DEVICES = [
    "Danmini_Doorbell", "Ecobee_Thermostat", "Ennio_Doorbell", "Philips_B120N10_Baby_Monitor",
    "Provision_PT_737E_Security_Camera", "Provision_PT_838_Security_Camera", "Samsung_SNH_1011_N_Webcam",
    "SimpleHome_XCS7_1002_WHT_Security_Camera", "SimpleHome_XCS7_1003_WHT_Security_Camera",
]


def nbaiot_files(root: Path | None = None) -> list[tuple[str, str, Path]]:
    root = Path(root or DATA_ROOT / "nbaiot")
    out = []
    for dev in NBAIOT_DEVICES:
        out.append((dev, "benign", root / dev / "benign_traffic.csv"))
        for f in sorted(glob.glob(str(root / dev / "*_attacks" / "*.csv"))):
            fam = Path(f).parent.name.split("_")[0]
            out.append((dev, f"{fam}_{Path(f).stem}", Path(f)))
    return out


def load_nbaiot(caps=(4000, 1500, 1500), benign_caps=(20000, 5000, 5000), seed: int = 0,
                devices: list[str] | None = None, root: Path | None = None) -> DatasetSplits:
    rng = np.random.default_rng(seed)
    parts: dict[str, list] = {"train": [], "val": [], "test": []}
    feats = None
    for dev, cls, path in nbaiot_files(root):
        if devices and dev not in devices:
            continue
        df = _clean(pd.read_csv(path))
        feats = feats or list(df.columns)
        segs = _temporal_segments(len(df))
        cc = benign_caps if cls == "benign" else caps
        for name, seg, cap in zip(("train", "val", "test"), segs, cc):
            idx = _sample(np.arange(seg.start, seg.stop), cap, rng)
            parts[name].append((df.iloc[idx].reset_index(drop=True), int(cls != "benign"), cls, dev))
    return DatasetSplits("N-BaIoT", _concat(parts["train"]), _concat(parts["val"]), _concat(parts["test"]),
                         feats, {"split": "time-aware 60/20/20 per capture file", "caps": caps,
                                 "benign_caps": benign_caps})


def nbaiot_stream(device: str, cls: str, root: Path | None = None, segment: str = "test") -> pd.DataFrame:
    """Time-ordered rows of one capture-file segment (used to replay telemetry)."""
    for dev, c, path in nbaiot_files(root):
        if dev == device and c == cls:
            df = _clean(pd.read_csv(path))
            s = dict(zip(("train", "val", "test"), _temporal_segments(len(df))))[segment]
            return df.iloc[s].reset_index(drop=True)
    raise KeyError((device, cls))


# -------------------------------------------------------------- CICIoT2023
def ciciot_files(root: Path | None = None) -> list[tuple[str, Path]]:
    root = Path(root or DATA_ROOT / "ciciot2023")
    out = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        for f in sorted(d.glob("*.csv")):
            out.append((d.name, f))
    return out


def load_ciciot2023(caps=(6000, 1500, 1500), benign_caps=(60000, 15000, 15000), seed: int = 0,
                    root: Path | None = None) -> DatasetSplits:
    rng = np.random.default_rng(seed)
    parts: dict[str, list] = {"train": [], "val": [], "test": []}
    feats = None
    for cls, path in ciciot_files(root):
        df = _clean(pd.read_csv(path))
        df = df.fillna(0.0)
        feats = feats or list(df.columns)
        segs = _temporal_segments(len(df))
        benign = cls.startswith("Benign")
        cc = benign_caps if benign else caps
        for name, seg, cap in zip(("train", "val", "test"), segs, cc):
            idx = _sample(np.arange(seg.start, seg.stop), cap, rng)
            parts[name].append((df.iloc[idx].reset_index(drop=True), int(not benign),
                                "Benign" if benign else cls, path.name))
    return DatasetSplits("CICIoT2023", _concat(parts["train"]), _concat(parts["val"]), _concat(parts["test"]),
                         feats, {"split": "time-aware 60/20/20 per class capture", "caps": caps,
                                 "benign_caps": benign_caps})


# ------------------------------------------------------------------ TON_IoT
TON_NET_DROP = ["src_ip", "dst_ip", "src_port", "dns_query", "ssl_subject", "ssl_issuer", "http_uri",
                "http_user_agent", "weird_name", "weird_addl", "label", "type"]
TON_NET_CAT = ["proto", "service", "conn_state", "dns_AA", "dns_RD", "dns_RA", "dns_rejected", "ssl_version",
               "ssl_cipher", "ssl_resumed", "ssl_established", "http_method", "http_version",
               "http_orig_mime_types", "http_resp_mime_types", "weird_notice"]


def _dedup_split(df: pd.DataFrame, feats: list[str], label_col: str, seed: int, name: str,
                 benign_label="normal", frac=(0.6, 0.2, 0.2)) -> tuple[Split, Split, Split, dict]:
    n0 = len(df)
    # drop feature-identical rows whose labels disagree, then exact duplicates
    g = df.groupby(feats, dropna=False)[label_col].nunique()
    conflicted = g[g > 1].index
    if len(conflicted):
        key = pd.MultiIndex.from_frame(df[feats])
        df = df[~key.isin(conflicted)]
    n1 = len(df)
    df = df.drop_duplicates(subset=feats + [label_col]).reset_index(drop=True)
    rng = np.random.default_rng(seed)
    splits = {"train": [], "val": [], "test": []}
    for cls, sub in df.groupby(label_col):
        idx = rng.permutation(len(sub))
        a, b = int(len(idx) * frac[0]), int(len(idx) * (frac[0] + frac[1]))
        for nm, sl in zip(("train", "val", "test"), (idx[:a], idx[a:b], idx[b:])):
            part = sub.iloc[sl]
            splits[nm].append((part[feats].reset_index(drop=True), int(cls != benign_label), str(cls), name))
    notes = {"rows_raw": n0, "rows_after_conflict_drop": n1, "rows_unique": len(df),
             "split": "dedup + stratified random 60/20/20 (no timestamps in Train_Test release)"}
    return _concat(splits["train"]), _concat(splits["val"]), _concat(splits["test"]), notes


def load_toniot_network(seed: int = 0, root: Path | None = None) -> DatasetSplits:
    root = Path(root or DATA_ROOT / "toniot_b" / "Train_Test_datasets" / "Train_Test_Network_dataset")
    df = pd.read_csv(root / "train_test_network.csv", encoding="utf-8-sig", low_memory=False)
    y = df["type"].astype(str)
    X = df.drop(columns=[c for c in TON_NET_DROP if c in df.columns])
    for c in TON_NET_CAT:
        X[c] = X[c].astype(str)
    num = [c for c in X.columns if c not in TON_NET_CAT]
    X[num] = X[num].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    X["type"] = y
    feats = [c for c in X.columns if c != "type"]
    tr, va, te, notes = _dedup_split(X, feats, "type", seed, "ton_network")
    # one-hot categorical with categories seen in TRAIN only
    cats = {c: sorted(tr.X[c].unique().tolist()) for c in TON_NET_CAT}

    def enc(s: Split) -> Split:
        Xn = s.X[num].astype(np.float32)
        oh = []
        for c in TON_NET_CAT:
            col = s.X[c].where(s.X[c].isin(cats[c]))  # categories unseen in TRAIN -> all-zero one-hot
            cat = pd.Categorical(col, categories=cats[c])
            oh.append(pd.get_dummies(cat, prefix=c, dtype=np.float32))
        return Split(pd.concat([Xn.reset_index(drop=True)] + oh, axis=1), s.y, s.cls, s.group)

    tr, va, te = enc(tr), enc(va), enc(te)
    return DatasetSplits("TON_IoT-Network", tr, va, te, list(tr.X.columns), notes)


def load_toniot_linux(table: str = "process", seed: int = 0, root: Path | None = None) -> DatasetSplits:
    root = Path(root or DATA_ROOT / "toniot_a")
    files = {"process": "Train_Test_Linux_process.csv", "memory": "Train_test_linux_memory.csv",
             "disk": "Train_test_linux_disk.csv"}
    df = pd.read_csv(root / files[table], encoding="utf-8-sig", low_memory=False)
    drop = {"PID", "CMD", "label", "attack", "type"}
    cat = [c for c in ("POLI", "State", "Status") if c in df.columns]
    feats_num = [c for c in df.columns if c not in drop and c not in cat]
    X = df[feats_num].apply(pd.to_numeric, errors="coerce").fillna(0.0).astype(np.float32)
    for c in cat:
        X[c] = df[c].astype(str)
    X["type"] = df["type"].astype(str)
    feats = [c for c in X.columns if c != "type"]
    tr, va, te, notes = _dedup_split(X, feats, "type", seed, f"ton_linux_{table}")
    cats = {c: sorted(tr.X[c].unique().tolist()) for c in cat}

    def enc(s: Split) -> Split:
        Xn = s.X[feats_num].astype(np.float32).reset_index(drop=True)
        oh = [pd.get_dummies(pd.Categorical(s.X[c].where(s.X[c].isin(cats[c])), categories=cats[c]), prefix=c,
                             dtype=np.float32) for c in cat]
        return Split(pd.concat([Xn] + oh, axis=1), s.y, s.cls, s.group)

    tr, va, te = enc(tr), enc(va), enc(te)
    return DatasetSplits(f"TON_IoT-Linux-{table}", tr, va, te, list(tr.X.columns), notes)


LOADERS = {
    "nbaiot": load_nbaiot,
    "ciciot2023": load_ciciot2023,
    "toniot_network": load_toniot_network,
    "toniot_process": lambda seed=0: load_toniot_linux("process", seed),
    "toniot_memory": lambda seed=0: load_toniot_linux("memory", seed),
}
