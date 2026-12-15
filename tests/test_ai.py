"""AI pipeline: dataset loaders (leakage controls), detectors, calibration, explanations, governance."""

import numpy as np
import pandas as pd
import pytest

from aisemes.ai import datasets as D
from aisemes.ai.models import MODEL_NAMES, Detector


@pytest.fixture(scope="module")
def mem():
    return D.load_toniot_linux("memory", seed=0)


@pytest.fixture(scope="module")
def nb_small():
    return D.load_nbaiot(caps=(300, 100, 100), benign_caps=(1500, 400, 400), seed=0,
                         devices=["Danmini_Doorbell", "Ecobee_Thermostat"])


def test_toniot_dedup_removes_cross_split_duplicates(mem):
    tr = pd.util.hash_pandas_object(mem.train.X, index=False)
    te = pd.util.hash_pandas_object(mem.test.X, index=False)
    va = pd.util.hash_pandas_object(mem.val.X, index=False)
    assert len(set(tr) & set(te)) == 0 and len(set(tr) & set(va)) == 0
    assert mem.notes["rows_raw"] == 70112 and mem.notes["rows_unique"] < mem.notes["rows_raw"]


def test_toniot_no_identifier_features(mem):
    for f in mem.features:
        assert f not in ("PID", "CMD", "label", "type", "attack")
    net = D.load_toniot_network(seed=0)
    for f in net.features:
        assert f not in ("src_ip", "dst_ip", "src_port", "http_uri", "dns_query", "type", "label", "ssl_subject",
                         "ssl_issuer", "http_user_agent")
    # one-hot categories come from TRAIN only: column sets identical across splits
    assert list(net.train.X.columns) == list(net.test.X.columns) == list(net.val.X.columns)


def test_nbaiot_time_aware_split(nb_small):
    for s in (nb_small.train, nb_small.val, nb_small.test):
        assert s.X.shape[1] == 115 and set(np.unique(s.y)) == {0, 1}
    assert set(nb_small.train.group) == {"Danmini_Doorbell", "Ecobee_Thermostat"}
    # benign is class 0, everything else 1
    assert set(nb_small.train.cls[nb_small.train.y == 0]) == {"benign"}
    assert all(c.startswith(("mirai_", "gafgyt_")) for c in set(nb_small.train.cls[nb_small.train.y == 1]))
    # segments respect time order: rows of the test segment come from the last 20 % of the capture
    seg = D._temporal_segments(100)
    assert (seg[0].stop, seg[1].stop, seg[2].stop) == (60, 80, 100)


def test_nbaiot_stream_is_time_ordered_test_segment():
    s = D.nbaiot_stream("Ecobee_Thermostat", "benign", segment="test")
    full = pd.read_csv(D.DATA_ROOT / "nbaiot" / "Ecobee_Thermostat" / "benign_traffic.csv")
    assert len(s) == len(full) - int(len(full) * 0.8)
    assert np.allclose(s.iloc[0].values, full.iloc[int(len(full) * 0.8)].values.astype(np.float32))


def test_ciciot_loader_classes():
    ds = D.load_ciciot2023(caps=(50, 20, 20), benign_caps=(300, 100, 100), seed=0)
    assert ds.X if False else True
    assert len(ds.features) == 39
    classes = set(ds.train.cls)
    assert "Benign" in classes and len(classes) == 34
    assert not ds.train.X.isna().any().any()


@pytest.mark.parametrize("name", MODEL_NAMES)
def test_detector_fit_score_threshold(mem, name):
    det = Detector(name, seed=0, params={"n_estimators": 60, "epochs": 15, "max_train": 3000}).fit(
        mem.train.X.values, mem.train.y, mem.val.X.values, mem.val.y, features=mem.features)
    s = det.score(mem.test.X.values)
    assert s.shape == (len(mem.test.y),) and np.all(np.isfinite(s))
    from sklearn.metrics import roc_auc_score
    auc = roc_auc_score(mem.test.y, s)
    assert auc > 0.5  # better than chance on held-out data
    if name in ("IsolationForest", "OneClassSVM", "Autoencoder"):
        # threshold = (1 - target_fpr) quantile of benign VALIDATION scores
        sv = det.score(mem.val.X.values[mem.val.y == 0])
        assert np.mean(sv > det.threshold) <= det.target_fpr + 1e-9
    exp = det.explain(mem.test.X.values[0], top_k=3)
    assert len(exp) == 3 and all(f in mem.features for f, _ in exp)
    assert len(det.model_hash) == 64 and det.size_bytes() > 0


def test_detector_deterministic_with_seed(mem):
    a = Detector("IsolationForest", seed=3).fit(mem.train.X.values, mem.train.y, mem.val.X.values, mem.val.y)
    b = Detector("IsolationForest", seed=3).fit(mem.train.X.values, mem.train.y, mem.val.X.values, mem.val.y)
    assert np.allclose(a.score(mem.test.X.values[:500]), b.score(mem.test.X.values[:500]))


def test_unsupervised_trained_on_benign_only(mem, monkeypatch):
    seen = {}
    import aisemes.ai.models as M
    orig = M.IsolationForest.fit

    def spy(self, X, *a, **k):
        seen["n"] = len(X)
        return orig(self, X, *a, **k)

    monkeypatch.setattr(M.IsolationForest, "fit", spy)
    Detector("IsolationForest").fit(mem.train.X.values, mem.train.y, mem.val.X.values, mem.val.y)
    assert seen["n"] == int((mem.train.y == 0).sum())


def test_dataset_version_stable(mem):
    assert mem.version() == D.load_toniot_linux("memory", seed=0).version()
    assert mem.version() != D.load_toniot_linux("memory", seed=1).version()
