"""Anomaly detectors (SRS 10.3) behind one interface.

Unsupervised detectors (IF, OCSVM, AE) are fitted on benign training rows only;
supervised detectors (RF, XGBoost) use labelled training rows. All scalers are
fitted on training data only (SRS 11.2). ``score`` returns "higher = more
anomalous". Thresholds are calibrated on the validation split only:

* unsupervised: the (1 - target_fpr) quantile of benign validation scores
  (no attack labels are used, as in a deployment without labelled attacks);
* supervised:   the threshold maximising F1 on the validation split.
"""

from __future__ import annotations

import io
import pickle
import time
from dataclasses import dataclass, field

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import precision_recall_curve
from sklearn.preprocessing import RobustScaler, StandardScaler
from sklearn.svm import OneClassSVM

from ..crypto import sha256_hex

MODEL_NAMES = ["IsolationForest", "OneClassSVM", "Autoencoder", "RandomForest", "XGBoost"]
UNSUPERVISED = {"IsolationForest", "OneClassSVM", "Autoencoder"}


def _log1p_signed(X: np.ndarray) -> np.ndarray:
    # traffic statistics span many orders of magnitude; a signed log compresses them
    return np.sign(X) * np.log1p(np.abs(X))


@dataclass
class Detector:
    name: str
    seed: int = 0
    target_fpr: float = 0.01
    params: dict = field(default_factory=dict)
    threshold: float = 0.0
    fit_seconds: float = 0.0
    features: list[str] = field(default_factory=list)

    # ------------------------------------------------------------ fitting
    def fit(self, X: np.ndarray, y: np.ndarray, Xv: np.ndarray, yv: np.ndarray, features: list[str] | None = None,
            y_multi: np.ndarray | None = None) -> "Detector":
        self.features = list(features or [])
        t0 = time.perf_counter()
        X = _log1p_signed(np.nan_to_num(X.astype(np.float32)))
        Xv = _log1p_signed(np.nan_to_num(Xv.astype(np.float32)))
        rng = np.random.default_rng(self.seed)
        if self.name in UNSUPERVISED:
            Xb = X[y == 0]
            self.scaler = (StandardScaler() if self.name != "IsolationForest" else RobustScaler()).fit(Xb)
            Xb = self.scaler.transform(Xb)
            if self.name == "IsolationForest":
                self.model = IsolationForest(n_estimators=self.params.get("n_estimators", 200),
                                             max_samples=self.params.get("max_samples", 256),
                                             random_state=self.seed, n_jobs=-1).fit(Xb)
            elif self.name == "OneClassSVM":
                cap = self.params.get("max_train", 10000)
                if len(Xb) > cap:
                    Xb = Xb[rng.choice(len(Xb), cap, replace=False)]
                self.model = OneClassSVM(kernel="rbf", gamma=self.params.get("gamma", "scale"),
                                         nu=self.params.get("nu", 0.01), cache_size=2000).fit(Xb)
            else:
                self.model = _fit_autoencoder(Xb, self.scaler.transform(Xv[yv == 0]), self.seed, self.params)
            sv = self._raw_score(self.scaler.transform(Xv[yv == 0]))
            self.threshold = float(np.quantile(sv, 1 - self.target_fpr, method="higher"))
        else:
            self.scaler = None
            if self.name == "RandomForest":
                self.model = RandomForestClassifier(n_estimators=self.params.get("n_estimators", 200),
                                                    max_depth=self.params.get("max_depth", None),
                                                    min_samples_leaf=self.params.get("min_samples_leaf", 1),
                                                    class_weight="balanced_subsample", n_jobs=-1,
                                                    random_state=self.seed).fit(X, y)
            elif self.name == "XGBoost":
                import xgboost as xgb
                pos = max(1, int(y.sum()))
                neg = max(1, int((y == 0).sum()))
                self.model = xgb.XGBClassifier(n_estimators=self.params.get("n_estimators", 300),
                                               max_depth=self.params.get("max_depth", 8),
                                               learning_rate=self.params.get("learning_rate", 0.1),
                                               subsample=0.8, colsample_bytree=0.8, tree_method="hist",
                                               scale_pos_weight=neg / pos, random_state=self.seed, n_jobs=-1,
                                               eval_metric="aucpr").fit(X, y)
            else:
                raise ValueError(self.name)
            sv = self._raw_score(Xv)
            p, r, t = precision_recall_curve(yv, sv)
            f1 = 2 * p * r / np.maximum(p + r, 1e-12)
            self.threshold = float(t[np.argmax(f1[:-1])]) if len(t) else 0.5
        self.fit_seconds = time.perf_counter() - t0
        return self

    # ------------------------------------------------------------ scoring
    def _raw_score(self, Xs: np.ndarray) -> np.ndarray:
        if self.name == "IsolationForest":
            return -self.model.score_samples(Xs)
        if self.name == "OneClassSVM":
            return -self.model.decision_function(Xs)
        if self.name == "Autoencoder":
            return _ae_error(self.model, Xs).mean(axis=1)
        return self.model.predict_proba(Xs)[:, 1]

    def _prep(self, X: np.ndarray) -> np.ndarray:
        X = _log1p_signed(np.nan_to_num(np.asarray(X, dtype=np.float32)))
        return self.scaler.transform(X) if self.scaler is not None else X

    def score(self, X: np.ndarray) -> np.ndarray:
        return self._raw_score(self._prep(X))

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.score(X) > self.threshold).astype(np.int8)

    # ------------------------------------------------------- explanation
    def explain(self, x: np.ndarray, top_k: int = 5) -> list[tuple[str, float]]:
        """Per-feature contributions for one sample (NFR-08)."""
        xs = self._prep(np.asarray(x).reshape(1, -1))
        if self.name == "XGBoost":
            import xgboost as xgb
            c = self.model.get_booster().predict(xgb.DMatrix(xs), pred_contribs=True)[0][:-1]
        elif self.name == "Autoencoder":
            c = _ae_error(self.model, xs)[0]
        elif self.name == "RandomForest":
            c = self.model.feature_importances_ * np.abs(xs[0])
        else:  # IF / OCSVM: deviation from the benign centre in robust units
            c = np.abs(xs[0])
        order = np.argsort(-np.abs(c))[:top_k]
        names = self.features or [f"f{i}" for i in range(len(c))]
        return [(names[i], float(c[i])) for i in order]

    # -------------------------------------------------------- governance
    def to_bytes(self) -> bytes:
        buf = io.BytesIO()
        pickle.dump(self, buf, protocol=pickle.HIGHEST_PROTOCOL)
        return buf.getvalue()

    @property
    def model_hash(self) -> str:
        return sha256_hex(self.to_bytes())

    def size_bytes(self) -> int:
        return len(self.to_bytes())


# ------------------------------------------------------------- autoencoder
def _fit_autoencoder(Xb: np.ndarray, Xv: np.ndarray, seed: int, params: dict):
    """Symmetric MLP autoencoder d -> 0.75d -> 0.5d -> 0.25d -> 0.5d -> 0.75d -> d
    (ReLU, Adam, early stopping on a held-out 10 % of the benign training rows),
    trained to reconstruct its own input. Implemented with scikit-learn so the
    deployment needs no deep-learning runtime."""
    from sklearn.neural_network import MLPRegressor

    d = Xb.shape[1]
    h1, h2, z = max(8, int(d * 0.75)), max(6, int(d * 0.5)), max(4, int(d * 0.25))
    net = MLPRegressor(hidden_layer_sizes=(h1, h2, z, h2, h1), activation="relu", solver="adam",
                       learning_rate_init=params.get("lr", 1e-3), alpha=params.get("alpha", 1e-5),
                       batch_size=params.get("batch_size", 256), max_iter=params.get("epochs", 60),
                       early_stopping=True, validation_fraction=0.1, n_iter_no_change=params.get("patience", 6),
                       tol=1e-5, random_state=seed, shuffle=True)
    net.fit(Xb, Xb)
    return net


def _ae_error(net, Xs: np.ndarray) -> np.ndarray:
    Xs = np.asarray(Xs, dtype=np.float64)
    out = [(net.predict(Xs[i:i + 65536]) - Xs[i:i + 65536]) ** 2 for i in range(0, len(Xs), 65536)]
    return np.concatenate(out) if out else np.zeros((0, Xs.shape[1]))
