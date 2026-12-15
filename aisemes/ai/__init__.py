# XGBoost must be loaded before PyTorch: both wheels bundle their own libomp on
# macOS and initialising torch's copy first makes XGBoost crash in set_label.
import xgboost as _xgboost  # noqa: F401  (import-order side effect, see above)

from .risk import PercentileCalibrator, RiskEngine

__all__ = ["RiskEngine", "PercentileCalibrator"]
