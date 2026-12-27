"""Return values of an anomaly score in [0,1] by benign validation ECDF.

Higher raw anomaly (more surprising / lower Isolation Forest score) must map to a
higher calibrated value. Using the empirical CDF of held-out benign validation
scores gives a monotonic, model-agnostic mapping: a calibrated score of 0.95 means
"more anomalous than 95% of the benign validation events".
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Sequence


class ECDFCalibrator:
    def __init__(self, calibration_scores: Sequence[float]) -> None:
        self.scores: list[float] = sorted(float(score) for score in calibration_scores)

    def transform(self, raw_score: float) -> float:
        if not self.scores:
            return 0.0
        value = float(raw_score)
        return bisect_right(self.scores, value) / len(self.scores)

    def transform_many(self, raw_scores: Sequence[float]) -> list[float]:
        return [self.transform(score) for score in raw_scores]

    def to_dict(self) -> dict[str, list[float]]:
        return {"scores": list(self.scores)}

    @classmethod
    def from_dict(cls, data: dict[str, list[float]]) -> "ECDFCalibrator":
        return cls(data.get("scores", []))
