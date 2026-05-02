#!/usr/bin/env python3
"""
anomaly.py  --  RopeDoped stream anomaly detection.

Implements CUSUM (Page's test) and a lightweight Isolation Forest
for detecting abnormal gadget-hit rates in network streams.

Arch Linux / Kali Linux only.
deps: numpy, scikit-learn
      pip install numpy scikit-learn
"""

from __future__ import annotations

import math
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

if sys.platform != "linux":
    raise SystemExit("anomaly.py: Arch Linux / Kali Linux only.")

import numpy as np

# ----------------------------------------------------------------- CUSUM ----


class CusumDetector:
    """
    Page's CUSUM test for detecting a shift in a stream of observations.

    Parameters
    ----------
    k   : allowance parameter (half the minimum shift to detect, in std units)
    h   : decision threshold (number of std deviations above baseline)

    Online Welford mean/variance is used so we do not need a pre-computed baseline.
    """

    def __init__(self, k: float = 1.0, h: float = 5.0) -> None:
        self.k = k
        self.h = h
        self._s_pos = 0.0
        self._s_neg = 0.0
        self._mean  = 0.0
        self._M2    = 0.0
        self._n     = 0

    @property
    def std(self) -> float:
        if self._n < 2:
            return 1.0
        return math.sqrt(self._M2 / (self._n - 1))

    def update(self, x: float) -> bool:
        """Feed a new observation. Returns True if anomaly is signalled."""
        self._n += 1
        delta      = x - self._mean
        self._mean += delta / self._n
        delta2     = x - self._mean
        self._M2  += delta * delta2

        std = self.std
        z   = (x - self._mean) / std

        self._s_pos = max(self._s_pos + z - self.k, 0.0)
        self._s_neg = max(self._s_neg - z - self.k, 0.0)

        if self._s_pos > self.h or self._s_neg > self.h:
            self._s_pos = 0.0
            self._s_neg = 0.0
            return True

        return False

    def reset(self) -> None:
        self._s_pos = 0.0
        self._s_neg = 0.0


# -------------------------------------------------------- sliding window ----


class SlidingWindowRate:
    """
    Tracks events per second over a sliding window.
    Useful to convert per-packet gadget hit counts into a rate signal for CUSUM.
    """

    def __init__(self, window_sec: float = 5.0) -> None:
        self.window = window_sec
        self._events: deque[float] = deque()

    def record(self, count: int = 1) -> None:
        now = time.monotonic()
        for _ in range(count):
            self._events.append(now)

    def rate(self) -> float:
        now = time.monotonic()
        cutoff = now - self.window
        while self._events and self._events[0] < cutoff:
            self._events.popleft()
        return len(self._events) / self.window


# --------------------------------------- lightweight isolation forest -------


class StreamIsolationForest:
    """
    Minimal online Isolation Forest using a fixed reservoir of feature vectors.

    Feature vector per stream observation:
      [hit_rate, hit_density, entropy, cluster_ratio, chain_score]

    We maintain a reservoir of N samples and retrain the forest periodically.
    This is intentionally lightweight -- for production use, integrate
    sklearn.ensemble.IsolationForest with more data.
    """

    def __init__(
        self,
        reservoir_size: int = 1000,
        n_estimators:   int = 64,
        contamination:  float = 0.05,
        retrain_every:  int = 200,
    ) -> None:
        from sklearn.ensemble import IsolationForest

        self._IsolationForest = IsolationForest
        self._reservoir: list[list[float]] = []
        self._reservoir_size = reservoir_size
        self._n_estimators   = n_estimators
        self._contamination  = contamination
        self._retrain_every  = retrain_every
        self._forest: Optional[object] = None
        self._n_seen = 0

    def feed(self, features: list[float]) -> float:
        """
        Feed a feature vector. Returns anomaly score in [0, 1].
        Higher means more anomalous.
        Returns 0.5 (uncertain) until enough data is available.
        """
        self._n_seen += 1

        # reservoir sampling
        if len(self._reservoir) < self._reservoir_size:
            self._reservoir.append(features)
        else:
            idx = int(np.random.randint(0, self._n_seen))
            if idx < self._reservoir_size:
                self._reservoir[idx] = features

        # periodic retrain
        if self._n_seen % self._retrain_every == 0 and len(self._reservoir) >= 50:
            self._retrain()

        if self._forest is None or len(self._reservoir) < 50:
            return 0.5

        X = np.array([features])
        # sklearn IF returns -1 (anomaly) or 1 (normal); score_samples returns negative
        raw = self._forest.score_samples(X)[0]  # type: ignore[union-attr]
        # normalize to [0, 1]: score_samples is in (-inf, 0], more negative = more anomalous
        score = 1.0 / (1.0 + math.exp(5.0 * raw))
        return float(np.clip(score, 0.0, 1.0))

    def _retrain(self) -> None:
        X = np.array(self._reservoir)
        self._forest = self._IsolationForest(
            n_estimators=self._n_estimators,
            contamination=self._contamination,
            random_state=42,
            n_jobs=1,
        ).fit(X)


# ---------------------------------------------- combined detector -----------


@dataclass
class AnomalyResult:
    cusum_alert:  bool
    forest_score: float
    combined:     float
    features:     list[float]

    @property
    def is_alert(self) -> bool:
        return self.combined >= 0.75


class CombinedAnomalyDetector:
    """
    Combines CUSUM (per-stream hit rate) and Isolation Forest (feature-based)
    into a single combined anomaly score.
    """

    def __init__(self) -> None:
        self._cusum   = CusumDetector(k=1.0, h=5.0)
        self._forest  = StreamIsolationForest()
        self._window  = SlidingWindowRate(window_sec=5.0)

    def observe(
        self,
        hit_count:    int,
        buf_size:     int,
        entropy:      float,
        cluster_ratio: float,
        chain_score:  float,
    ) -> AnomalyResult:
        self._window.record(hit_count)
        rate = self._window.rate()

        cusum_alert = self._cusum.update(rate)

        density = hit_count / max(buf_size / 1024.0, 0.001)
        features = [rate, density, entropy, cluster_ratio, chain_score]

        forest_score = self._forest.feed(features)

        # combine: CUSUM is a binary trigger, forest is continuous
        cusum_component = 0.9 if cusum_alert else 0.0
        combined = 0.5 * cusum_component + 0.5 * forest_score

        return AnomalyResult(
            cusum_alert=cusum_alert,
            forest_score=forest_score,
            combined=float(np.clip(combined, 0.0, 1.0)),
            features=features,
        )
