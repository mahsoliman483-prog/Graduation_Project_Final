"""
Feature normalization helpers.

Loads scaler_Normalization.pkl and applies it to the 60-feature vectors
produced by src.features.features.FeatureBuilder.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Iterable, List, Tuple

import joblib
import numpy as np

from .features import FEATURE_COLUMNS, FeatureBuilder, N_FEATURES
from src.flow_builder.flow import Flow


SCALER_PATH = Path(__file__).with_name("scaler_Normalization.pkl")


@lru_cache(maxsize=1) # load scaler once and reuse it 
def load_scaler(path: str | Path = SCALER_PATH):
    """
    Load the fitted scaler once and reuse it.

    The scaler must expose transform() and be trained on the same 60 features
    returned by FeatureBuilder.build_features().
    """
    scaler_path = Path(path)
    if not scaler_path.exists():
        raise FileNotFoundError(f"Scaler file not found: {scaler_path}")

    scaler = joblib.load(scaler_path)
    if not hasattr(scaler, "transform"):
        raise TypeError(f"Loaded scaler has no transform() method: {type(scaler)!r}")

    expected = getattr(scaler, "n_features_in_", N_FEATURES)
    if expected != N_FEATURES:
        raise ValueError(
            f"Scaler expects {expected} features, but FeatureBuilder returns {N_FEATURES}."
        )

    return scaler


def _as_2d_features(features: np.ndarray | Iterable[float]) -> Tuple[np.ndarray, bool]:
    arr = np.asarray(features, dtype=np.float64)
    was_1d = arr.ndim == 1

    if was_1d:
        arr = arr.reshape(1, -1)

    if arr.ndim != 2:
        raise ValueError(f"Expected 1D or 2D feature array, got shape {arr.shape}.")

    if arr.shape[1] != N_FEATURES:
        raise ValueError(f"Expected {N_FEATURES} features, got {arr.shape[1]}.")

    np.nan_to_num(arr, copy=False, nan=0.0, posinf=0.0, neginf=0.0)
    return arr, was_1d


def normalize_features(
    features: np.ndarray | Iterable[float],
    scaler_path: str | Path = SCALER_PATH,
) -> np.ndarray:
    """
    Normalize a single feature vector shape (60,) or a batch shape (n, 60).

    Returns the same dimensionality as the input:
    - input (60,)   -> output (60,)
    - input (n, 60) -> output (n, 60)
    """
    arr, was_1d = _as_2d_features(features)
    scaler = load_scaler(scaler_path)

    transform_input = arr
    if getattr(scaler, "feature_names_in_", None) is not None:
        try:
            import pandas as pd

            transform_input = pd.DataFrame(arr, columns=FEATURE_COLUMNS)
        except ImportError:
            pass

    normalized = scaler.transform(transform_input).astype(np.float32, copy=False)
    np.nan_to_num(normalized, copy=False, nan=0.0, posinf=0.0, neginf=0.0)

    return normalized[0] if was_1d else normalized


def normalize_flow(flow: Flow, scaler_path: str | Path = SCALER_PATH) -> np.ndarray:
    """Extract and normalize features for one Flow."""
    features = FeatureBuilder.build_features(flow)
    return normalize_features(features, scaler_path=scaler_path)


def normalize_flows(
    flows: List[Flow],
    scaler_path: str | Path = SCALER_PATH,
) -> np.ndarray:
    """Extract and normalize features for a list of Flow objects."""
    if not flows:
        return np.empty((0, N_FEATURES), dtype=np.float32)

    features = np.stack([FeatureBuilder.build_features(flow) for flow in flows], axis=0)
    return normalize_features(features, scaler_path=scaler_path)
