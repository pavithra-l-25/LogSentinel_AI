"""Time helpers that are independent of pandas' datetime resolution (pandas 3 defaults to microseconds)."""
import numpy as np
import pandas as pd


def epoch_seconds(s: pd.Series) -> np.ndarray:
    """Float seconds since the Unix epoch for a datetime Series, whatever its stored unit."""
    return s.dt.as_unit("ms").astype("int64").to_numpy() / 1000.0
