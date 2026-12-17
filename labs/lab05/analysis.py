"""Clean the measurements and calculate descriptive statistics."""

import math
import re
from datetime import date

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

from labs.lab05.parsing import RAW_COLUMNS

GROUPS = {"group-1", "group-2", "group-3", "group-4"}
MISSING_Y = {"", "—"}


def parse_date(value: str) -> date | None:
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def clean_data(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    raw = raw.reindex(columns=RAW_COLUMNS).copy().reset_index(drop=True)
    text = raw[["record_id", "observed_at", "group", "x", "y"]].fillna("")
    text = text.astype(str).apply(lambda column: column.str.strip())
    dates = text["observed_at"].map(parse_date)
    x = pd.to_numeric(text["x"].str.replace(",", ".", regex=False), errors="coerce")
    y = pd.to_numeric(text["y"].str.replace(",", ".", regex=False), errors="coerce")
    missing_y = text["y"].isin(MISSING_Y)

    reasons = pd.Series("", index=raw.index, dtype="object")
    checks = [
        (text["record_id"].eq(""), "missing record_id"),
        (dates.isna(), "invalid observed_at"),
        (~text["group"].isin(GROUPS), "invalid group"),
        (~np.isfinite(x) | x.lt(0), "invalid x"),
        (~missing_y & (~np.isfinite(y) | y.lt(0)), "invalid y"),
    ]
    for invalid, reason in checks:
        reasons.loc[invalid & reasons.eq("")] = reason

    valid = reasons.eq("")
    rejected = raw.loc[~valid].copy()
    rejected["reason"] = reasons.loc[~valid]
    clean = raw.loc[valid].copy()
    clean["record_id"] = text.loc[valid, "record_id"]
    clean["group"] = text.loc[valid, "group"]
    clean["observed_at"] = dates.loc[valid]
    clean["x"] = x.loc[valid].astype(float)
    clean["y"] = y.loc[valid].astype(float)

    before = len(clean)
    clean = clean.drop_duplicates("record_id", keep="first").reset_index(drop=True)
    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": before - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if quality["raw_count"] != (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    ):
        raise ValueError("record count mismatch")

    return clean, rejected.reset_index(drop=True), quality


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    result = (
        clean.assign(above=clean["y"].ge(threshold))
        .groupby("group", sort=True)
        .agg(
            rows=("y", "size"),
            known_y=("y", "count"),
            mean_y=("y", "mean"),
            median_y=("y", "median"),
            above_count=("above", "sum"),
        )
        .reset_index()
    )
    result["missing_y"] = result["rows"] - result["known_y"]
    return result[
        ["group", "rows", "known_y", "missing_y", "mean_y", "median_y", "above_count"]
    ]


def numpy_summary(clean: pd.DataFrame) -> dict:
    values = clean["y"].dropna().to_numpy(dtype=float)
    if len(values) == 0:
        return {"mean_y": None, "std_y": None}
    if not np.isfinite(values).all():
        raise ValueError("NumPy input contains non-finite values")
    with np.errstate(over="ignore", invalid="ignore"):
        mean = float(np.mean(values))
        std = float(np.std(values, ddof=0))
    if not (math.isfinite(mean) and math.isfinite(std)):
        raise ValueError("non-finite NumPy result")
    return {"mean_y": mean, "std_y": std}


def correlation(clean: pd.DataFrame) -> dict:
    pairs = clean[["x", "y"]].dropna()
    count = len(pairs)
    if count < 3:
        return {"pairs": count, "r": None, "status": "insufficient_data"}
    x = pairs["x"].to_numpy(dtype=float)
    y = pairs["y"].to_numpy(dtype=float)
    if np.all(x == x[0]) or np.all(y == y[0]):
        return {"pairs": count, "r": None, "status": "constant_input"}
    r = float(pearsonr(x, y).statistic)
    if not math.isfinite(r):
        raise ValueError("non-finite Pearson correlation")
    return {"pairs": count, "r": r, "status": "ok"}


def analyze(
    raw: pd.DataFrame, variant: int, threshold: float
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict]:
    clean, rejected, quality = clean_data(raw)
    if clean.empty:
        raise ValueError("no valid records after cleaning")

    numeric = numpy_summary(clean)
    grouped = group_summary(clean, threshold)
    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numeric,
        "correlation": {
            "overall": correlation(clean),
            "by_group": {
                str(name): correlation(rows)
                for name, rows in clean.groupby("group", sort=True)
            },
        },
    }
    return clean, rejected, grouped, summary
