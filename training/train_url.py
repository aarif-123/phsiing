from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence
from urllib.parse import urlparse

import lightgbm as lgb
import numpy as np
import pandas as pd

from backend.app.fast_gate.url_features import FEATURE_NAMES, extract_url_features
from training.common import (
    binary_labels,
    classification_metrics,
    grouped_train_validation_test_split,
    write_json,
)


def normalize_url(value: object) -> str:
    url = str(value).strip()
    if not url.lower().startswith(("http://", "https://")):
        url = f"https://{url}"
    return url


def _domain_group(url: str) -> str:
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError(f"Could not extract a hostname from URL {url!r}.")
    return host


def train_url_model(
    data_path: str,
    output_dir: str = "training/artifacts/url",
    url_column: str = "url",
    label_column: str = "label",
    group_column: str = "domain_group",
    timestamp_column: Optional[str] = None,
    threshold: float = 0.5,
    seed: int = 42,
) -> dict:
    frame = pd.read_csv(data_path)
    for column in (url_column, label_column):
        if column not in frame.columns:
            raise ValueError(f"CSV must include a {column!r} column.")

    frame = frame.dropna(subset=[url_column, label_column]).copy()
    frame[url_column] = frame[url_column].map(normalize_url)
    normalized_urls = frame[url_column].str.lower()
    if normalized_urls.duplicated().any():
        conflicting = frame.assign(_url=normalized_urls).groupby("_url")[label_column].nunique()
        if (conflicting > 1).any():
            raise ValueError("The same normalized URL has conflicting labels.")
        frame = frame.loc[~normalized_urls.duplicated()].copy()

    labels = binary_labels(frame[label_column].tolist())
    if group_column in frame.columns:
        groups = frame[group_column].fillna("").astype(str).to_numpy()
        empty_groups = groups == ""
        groups[empty_groups] = [
            _domain_group(url) for url in frame.loc[empty_groups, url_column]
        ]
    else:
        groups = np.asarray([_domain_group(url) for url in frame[url_column]])

    timestamps = None
    if timestamp_column:
        if timestamp_column not in frame.columns:
            raise ValueError(f"CSV must include timestamp column {timestamp_column!r}.")
        parsed_timestamps = pd.to_datetime(frame[timestamp_column], errors="coerce", utc=True)
        if parsed_timestamps.isna().any():
            raise ValueError(f"Timestamp column {timestamp_column!r} contains invalid values.")
        timestamps = parsed_timestamps.to_numpy(dtype="datetime64[ns]")

    features = np.vstack(
        [extract_url_features(url)[1][0] for url in frame[url_column]]
    ).astype(np.float32)
    train_idx, validation_idx, test_idx = grouped_train_validation_test_split(
        labels, groups, seed=seed, timestamps=timestamps
    )

    positive = int(labels[train_idx].sum())
    negative = int(len(train_idx) - positive)
    model = lgb.train(
        {
            "objective": "binary",
            "metric": "binary_logloss",
            "learning_rate": 0.05,
            "num_leaves": 31,
            "verbosity": -1,
            "seed": seed,
            "scale_pos_weight": negative / max(positive, 1),
        },
        lgb.Dataset(features[train_idx], label=labels[train_idx], feature_name=FEATURE_NAMES),
        num_boost_round=500,
        valid_sets=[
            lgb.Dataset(
                features[validation_idx],
                label=labels[validation_idx],
                feature_name=FEATURE_NAMES,
            )
        ],
        callbacks=[lgb.early_stopping(40, verbose=False)],
    )

    probabilities = model.predict(features[test_idx])
    metrics = classification_metrics(labels[test_idx], probabilities, threshold)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    model_path = output / "lgbm_fastgate.txt"
    model.save_model(str(model_path), num_iteration=model.best_iteration or -1)
    report = {
        "model": "LightGBM URL classifier",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "rows_after_deduplication": int(len(frame)),
        "feature_names": FEATURE_NAMES,
        "train_rows": int(len(train_idx)),
        "validation_rows": int(len(validation_idx)),
        "test_rows": int(len(test_idx)),
        "best_iteration": int(model.best_iteration or model.current_iteration()),
        "test_metrics": metrics,
        "model_path": str(model_path),
    }
    write_json(output / "metrics.json", report)
    return report


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Train the URL LightGBM classifier.")
    parser.add_argument("--data", required=True, help="CSV with url,label[,domain_group].")
    parser.add_argument("--output-dir", default="training/artifacts/url")
    parser.add_argument("--timestamp-column")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    print(
        train_url_model(
            args.data,
            args.output_dir,
            timestamp_column=args.timestamp_column,
            threshold=args.threshold,
            seed=args.seed,
        )
    )


if __name__ == "__main__":
    main()
