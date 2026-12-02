from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple

import numpy as np


LABEL_MAP = {
    "0": 0,
    "benign": 0,
    "legitimate": 0,
    "safe": 0,
    "1": 1,
    "phish": 1,
    "phishing": 1,
    "malicious": 1,
}


def binary_labels(values: Sequence[Any]) -> np.ndarray:
    labels = []
    for value in values:
        normalized = str(value).strip().lower()
        if normalized not in LABEL_MAP:
            raise ValueError(
                f"Unsupported label {value!r}; use benign/phishing or 0/1."
            )
        labels.append(LABEL_MAP[normalized])
    return np.asarray(labels, dtype=np.int64)


def grouped_train_validation_test_split(
    labels: np.ndarray,
    groups: Sequence[Any],
    seed: int = 42,
    test_size: float = 0.2,
    validation_size: float = 0.1,
    timestamps: Optional[Sequence[Any]] = None,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Splits by group and requires both classes in all three partitions."""
    labels = np.asarray(labels)
    groups = np.asarray(groups, dtype=str)
    if len(labels) != len(groups):
        raise ValueError("Labels and groups must have the same number of rows.")
    if len(np.unique(labels)) != 2:
        raise ValueError("Training data must contain both benign and phishing labels.")
    if not 0 < test_size < 1 or not 0 < validation_size < 1 - test_size:
        raise ValueError("Validation/test sizes must be positive and sum to less than 1.")

    if timestamps is not None:
        timestamps = np.asarray(timestamps, dtype="datetime64[ns]")
        if len(timestamps) != len(labels) or np.isnat(timestamps).any():
            raise ValueError("Timestamps must be valid and match the number of rows.")
        group_last_seen = {}
        for group, timestamp in zip(groups, timestamps):
            group_last_seen[group] = max(timestamp, group_last_seen.get(group, timestamp))
        ordered_groups = sorted(group_last_seen, key=group_last_seen.get)
        test_group_count = max(1, int(np.ceil(len(ordered_groups) * test_size)))
        validation_group_count = max(
            1, int(np.ceil(len(ordered_groups) * validation_size))
        )
        if test_group_count + validation_group_count >= len(ordered_groups):
            raise ValueError("Not enough distinct groups for time-separated splits.")
        test_groups = set(ordered_groups[-test_group_count:])
        validation_groups = set(
            ordered_groups[-test_group_count - validation_group_count:-test_group_count]
        )
        train_groups = set(ordered_groups[:-test_group_count - validation_group_count])
        indices = {
            "train": np.flatnonzero(np.isin(groups, list(train_groups))),
            "validation": np.flatnonzero(np.isin(groups, list(validation_groups))),
            "test": np.flatnonzero(np.isin(groups, list(test_groups))),
        }
        if all(len(np.unique(labels[part])) == 2 for part in indices.values()):
            return indices["train"], indices["validation"], indices["test"]
        raise ValueError(
            "Time-separated groups must leave both classes in train, validation, and test. "
            "Add more dated groups or omit timestamps to use a grouped random split."
        )

    from sklearn.model_selection import GroupShuffleSplit

    split = GroupShuffleSplit(n_splits=200, test_size=test_size, random_state=seed)
    dummy_features = np.zeros((len(labels), 1))
    for train_validation, test in split.split(dummy_features, labels, groups):
        if len(np.unique(labels[test])) != 2:
            continue

        validation_fraction = validation_size / (1.0 - test_size)
        inner_split = GroupShuffleSplit(
            n_splits=30,
            test_size=validation_fraction,
            random_state=seed + 1,
        )
        inner_groups = groups[train_validation]
        for train_relative, validation_relative in inner_split.split(
            dummy_features[train_validation],
            labels[train_validation],
            inner_groups,
        ):
            train = train_validation[train_relative]
            validation = train_validation[validation_relative]
            if (
                len(np.unique(labels[train])) == 2
                and len(np.unique(labels[validation])) == 2
            ):
                return train, validation, test

    raise ValueError(
        "Could not create train/validation/test splits with both classes while keeping "
        "groups separate. Add more distinct domains or campaign groups."
    )


def classification_metrics(
    labels: np.ndarray,
    probabilities: np.ndarray,
    threshold: float = 0.5,
) -> Dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        average_precision_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    predictions = (probabilities >= threshold).astype(np.int64)
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "pr_auc": float(average_precision_score(labels, probabilities)),
        "roc_auc": float(roc_auc_score(labels, probabilities)),
        "confusion_matrix_labels_0_1": confusion_matrix(
            labels, predictions, labels=[0, 1]
        ).tolist(),
    }


def write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
