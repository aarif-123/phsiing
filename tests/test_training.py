import json

import numpy as np
import pandas as pd
import pytest

pytest.importorskip("lightgbm")
pytest.importorskip("sklearn")

from training.common import binary_labels, grouped_train_validation_test_split
from training.train_url import train_url_model


def test_grouped_split_keeps_domain_groups_disjoint():
    labels = np.asarray([0] * 30 + [1] * 30)
    groups = np.asarray([f"benign-{i}.example" for i in range(30)] + [
        f"phish-{i}.invalid" for i in range(30)
    ])

    train, validation, test = grouped_train_validation_test_split(labels, groups)

    train_groups = set(groups[train])
    validation_groups = set(groups[validation])
    test_groups = set(groups[test])
    assert train_groups.isdisjoint(validation_groups)
    assert train_groups.isdisjoint(test_groups)
    assert validation_groups.isdisjoint(test_groups)
    for indices in (train, validation, test):
        assert set(labels[indices]) == {0, 1}


def test_temporal_group_split_keeps_latest_groups_in_test():
    labels = np.asarray([index % 2 for index in range(60)])
    groups = np.asarray([f"domain-{index}.example" for index in range(60)])
    timestamps = pd.date_range("2025-01-01", periods=60, freq="D").to_numpy()

    train, validation, test = grouped_train_validation_test_split(
        labels, groups, timestamps=timestamps
    )

    assert timestamps[train].max() < timestamps[validation].min()
    assert timestamps[validation].max() < timestamps[test].min()


def test_url_training_writes_model_and_test_metrics(tmp_path):
    rows = []
    for index in range(30):
        rows.append({
            "url": f"https://research-{index}.example.org/home",
            "label": "benign",
            "domain_group": f"research-{index}.example.org",
        })
        rows.append({
            "url": f"http://aicte-free-kyc-{index}.xyz/verify?account={index}",
            "label": "phishing",
            "domain_group": f"aicte-free-kyc-{index}.xyz",
        })
    data_path = tmp_path / "urls.csv"
    pd.DataFrame(rows).to_csv(data_path, index=False)
    output_dir = tmp_path / "model"

    report = train_url_model(str(data_path), output_dir=str(output_dir))

    assert (output_dir / "lgbm_fastgate.txt").is_file()
    saved_report = json.loads((output_dir / "metrics.json").read_text(encoding="utf-8"))
    assert len(saved_report["feature_names"]) == 26
    assert report["test_rows"] > 0
    assert "pr_auc" in report["test_metrics"]


def test_label_parser_rejects_unknown_labels():
    with pytest.raises(ValueError, match="Unsupported label"):
        binary_labels(["unknown"])
