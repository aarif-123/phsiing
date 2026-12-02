from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

import numpy as np
import pandas as pd

from training.common import (
    binary_labels,
    classification_metrics,
    grouped_train_validation_test_split,
    write_json,
)


def train_text_model(
    data_path: str,
    output_dir: str = "training/artifacts/text",
    model_name: str = "distilbert-base-uncased",
    text_column: str = "text",
    label_column: str = "label",
    group_column: str = "group_id",
    timestamp_column: Optional[str] = None,
    epochs: int = 3,
    batch_size: int = 16,
    max_length: int = 256,
    learning_rate: float = 2e-5,
    seed: int = 42,
    export_onnx: bool = True,
) -> dict:
    try:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
    except ImportError as exc:
        raise RuntimeError(
            "Text-model training dependencies are missing. Install requirements-training.txt."
        ) from exc

    frame = pd.read_csv(data_path)
    for column in (text_column, label_column, group_column):
        if column not in frame.columns:
            raise ValueError(f"CSV must include a {column!r} column.")
    frame = frame.dropna(subset=[text_column, label_column, group_column]).copy()
    frame[text_column] = frame[text_column].astype(str)
    groups = frame[group_column].astype(str).to_numpy()
    if np.any(groups == ""):
        raise ValueError("group_id values must be non-empty (use campaign/domain grouping).")
    labels = binary_labels(frame[label_column].tolist())
    timestamps = None
    if timestamp_column:
        if timestamp_column not in frame.columns:
            raise ValueError(f"CSV must include timestamp column {timestamp_column!r}.")
        parsed_timestamps = pd.to_datetime(frame[timestamp_column], errors="coerce", utc=True)
        if parsed_timestamps.isna().any():
            raise ValueError(f"Timestamp column {timestamp_column!r} contains invalid values.")
        timestamps = parsed_timestamps.to_numpy(dtype="datetime64[ns]")
    train_idx, validation_idx, test_idx = grouped_train_validation_test_split(
        labels, groups, seed=seed, timestamps=timestamps
    )

    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_name,
        num_labels=2,
        id2label={0: "BENIGN", 1: "PHISHING"},
        label2id={"BENIGN": 0, "PHISHING": 1},
    ).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate)

    class_counts = np.bincount(labels[train_idx], minlength=2)
    class_weights = len(train_idx) / (2.0 * np.maximum(class_counts, 1))
    criterion = torch.nn.CrossEntropyLoss(
        weight=torch.tensor(class_weights, dtype=torch.float32, device=device)
    )
    texts = frame[text_column].tolist()

    def run_batch(indices: np.ndarray, training: bool):
        model.train(training)
        total_loss = 0.0
        all_probabilities = []
        all_labels = []
        order = indices.copy()
        if training:
            np.random.default_rng(seed + epoch).shuffle(order)

        for offset in range(0, len(order), batch_size):
            batch_indices = order[offset:offset + batch_size]
            encoded = tokenizer(
                [texts[index] for index in batch_indices],
                truncation=True,
                max_length=max_length,
                padding=True,
                return_tensors="pt",
            )
            encoded = {key: value.to(device) for key, value in encoded.items()}
            batch_labels = torch.tensor(
                labels[batch_indices], dtype=torch.long, device=device
            )
            with torch.set_grad_enabled(training):
                logits = model(**encoded).logits
                loss = criterion(logits, batch_labels)
                if training:
                    optimizer.zero_grad(set_to_none=True)
                    loss.backward()
                    torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                    optimizer.step()

            total_loss += float(loss.detach().cpu()) * len(batch_indices)
            all_probabilities.extend(
                torch.softmax(logits.detach(), dim=1)[:, 1].cpu().numpy().tolist()
            )
            all_labels.extend(batch_labels.detach().cpu().numpy().tolist())

        return total_loss / len(order), np.asarray(all_labels), np.asarray(all_probabilities)

    best_validation_loss = float("inf")
    best_state = None
    best_epoch = 0
    stale_epochs = 0
    patience = 2
    epoch = 0
    for epoch in range(epochs):
        run_batch(train_idx, training=True)
        validation_loss, _, _ = run_batch(validation_idx, training=False)
        if validation_loss < best_validation_loss:
            best_validation_loss = validation_loss
            best_state = {
                name: tensor.detach().cpu().clone()
                for name, tensor in model.state_dict().items()
            }
            best_epoch = epoch + 1
            stale_epochs = 0
        else:
            stale_epochs += 1
            if stale_epochs >= patience:
                break

    if best_state is None:
        raise RuntimeError("Training did not produce a valid model checkpoint.")
    model.load_state_dict(best_state)
    model.to(device)
    _, test_labels, test_probabilities = run_batch(test_idx, training=False)

    output = Path(output_dir)
    model_dir = output / "distilbert"
    model_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(model_dir)
    tokenizer.save_pretrained(model_dir)

    onnx_path = None
    if export_onnx:
        onnx_path = _export_quantized_onnx(model, tokenizer, output, max_length, torch)

    report = {
        "model": model_name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "device": str(device),
        "rows": int(len(frame)),
        "train_rows": int(len(train_idx)),
        "validation_rows": int(len(validation_idx)),
        "test_rows": int(len(test_idx)),
        "best_epoch": best_epoch,
        "best_validation_loss": best_validation_loss,
        "test_metrics": classification_metrics(test_labels, test_probabilities),
        "model_dir": str(model_dir),
        "quantized_onnx_path": str(onnx_path) if onnx_path else None,
    }
    write_json(output / "metrics.json", report)
    return report


def _export_quantized_onnx(model, tokenizer, output: Path, max_length: int, torch) -> Path:
    try:
        from onnxruntime.quantization import QuantType, quantize_dynamic
    except ImportError as exc:
        raise RuntimeError(
            "ONNX export requires onnx and onnxruntime; install requirements-training.txt."
        ) from exc

    class LogitsOnly(torch.nn.Module):
        def __init__(self, wrapped_model):
            super().__init__()
            self.wrapped_model = wrapped_model

        def forward(self, input_ids, attention_mask):
            return self.wrapped_model(
                input_ids=input_ids,
                attention_mask=attention_mask,
            ).logits

    model.cpu().eval()
    wrapper = LogitsOnly(model)
    sample_length = min(max_length, 16)
    sample = tokenizer(
        "example phishing message",
        return_tensors="pt",
        truncation=True,
        padding="max_length",
        max_length=sample_length,
    )
    float_path = output / "distilbert.onnx"
    quantized_path = output / "distilbert_int8.onnx"
    torch.onnx.export(
        wrapper,
        (sample["input_ids"], sample["attention_mask"]),
        str(float_path),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch", 1: "sequence"},
            "attention_mask": {0: "batch", 1: "sequence"},
            "logits": {0: "batch"},
        },
        opset_version=17,
    )
    quantize_dynamic(str(float_path), str(quantized_path), weight_type=QuantType.QInt8)
    float_path.unlink()
    return quantized_path


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Fine-tune a DistilBERT text classifier.")
    parser.add_argument("--data", required=True, help="CSV with text,label,group_id.")
    parser.add_argument("--output-dir", default="training/artifacts/text")
    parser.add_argument("--model-name", default="distilbert-base-uncased")
    parser.add_argument("--timestamp-column")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--no-onnx", action="store_true")
    args = parser.parse_args(argv)
    result = train_text_model(
        args.data,
        output_dir=args.output_dir,
        model_name=args.model_name,
        timestamp_column=args.timestamp_column,
        epochs=args.epochs,
        batch_size=args.batch_size,
        max_length=args.max_length,
        export_onnx=not args.no_onnx,
    )
    print(result)


if __name__ == "__main__":
    main()
