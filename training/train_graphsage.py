from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

import numpy as np
import pandas as pd

from training.common import binary_labels, classification_metrics, write_json


FEATURE_COLUMNS = [f"feat_{index}" for index in range(16)]
SPLITS = ("train", "validation", "test")


def train_graphsage_model(
    nodes_path: str,
    edges_path: str,
    output_dir: str = "training/artifacts/graph",
    epochs: int = 200,
    hidden_dim: int = 32,
    learning_rate: float = 0.005,
    patience: int = 20,
    seed: int = 42,
) -> dict:
    try:
        import torch
        import torch.nn.functional as functional
    except ImportError as exc:
        raise RuntimeError(
            "GraphSAGE training requires PyTorch. Install requirements-training.txt."
        ) from exc

    nodes = pd.read_csv(nodes_path)
    edges = pd.read_csv(edges_path)
    required_node_columns = {"node_id", "label", "split", *FEATURE_COLUMNS}
    missing_node_columns = required_node_columns.difference(nodes.columns)
    if missing_node_columns:
        raise ValueError(f"Nodes CSV is missing columns: {sorted(missing_node_columns)}")
    if not {"source", "target"}.issubset(edges.columns):
        raise ValueError("Edges CSV must include 'source' and 'target' columns.")
    if nodes["node_id"].duplicated().any():
        raise ValueError("Nodes CSV must contain one row per unique node_id.")

    node_ids = nodes["node_id"].astype(str).tolist()
    node_index = {node_id: index for index, node_id in enumerate(node_ids)}
    split_names = nodes["split"].fillna("").astype(str).str.strip().str.lower().to_numpy()
    raw_labels = nodes["label"].tolist()
    labels = np.full(len(nodes), -1, dtype=np.int64)
    labeled_indices = [i for i, value in enumerate(raw_labels) if pd.notna(value) and str(value).strip()]
    if labeled_indices:
        labels[labeled_indices] = binary_labels([raw_labels[i] for i in labeled_indices])
    if np.any((labels >= 0) & ~np.isin(split_names, SPLITS)):
        raise ValueError("Every labeled node must have split=train, validation, or test.")
    if np.any((labels < 0) & (split_names != "")):
        raise ValueError("Unlabeled infrastructure nodes must have an empty split value.")

    split_indices = {
        split: np.flatnonzero((split_names == split) & (labels >= 0))
        for split in SPLITS
    }
    for split, indices in split_indices.items():
        if len(indices) == 0 or len(np.unique(labels[indices])) != 2:
            raise ValueError(f"The {split} split must include labeled examples from both classes.")

    features = nodes[FEATURE_COLUMNS].apply(pd.to_numeric, errors="raise").to_numpy(
        dtype=np.float32
    )
    if not np.isfinite(features).all():
        raise ValueError("Node features must contain only finite numeric values.")

    if edges.empty:
        raise ValueError("Edges CSV must contain graph relationships.")
    unknown_nodes = (
        set(edges["source"].astype(str))
        | set(edges["target"].astype(str))
    ).difference(node_index)
    if unknown_nodes:
        raise ValueError(f"Edges refer to nodes absent from nodes CSV: {sorted(unknown_nodes)[:5]}")

    source = edges["source"].astype(str).map(node_index).to_numpy(dtype=np.int64)
    target = edges["target"].astype(str).map(node_index).to_numpy(dtype=np.int64)
    if "weight" in edges.columns:
        weights = pd.to_numeric(edges["weight"], errors="raise").to_numpy(dtype=np.float32)
    else:
        weights = np.ones(len(edges), dtype=np.float32)
    if not np.isfinite(weights).all() or np.any(weights <= 0):
        raise ValueError("Edge weights must be positive finite numbers.")

    # Treat the infrastructure graph as undirected, matching the runtime graph.
    edge_index = np.vstack(
        [np.concatenate([source, target]), np.concatenate([target, source])]
    )
    edge_weight = np.concatenate([weights, weights])

    torch.manual_seed(seed)
    np.random.seed(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    x = torch.tensor(features, dtype=torch.float32, device=device)
    y = torch.tensor(labels, dtype=torch.long, device=device)
    edge_index_tensor = torch.tensor(edge_index, dtype=torch.long, device=device)
    edge_weight_tensor = torch.tensor(edge_weight, dtype=torch.float32, device=device)
    masks = {
        split: torch.tensor(indices, dtype=torch.long, device=device)
        for split, indices in split_indices.items()
    }

    class GraphSAGEClassifier(torch.nn.Module):
        def __init__(self, input_dim: int, hidden_size: int):
            super().__init__()
            self.layer1 = torch.nn.Linear(input_dim * 2, hidden_size)
            self.layer2 = torch.nn.Linear(hidden_size * 2, hidden_size)
            self.classifier = torch.nn.Linear(hidden_size, 2)

        @staticmethod
        def aggregate(
            embeddings,
            graph_edges,
            graph_weights,
        ):
            source_nodes, target_nodes = graph_edges
            messages = embeddings[source_nodes] * graph_weights.unsqueeze(1)
            aggregate_sum = torch.zeros_like(embeddings)
            aggregate_weight = torch.zeros(
                (embeddings.shape[0],),
                dtype=embeddings.dtype,
                device=embeddings.device,
            )
            aggregate_sum.index_add_(0, target_nodes, messages)
            aggregate_weight.index_add_(0, target_nodes, graph_weights)
            return aggregate_sum / aggregate_weight.clamp_min(1e-8).unsqueeze(1)

        def forward(self, node_features, graph_edges, graph_weights):
            first_neighbors = self.aggregate(node_features, graph_edges, graph_weights)
            hidden = functional.relu(
                self.layer1(torch.cat([node_features, first_neighbors], dim=1))
            )
            second_neighbors = self.aggregate(hidden, graph_edges, graph_weights)
            hidden = functional.relu(
                self.layer2(torch.cat([hidden, second_neighbors], dim=1))
            )
            return self.classifier(hidden)

    model = GraphSAGEClassifier(features.shape[1], hidden_dim).to(device)
    train_labels = y[masks["train"]]
    counts = torch.bincount(train_labels, minlength=2).float()
    class_weights = len(train_labels) / (2 * counts.clamp_min(1))
    criterion = torch.nn.CrossEntropyLoss(weight=class_weights)
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate)

    best_loss = float("inf")
    best_state = None
    best_epoch = 0
    stale_epochs = 0
    for epoch in range(1, epochs + 1):
        model.train()
        optimizer.zero_grad(set_to_none=True)
        logits = model(x, edge_index_tensor, edge_weight_tensor)
        train_loss = criterion(logits[masks["train"]], y[masks["train"]])
        train_loss.backward()
        optimizer.step()

        model.eval()
        with torch.no_grad():
            validation_logits = model(x, edge_index_tensor, edge_weight_tensor)
            validation_loss = criterion(
                validation_logits[masks["validation"]],
                y[masks["validation"]],
            )
        current_loss = float(validation_loss.cpu())
        if current_loss < best_loss:
            best_loss = current_loss
            best_epoch = epoch
            best_state = {
                name: tensor.detach().cpu().clone()
                for name, tensor in model.state_dict().items()
            }
            stale_epochs = 0
        else:
            stale_epochs += 1
            if stale_epochs >= patience:
                break

    if best_state is None:
        raise RuntimeError("GraphSAGE training did not produce a valid checkpoint.")
    model.load_state_dict(best_state)
    model.eval()
    with torch.no_grad():
        test_logits = model(x, edge_index_tensor, edge_weight_tensor)
        test_probabilities = torch.softmax(test_logits[masks["test"]], dim=1)[:, 1]

    test_indices = split_indices["test"]
    test_metrics = classification_metrics(
        labels[test_indices],
        test_probabilities.cpu().numpy(),
    )
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    model_path = output / "graphsage.pt"
    torch.save(
        {
            "state_dict": best_state,
            "input_dim": len(FEATURE_COLUMNS),
            "hidden_dim": hidden_dim,
            "feature_columns": FEATURE_COLUMNS,
            "node_type": "binary domain classification",
        },
        model_path,
    )
    report = {
        "model": "Two-layer weighted-mean GraphSAGE",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "device": str(device),
        "node_count": int(len(nodes)),
        "edge_count": int(len(edges)),
        "labeled_nodes": int(np.count_nonzero(labels >= 0)),
        "best_epoch": best_epoch,
        "best_validation_loss": best_loss,
        "test_metrics": test_metrics,
        "model_path": str(model_path),
        "evaluation_note": (
            "This is transductive evaluation: graph structure and node features for all "
            "splits are visible during message passing. For prospective claims, build "
            "time-bounded graph snapshots and prevent future-edge leakage."
        ),
    }
    write_json(output / "metrics.json", report)
    return report


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Train a weighted-mean GraphSAGE classifier.")
    parser.add_argument("--nodes", required=True, help="Node features, labels, and splits CSV.")
    parser.add_argument("--edges", required=True, help="Edges CSV with source,target[,weight].")
    parser.add_argument("--output-dir", default="training/artifacts/graph")
    parser.add_argument("--epochs", type=int, default=200)
    parser.add_argument("--hidden-dim", type=int, default=32)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    print(
        train_graphsage_model(
            args.nodes,
            args.edges,
            output_dir=args.output_dir,
            epochs=args.epochs,
            hidden_dim=args.hidden_dim,
            seed=args.seed,
        )
    )


if __name__ == "__main__":
    main()
