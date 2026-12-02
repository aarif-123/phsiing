# Offline model training

The training package accepts user-supplied labeled datasets and writes checkpoints and metrics to `training/artifacts/`. It does not create sample labels or automatically replace models used by the running API.

## Setup

Use an isolated environment for the optional training dependencies:

```powershell
python -m pip install -r requirements-training.txt
```

The text notebook downloads its pretrained Hugging Face model unless a local checkpoint is configured. Training artifacts can contain sensitive or proprietary data; keep them out of source control and use only approved datasets.

## Workflows

- URL classifier: `python -m training.train_url --data data/training_urls.csv`
- Text classifier: `python -m training.train_distilbert --data data/training_text.csv`
- Graph classifier: `python -m training.train_graphsage --nodes data/graph_nodes.csv --edges data/graph_edges.csv`

Each workflow writes `metrics.json` and its model checkpoint under its `training/artifacts/<model>` output directory. Review the untouched test metrics before promoting any checkpoint. URL/text splits are grouped to keep domains or campaigns together; add a timestamp column and pass `timestamp_column` to use a chronological grouped holdout. GraphSAGE requires an explicit node split and is currently transductive.

## Dataset formats

### URL

CSV columns: `url`, `label`, and preferably `domain_group`. Labels may be `benign`/`phishing` or `0`/`1`. `domain_group` should be the registrable domain (eTLD+1); if omitted, the trainer groups by hostname.

### Email or page text

CSV columns: `text`, `label`, and `group_id`. Group by campaign, message family, or registrable domain. Remove or protect sensitive personal information before training.

### Graph

`nodes.csv` requires `node_id`, `label`, `split`, and numeric `feat_0` through `feat_15`. Labeled domain nodes need a binary label and `train`, `validation`, or `test` split. Unlabeled infrastructure nodes must have blank label and split values. Each labeled split must contain both classes.

`edges.csv` requires `source` and `target`; optional `weight` values must be positive. Every endpoint must exist in `nodes.csv`. Split graph data by time/components when possible and ensure node features do not leak the target or future reputation.

## Notebooks

Open the individual workflows in `notebooks/`: `url_lightgbm_training.ipynb`, `text_distilbert_training.ipynb`, and `graphsage_training.ipynb`.

The trained GraphSAGE checkpoint is not yet compatible with the runtime's NumPy implementation. DistilBERT ONNX inference also needs to be wired into the scanner before its predictions affect verdicts.
