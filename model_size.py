
import os
from pathlib import Path

ROOT = Path.cwd()

# Model directory and file search
SEARCH_TARGETS = {
    "DistilBERT": [
        "distilbert_phishing_output",
        "backend/models/distilbert",
        "backend/models"
    ],
    "LightGBM": [
        "backend/models/lgbm_fastgate.txt",
        "backend/models"
    ]
}

MODEL_EXTENSIONS = {
    ".safetensors", ".bin", ".pt", ".pth",
    ".onnx", ".txt", ".model"
}

def get_size(path):
    if path.is_file():
        return path.stat().st_size

    if path.is_dir():
        return sum(
            f.stat().st_size
            for f in path.rglob("*")
            if f.is_file()
        )

    return 0

def format_size(size):
    return f"{size / (1024 ** 2):.2f} MB"

print("\n" + "=" * 55)
print("       PHISHING DETECTION - MODEL SIZE REPORT")
print("=" * 55)

for model, targets in SEARCH_TARGETS.items():
    print(f"\n[{model}]")

    found = False
    checked = set()

    for target in targets:
        path = ROOT / target

        if not path.exists():
            continue

        if path.is_dir():
            files = [
                f for f in path.rglob("*")
                if f.is_file()
                and f.suffix.lower() in MODEL_EXTENSIONS
            ]
        else:
            files = [path]

        for file in files:
            if file in checked:
                continue

            checked.add(file)
            size = file.stat().st_size

            print(f"  {file.relative_to(ROOT)}")
            print(f"  Size: {format_size(size)}")
            found = True

    if not found:
        print("  No matching model files found.")

print("\n" + "=" * 55)
print("Report completed.")
print("=" * 55)
