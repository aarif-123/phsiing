#!/usr/bin/env python3
"""
Model Conversion Script
Converts trained models to the format expected by the Fast-Gate gatekeeper:
- LightGBM: joblib -> text format (lgbm_fastgate.txt)
- DistilBERT: PyTorch safetensors -> ONNX INT8 (distilbert_urgency_int8.onnx)
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np

# Fix encoding issues on Windows
os.environ['PYTHONIOENCODING'] = 'utf-8'

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.app.fast_gate.url_features import FEATURE_NAMES

# Configure logging with UTF-8 encoding
logging.basicConfig(
    level=logging.INFO, 
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)


def convert_lightgbm(joblib_path: Path, output_path: Path) -> None:
    """Convert LightGBM joblib model to text format."""
    logger.info(f"Loading LightGBM model from {joblib_path}")
    
    # Load the joblib model
    model = joblib.load(joblib_path)
    
    # Check if it's already a Booster or needs conversion
    if isinstance(model, lgb.Booster):
        booster = model
    elif hasattr(model, 'booster_'):
        booster = model.booster_
    else:
        # Try to use as Booster directly
        booster = model
    
    # Save in text format
    logger.info(f"Saving LightGBM model to {output_path}")
    booster.save_model(str(output_path))
    logger.info("LightGBM conversion complete!")


def convert_distilbert(
    checkpoint_dir: Path,
    output_path: Path,
    max_length: int = 256,
    quantize: bool = True
) -> None:
    """Convert DistilBERT PyTorch model to ONNX format."""
    try:
        import torch
        import logging as torch_logging
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        from onnxruntime.quantization import QuantType, quantize_dynamic
    except ImportError as e:
        logger.error(f"Missing dependencies for DistilBERT conversion: {e}")
        logger.error("Install with: pip install torch transformers onnx onnxruntime")
        raise
    
    # Suppress PyTorch ONNX verbose logging that causes Unicode issues
    torch_logging.getLogger('torch.onnx').setLevel(torch_logging.ERROR)
    
    logger.info(f"Loading DistilBERT model from {checkpoint_dir}")
    
    # Load tokenizer and model
    tokenizer = AutoTokenizer.from_pretrained(str(checkpoint_dir))
    model = AutoModelForSequenceClassification.from_pretrained(str(checkpoint_dir))
    
    # Ensure model is in eval mode
    model.eval()
    for param in model.parameters():
        param.requires_grad = False
    
    # Create wrapper for ONNX export (logits only)
    class LogitsOnly(torch.nn.Module):
        def __init__(self, wrapped_model):
            super().__init__()
            self.wrapped_model = wrapped_model
        
        def forward(self, input_ids, attention_mask):
            return self.wrapped_model(
                input_ids=input_ids,
                attention_mask=attention_mask,
            ).logits
    
    wrapper = LogitsOnly(model)
    wrapper.eval()
    
    # Create sample input
    sample_text = "example phishing message for onnx export"
    sample_length = min(max_length, 16)
    sample = tokenizer(
        sample_text,
        return_tensors="pt",
        truncation=True,
        padding="max_length",
        max_length=sample_length,
    )
    
    # Export to ONNX
    float_path = output_path.with_suffix('.float.onnx')
    logger.info(f"Exporting to ONNX: {float_path}")
    
    # Use opset_version 18 to avoid version conversion warnings
    # Suppress stderr during export to avoid Unicode issues
    import io
    import sys
    old_stderr = sys.stderr
    sys.stderr = io.StringIO()
    
    try:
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
            opset_version=18,
            do_constant_folding=True,
        )
    finally:
        sys.stderr = old_stderr
    
    # Quantize to INT8 if requested
    if quantize:
        logger.info(f"Quantizing to INT8: {output_path}")
        quantize_dynamic(str(float_path), str(output_path), weight_type=QuantType.QInt8)
        float_path.unlink()  # Remove float model
    else:
        float_path.rename(output_path)
    
    logger.info("DistilBERT conversion complete!")


def main():
    parser = argparse.ArgumentParser(description="Convert trained models for Fast-Gate integration")
    parser.add_argument(
        "--lightgbm-joblib",
        type=Path,
        required=True,
        help="Path to LightGBM joblib model"
    )
    parser.add_argument(
        "--distilbert-checkpoint",
        type=Path,
        required=True,
        help="Path to DistilBERT checkpoint directory"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("backend/app/models"),
        help="Output directory for converted models"
    )
    parser.add_argument(
        "--max-length",
        type=int,
        default=256,
        help="Max sequence length for DistilBERT"
    )
    parser.add_argument(
        "--no-quantize",
        action="store_true",
        help="Skip INT8 quantization for DistilBERT"
    )
    
    args = parser.parse_args()
    
    # Create output directory
    args.output_dir.mkdir(parents=True, exist_ok=True)
    
    lgbm_output = args.output_dir / "lgbm_fastgate.txt"
    distilbert_output = args.output_dir / "distilbert_urgency_int8.onnx"
    
    # Convert LightGBM
    logger.info("=" * 60)
    logger.info("Converting LightGBM model...")
    logger.info("=" * 60)
    convert_lightgbm(args.lightgbm_joblib, lgbm_output)
    
    # Convert DistilBERT
    logger.info("=" * 60)
    logger.info("Converting DistilBERT model...")
    logger.info("=" * 60)
    convert_distilbert(
        args.distilbert_checkpoint,
        distilbert_output,
        max_length=args.max_length,
        quantize=not args.no_quantize
    )
    
    logger.info("=" * 60)
    logger.info("All conversions complete!")
    logger.info(f"LightGBM: {lgbm_output}")
    logger.info(f"DistilBERT ONNX: {distilbert_output}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()