#!/usr/bin/env python3
"""
Standalone DistilBERT to ONNX converter using legacy API.
Run this separately to avoid Unicode encoding issues.
"""

import os
import sys
import io
import argparse
from pathlib import Path

# Set encoding before importing torch
os.environ['PYTHONIOENCODING'] = 'utf-8'

# Redirect stderr early to capture C++ output
old_stderr = sys.stderr
sys.stderr = io.StringIO()

try:
    import torch
    import logging as torch_logging
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    from onnxruntime.quantization import QuantType, quantize_dynamic
except ImportError as e:
    sys.stderr = old_stderr
    print(f"Missing dependencies: {e}")
    print("Install with: pip install torch transformers onnx onnxruntime")
    sys.exit(1)

# Restore stderr after imports
sys.stderr = old_stderr

# Suppress PyTorch ONNX verbose logging
torch_logging.getLogger('torch.onnx').setLevel(torch_logging.ERROR)


def convert_distilbert(
    checkpoint_dir: Path,
    output_path: Path,
    max_length: int = 256,
    quantize: bool = True
) -> None:
    """Convert DistilBERT PyTorch model to ONNX format using legacy API."""
    print(f"Loading DistilBERT model from {checkpoint_dir}")
    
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
    
    # Export to ONNX using legacy API (dynamo=False)
    float_path = output_path.with_suffix('.float.onnx')
    print(f"Exporting to ONNX: {float_path}")
    
    # Redirect stderr during export to avoid Unicode issues
    old_stderr = sys.stderr
    sys.stderr = io.StringIO()
    
    try:
        # Use legacy exporter with dynamo=False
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
            opset_version=14,  # Use older opset for better compatibility
            do_constant_folding=True,
            export_params=True,
            verbose=False,
        )
    finally:
        sys.stderr = old_stderr
    
    # Verify the model was created
    if not float_path.exists():
        raise RuntimeError(f"ONNX export failed - file not created: {float_path}")
    
    print(f"ONNX model exported successfully: {float_path}")
    
    # Quantize to INT8 if requested
    if quantize:
        print(f"Quantizing to INT8: {output_path}")
        quantize_dynamic(str(float_path), str(output_path), weight_type=QuantType.QInt8)
        float_path.unlink()  # Remove float model
        print(f"Quantized model saved: {output_path}")
    else:
        float_path.rename(output_path)
        print(f"Model saved: {output_path}")
    
    print("DistilBERT conversion complete!")


def main():
    parser = argparse.ArgumentParser(description="Convert DistilBERT to ONNX")
    parser.add_argument(
        "--checkpoint-dir",
        type=Path,
        required=True,
        help="Path to DistilBERT checkpoint directory"
    )
    parser.add_argument(
        "--output-path",
        type=Path,
        required=True,
        help="Output path for ONNX model"
    )
    parser.add_argument(
        "--max-length",
        type=int,
        default=256,
        help="Max sequence length"
    )
    parser.add_argument(
        "--no-quantize",
        action="store_true",
        help="Skip INT8 quantization"
    )
    
    args = parser.parse_args()
    
    convert_distilbert(
        args.checkpoint_dir,
        args.output_path,
        max_length=args.max_length,
        quantize=not args.no_quantize
    )


if __name__ == "__main__":
    main()