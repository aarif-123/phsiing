import os
import certifi
os.environ['SSL_CERT_FILE'] = certifi.where()
os.environ['REQUESTS_CA_BUNDLE'] = certifi.where()
os.environ['HF_HUB_DISABLE_TELEMETRY'] = '1'
os.environ['TRUSTSTORE_DISABLE'] = '1'
# Fix encoding issue on Windows
os.environ['PYTHONIOENCODING'] = 'utf-8'

import ssl
ssl._create_default_https_context = lambda: ssl.create_default_context(cafile=certifi.where())

from pathlib import Path
import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer
from onnxruntime.quantization import QuantType, quantize_dynamic

# Disable torch.onnx verbose logging to avoid encoding issues
import logging
logging.getLogger("torch.onnx").setLevel(logging.ERROR)

MODEL_PATH = Path(r"C:\Users\Mohmmed Aarif\Downloads\distillbet\version2Cline\distilbert_phishing_output\final_model")
OUTPUT_DIR = Path(r"C:\Users\Mohmmed Aarif\Downloads\agentiSirProject\backend\models")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

print(f"Loading model from {MODEL_PATH}")
tokenizer = AutoTokenizer.from_pretrained(MODEL_PATH)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_PATH)
model.eval()

class LogitsOnly(torch.nn.Module):
    def __init__(self, wrapped_model):
        super().__init__()
        self.wrapped_model = wrapped_model
    def forward(self, input_ids, attention_mask):
        return self.wrapped_model(input_ids=input_ids, attention_mask=attention_mask).logits

wrapper = LogitsOnly(model)
sample = tokenizer("example phishing message", return_tensors="pt", truncation=True, padding="max_length", max_length=16)

float_path = OUTPUT_DIR / "distilbert.onnx"
quantized_path = OUTPUT_DIR / "distilbert_urgency_int8.onnx"

print("Exporting to ONNX...")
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

print("Quantizing to INT8...")
quantize_dynamic(str(float_path), str(quantized_path), weight_type=QuantType.QInt8)
float_path.unlink()

print(f"Done! Quantized model saved to: {quantized_path}")
print(f"Size: {quantized_path.stat().st_size / 1024 / 1024:.1f} MB")