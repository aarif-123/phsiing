import os
os.environ['HF_HUB_DISABLE_TELEMETRY'] = '1'
os.environ['TRUSTSTORE_DISABLE'] = '1'

from transformers import AutoTokenizer

try:
    tokenizer = AutoTokenizer.from_pretrained('distilbert-base-uncased')
    print("Tokenizer loaded successfully!")
    print(f"Vocab size: {tokenizer.vocab_size}")
except Exception as e:
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()