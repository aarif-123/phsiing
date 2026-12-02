import os
import sys

# Completely disable truststore before importing anything
os.environ['HF_HUB_DISABLE_TELEMETRY'] = '1'
os.environ['TRUSTSTORE_DISABLE'] = '1'
os.environ['SSL_CERT_FILE'] = ''
os.environ['REQUESTS_CA_BUNDLE'] = ''

# Remove truststore from sys.modules if present
for mod in list(sys.modules.keys()):
    if 'truststore' in mod:
        del sys.modules[mod]

# Use certifi for SSL
import certifi
os.environ['SSL_CERT_FILE'] = certifi.where()
os.environ['REQUESTS_CA_BUNDLE'] = certifi.where()

# Patch ssl to use certifi
import ssl
import urllib.request
ssl._create_default_https_context = lambda: ssl.create_default_context(cafile=certifi.where())

# Now import transformers
from transformers import AutoTokenizer

try:
    tokenizer = AutoTokenizer.from_pretrained('distilbert-base-uncased')
    print("Tokenizer loaded successfully!")
    print(f"Vocab size: {tokenizer.vocab_size}")
except Exception as e:
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()