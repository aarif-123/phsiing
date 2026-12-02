from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

import numpy as np
import pandas as pd

# SSL/TLS fix for Windows + Python 3.13 + truststore recursion issue
import certifi
os.environ['SSL_CERT_FILE'] = certifi.where()
os.environ['REQUESTS_CA_BUNDLE'] = certifi.where()
os.environ['HF_HUB_DISABLE_TELEMETRY'] = '1'
os.environ['TRUSTSTORE_DISABLE'] = '1'

import ssl
ssl._create_default_https_context = lambda: ssl.create_default_context(cafile=certifi.where())

from training.common import (
    binary_labels,
    classification_metrics,
    grouped_train_validation_test_split,
    write_json,
)