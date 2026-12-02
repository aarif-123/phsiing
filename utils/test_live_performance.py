#!/usr/bin/env python3
"""
Live Performance Testing Script
Tests the integrated models with sample inputs and logs performance metrics.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.app.cache.sqlite_store import SQLiteStore
from backend.app.fast_gate.gatekeeper import FastGatekeeper
from backend.app.schemas import VerdictType