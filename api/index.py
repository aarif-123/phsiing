"""
Vercel serverless function entry point for PhishGuard AI FastAPI backend.
Wraps the FastAPI app for Vercel's Python runtime.
"""
import os
import sys

# Add the project root to the path so we can import backend.app.main
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Set default environment variables if not provided
os.environ.setdefault("SUPABASE_URL", "")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "")
os.environ.setdefault("SUPABASE_JWT_SECRET", "")
os.environ.setdefault("BACKEND_HOST", "0.0.0.0")
os.environ.setdefault("BACKEND_PORT", "8000")
os.environ.setdefault("ENABLE_L1_CACHE", "true")

from backend.app.main import app  # noqa: E402

# Vercel expects the ASGI app as `handler`
handler = app