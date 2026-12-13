import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
PYTHON_DIR = ROOT_DIR / "python"
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from server import SecureExamHandler


class handler(SecureExamHandler):
    """Vercel Python Serverless Function entrypoint."""

    pass
