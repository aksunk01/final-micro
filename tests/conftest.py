import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nids.config import load_config  # noqa: E402


@pytest.fixture
def config(tmp_path):
    cfg = load_config()
    cfg["_base_dir"] = str(tmp_path)
    return cfg
