import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
FIXTURE = ROOT / "tests" / "fixtures" / "cadets_tail_slice.json"


@pytest.fixture(scope="session")
def fixture_path():
    return FIXTURE


@pytest.fixture(scope="session")
def store(tmp_path_factory):
    from cyberdetective.cdm.parse import build_store
    from cyberdetective.cdm.source import expand
    return build_store(expand([FIXTURE]), tmp_path_factory.mktemp("db") / "plain.db")
