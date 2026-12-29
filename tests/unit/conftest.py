import pytest

from app.config import Settings
from app.llm import OfflineJudge
from app.seed import seed
from app.store import MemoryStore


@pytest.fixture
def settings():
    return Settings(model_provider="offline")


@pytest.fixture
def store():
    s = MemoryStore()
    seed(s)
    return s


@pytest.fixture
def judge_model():
    return OfflineJudge()
