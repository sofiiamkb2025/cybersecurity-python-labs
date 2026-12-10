"""Загальна ізоляція тестів від живого NVD API та реального ключа."""

import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Прибирає реальний ключ і забороняє мережеві звернення Requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload():
    """Повертає незалежну глибоку копію синтетичної відповіді."""
    return copy.deepcopy(json.loads(SAMPLE_PATH.read_text(encoding="utf-8")))
