"""Test bootstrap: isolated SQLite database and a TestClient for the API."""

import os
import tempfile
from pathlib import Path

import pytest

TEST_DB = Path(tempfile.gettempdir()) / "vuln-radar-tests.db"

# Must be set before app.config is imported anywhere.
os.environ["DATABASE_URL"] = "sqlite:///" + str(TEST_DB)
os.environ["SEED_DEFAULT_FEEDS"] = "false"
os.environ["KEV_ENABLED"] = "false"
os.environ["LOG_LEVEL"] = "WARNING"
os.environ["ALLOW_PRIVATE_FEEDS"] = "false"


@pytest.fixture(scope="session")
def client():
    for suffix in ("", "-shm", "-wal"):
        Path(str(TEST_DB) + suffix).unlink(missing_ok=True)

    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client
