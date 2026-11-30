import os
from pathlib import Path
import tempfile

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

# Configure isolated MongoDB test database BEFORE importing app
_TEST_DIR = tempfile.mkdtemp(prefix="appshield_mongo_test_")
os.environ["MONGODB_URI"] = os.environ.get("TEST_MONGODB_URI", "mongodb://localhost:27017")
os.environ["MONGODB_DATABASE"] = "appshield_ai_test"
os.environ["REPORTS_DIR"] = str(Path(_TEST_DIR) / "reports")
os.environ["SCHEDULER_ENABLED"] = "false"
os.environ["JWT_SECRET"] = "test-secret-key-at-least-32-characters-long"
os.environ["AI_PROVIDER"] = "ollama"
os.environ["OLLAMA_BASE_URL"] = "http://127.0.0.1:19999"

from app.core.config import get_settings  # noqa: E402

get_settings.cache_clear()

from app.core.rate_limit import auth_rate_limiter, scan_rate_limiter  # noqa: E402
from app.main import app as fastapi_app  # noqa: E402


@pytest.fixture()
def mongo_test_db():
    """Synchronous PyMongo handle strictly for the isolated `appshield_ai_test` database."""
    client = MongoClient(os.environ["MONGODB_URI"], serverSelectionTimeoutMS=5000)
    db = client[os.environ["MONGODB_DATABASE"]]
    for name in db.list_collection_names():
        db[name].delete_many({})
    try:
        yield db
    finally:
        for name in db.list_collection_names():
            db[name].delete_many({})
        client.close()


@pytest.fixture()
def client(mongo_test_db):
    auth_rate_limiter._hits.clear()
    scan_rate_limiter._hits.clear()
    with TestClient(fastapi_app) as c:
        yield c


def register_and_login(client: TestClient, email: str, name: str = "Test User", password: str = "StrongPass!123"):
    res = client.post(
        "/api/auth/register",
        json={"name": name, "email": email, "password": password},
    )
    assert res.status_code == 201, res.text
    data = res.json()
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    return data, headers
