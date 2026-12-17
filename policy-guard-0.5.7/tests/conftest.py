import pytest

from app.core.auth import create_user

TEST_USERNAME = "admin"
TEST_PASSWORD = "Test-Admin-Password-2026"


@pytest.fixture(autouse=True)
def isolated_application_data(monkeypatch, tmp_path):
    monkeypatch.setenv("POLICY_GUARD_DATA_DIR", str(tmp_path / "application-data"))
    create_user(TEST_USERNAME, TEST_PASSWORD, "admin")
