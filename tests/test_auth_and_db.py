"""Tests for SQLite initialization, password hashing, and authentication."""

import os
import tempfile

from backend.auth.security import authenticate_user, hash_password, verify_password
from backend.database.init_db import initialize_database
from backend.database.models import get_all_settings, get_user_by_username, list_users, save_settings


def test_db_init_and_auth():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "test.db")
        initialize_database(db_path=db_path)

        users = list_users(db_path=db_path)
        usernames = {u["username"] for u in users}
        assert "admin" in usernames
        assert "analyst" in usernames

        raw_admin = get_user_by_username("admin", db_path=db_path)
        assert raw_admin is not None
        assert raw_admin["password_hash"] != "SentinelAdmin!2026"
        assert verify_password(raw_admin["password_hash"], "SentinelAdmin!2026")

        authed = authenticate_user("admin", "SentinelAdmin!2026", db_path=db_path)
        assert authed is not None
        assert authed["role"] == "admin"

        bad = authenticate_user("admin", "wrong-password", db_path=db_path)
        assert bad is None


def test_settings_persistence():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "test.db")
        initialize_database(db_path=db_path)

        updated = save_settings(
            {"cpu_alert_threshold": 77.5, "monitoring_interval_sec": 5},
            updated_by="admin",
            db_path=db_path,
        )
        assert updated["cpu_alert_threshold"] == 77.5
        assert updated["monitoring_interval_sec"] == 5

        reloaded = get_all_settings(db_path=db_path)
        assert reloaded["cpu_alert_threshold"] == 77.5
        assert hash_password("SecurePass123!") != "SecurePass123!"
