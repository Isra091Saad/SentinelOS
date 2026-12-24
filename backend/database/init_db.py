"""Standalone and startup database initialization for SentinelOS."""

from werkzeug.security import generate_password_hash

from backend.config import Config, default_fim_directories
from backend.database.db import init_schema
from backend.database.models import (
    add_fim_directory,
    create_user,
    get_all_settings,
    get_user_by_username,
    list_fim_directories,
    list_users,
    save_settings,
)


def initialize_database(db_path: str | None = None) -> None:
    """Initialize SQLite schema, bootstrap accounts, default settings, and FIM directories."""
    init_schema(db_path)

    # Bootstrap default admin & analyst accounts only if no users exist yet
    if not list_users(db_path):
        if not get_user_by_username(Config.BOOTSTRAP_ADMIN_USER, db_path):
            create_user(
                username=Config.BOOTSTRAP_ADMIN_USER,
                password_hash=generate_password_hash(Config.BOOTSTRAP_ADMIN_PASSWORD),
                role="admin",
                full_name="SOC Administrator",
                db_path=db_path,
            )
        if not get_user_by_username(Config.BOOTSTRAP_ANALYST_USER, db_path):
            create_user(
                username=Config.BOOTSTRAP_ANALYST_USER,
                password_hash=generate_password_hash(Config.BOOTSTRAP_ANALYST_PASSWORD),
                role="analyst",
                full_name="Security Analyst",
                db_path=db_path,
            )

    # Ensure settings exist in SQLite
    current_settings = get_all_settings(db_path)
    save_settings(current_settings, updated_by="system", db_path=db_path)

    # Seed default FIM directories if none configured
    if not list_fim_directories(db_path):
        for entry in default_fim_directories():
            add_fim_directory(
                path=entry["path"],
                recursive=entry["recursive"],
                added_by="system",
                db_path=db_path,
            )


if __name__ == "__main__":
    initialize_database()
    print(f"SentinelOS database initialized at {Config.DB_PATH}")
