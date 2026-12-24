"""Session authentication, password hashing, RBAC decorators, and validation."""

from functools import wraps
import re
from typing import Any, Callable

from flask import g, jsonify, session
from werkzeug.security import check_password_hash, generate_password_hash

from backend.database.models import (
    get_user_by_id,
    get_user_by_username,
    update_user_last_login,
)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Werkzeug's strong salted hash."""
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against a stored hash."""
    return check_password_hash(password_hash, password)


def authenticate_user(username: str, password: str, db_path: str | None = None) -> dict[str, Any] | None:
    """Verify credentials and return sanitized user dictionary on success."""
    if not username or not password:
        return None
    user = get_user_by_username(username.strip(), db_path=db_path)
    if not user:
        return None
    if not verify_password(user["password_hash"], password):
        return None
    update_user_last_login(user["id"], db_path=db_path)
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "full_name": user["full_name"],
        "created_at": user["created_at"],
        "last_login": user["last_login"],
    }


def login_session(user: dict[str, Any]) -> None:
    """Bind authenticated user info into Flask's signed session cookie."""
    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session.permanent = True


def logout_session() -> None:
    """Clear the active Flask session."""
    session.clear()


def get_current_user(db_path: str | None = None) -> dict[str, Any] | None:
    """Return the currently logged-in user from Flask session."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    return get_user_by_id(int(user_id), db_path=db_path)


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Protect API endpoints from unauthenticated access."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = get_current_user()
        if not user:
            return jsonify({"error": "Authentication required", "code": "UNAUTHORIZED"}), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def role_required(*roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Restrict an endpoint to specific user roles (e.g., 'admin')."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = get_current_user()
            if not user:
                return jsonify({"error": "Authentication required", "code": "UNAUTHORIZED"}), 401
            if user["role"] not in roles:
                return (
                    jsonify(
                        {
                            "error": f"Insufficient permissions. Required role: {', '.join(roles)}",
                            "code": "FORBIDDEN",
                        }
                    ),
                    403,
                )
            g.current_user = user
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def validate_username(username: str) -> bool:
    """Validate username format."""
    return bool(USERNAME_RE.match(username or ""))


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Validate minimum password complexity."""
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    return True, ""
