"""Authentication and user management API endpoints."""

from flask import Blueprint, current_app, g, jsonify, request

from backend.auth.security import (
    authenticate_user,
    get_current_user,
    hash_password,
    login_required,
    login_session,
    logout_session,
    role_required,
    validate_password_strength,
    validate_username,
)
from backend.database.models import (
    create_user,
    delete_user,
    get_user_by_username,
    list_users,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    db_path = current_app.config.get("DB_PATH")
    user = authenticate_user(username, password, db_path=db_path)
    if not user:
        return jsonify({"error": "Invalid username or password."}), 401

    login_session(user)
    return jsonify({"user": user, "message": "Authenticated successfully."})


@auth_bp.post("/logout")
def logout():
    logout_session()
    return jsonify({"message": "Logged out successfully."})


@auth_bp.get("/me")
def me():
    db_path = current_app.config.get("DB_PATH")
    user = get_current_user(db_path=db_path)
    if not user:
        return jsonify({"authenticated": False, "user": None}), 401
    return jsonify({"authenticated": True, "user": user})


@auth_bp.get("/users")
@role_required("admin")
def get_users():
    db_path = current_app.config.get("DB_PATH")
    return jsonify({"users": list_users(db_path=db_path)})


@auth_bp.post("/users")
@role_required("admin")
def add_user():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = (data.get("role") or "analyst").strip().lower()
    full_name = (data.get("full_name") or "").strip()

    if not validate_username(username):
        return jsonify({"error": "Username must be 3-32 characters (letters, numbers, _ . -)."}), 400
    ok, msg = validate_password_strength(password)
    if not ok:
        return jsonify({"error": msg}), 400
    if role not in ("admin", "analyst"):
        return jsonify({"error": "Role must be 'admin' or 'analyst'."}), 400

    db_path = current_app.config.get("DB_PATH")
    if get_user_by_username(username, db_path=db_path):
        return jsonify({"error": f"Username '{username}' already exists."}), 409

    user_id = create_user(
        username=username,
        password_hash=hash_password(password),
        role=role,
        full_name=full_name,
        db_path=db_path,
    )
    return jsonify({"id": user_id, "username": username, "role": role, "full_name": full_name}), 201


@auth_bp.delete("/users/<int:user_id>")
@role_required("admin")
def remove_user(user_id: int):
    if g.current_user["id"] == user_id:
        return jsonify({"error": "You cannot delete your own active admin account."}), 400
    db_path = current_app.config.get("DB_PATH")
    if not delete_user(user_id, db_path=db_path):
        return jsonify({"error": "User not found."}), 404
    return jsonify({"message": "User deleted."})
