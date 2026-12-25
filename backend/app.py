"""Main Flask + Flask-SocketIO application factory and runner for SentinelOS."""

from datetime import timedelta
import os
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory, session
from flask_cors import CORS
from flask_socketio import SocketIO

from backend.api.alert_routes import alert_bp
from backend.api.analytics_routes import analytics_bp
from backend.api.auth_routes import auth_bp
from backend.api.dashboard_routes import dashboard_bp
from backend.api.integrity_routes import integrity_bp
from backend.api.network_routes import network_bp
from backend.api.process_routes import process_bp
from backend.api.report_routes import report_bp
from backend.api.settings_routes import settings_bp
from backend.api.simulation_routes import simulation_bp
from backend.api.system_routes import system_bp
from backend.config import BASE_DIR, Config
from backend.database.init_db import initialize_database
from backend.services.alert_manager import AlertManager
from backend.services.monitor_orchestrator import MonitorOrchestrator
from backend.services.simulation import SafeSimulator

socketio = SocketIO(cors_allowed_origins=Config.CORS_ORIGINS, async_mode="threading")


def create_app(
    db_path: str | None = None,
    start_monitor: bool = True,
    testing: bool = False,
) -> Flask:
    """Create and configure the SentinelOS Flask application."""
    dist_dir = BASE_DIR / "frontend" / "dist"
    app = Flask(
        __name__,
        static_folder=str(dist_dir) if dist_dir.exists() else None,
        static_url_path="/",
    )
    app.config["SECRET_KEY"] = Config.SECRET_KEY
    app.config["DB_PATH"] = db_path or Config.DB_PATH
    app.config["TESTING"] = testing
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
    app.config["SESSION_COOKIE_HTTPONLY"] = Config.SESSION_COOKIE_HTTPONLY
    app.config["SESSION_COOKIE_SAMESITE"] = Config.SESSION_COOKIE_SAMESITE
    app.config["SESSION_COOKIE_SECURE"] = Config.SESSION_COOKIE_SECURE

    CORS(
        app,
        resources={r"/api/*": {"origins": Config.CORS_ORIGINS}},
        supports_credentials=True,
    )

    initialize_database(db_path=app.config["DB_PATH"])

    alert_manager = AlertManager(db_path=app.config["DB_PATH"])
    orchestrator = MonitorOrchestrator(alert_manager=alert_manager, db_path=app.config["DB_PATH"])
    simulator = SafeSimulator(alert_manager=alert_manager)

    app.extensions["alert_manager"] = alert_manager
    app.extensions["orchestrator"] = orchestrator
    app.extensions["simulator"] = simulator

    # Register API blueprints
    for bp in (
        auth_bp,
        dashboard_bp,
        system_bp,
        process_bp,
        analytics_bp,
        integrity_bp,
        network_bp,
        alert_bp,
        report_bp,
        settings_bp,
        simulation_bp,
    ):
        app.register_blueprint(bp)

    @app.get("/api/health")
    def health():
        return jsonify(
            {
                "status": "ok",
                "app": Config.APP_NAME,
                "version": Config.VERSION,
                "fim_watcher": orchestrator.fim_monitor.is_running,
            }
        )

    @app.errorhandler(404)
    def handle_404(err):
        # Serve React SPA for non-API routes when production build exists
        if dist_dir.exists() and not request.path.startswith("/api"):
            index_file = dist_dir / "index.html"
            if index_file.exists():
                return send_from_directory(str(dist_dir), "index.html")
        return jsonify({"error": "Resource not found"}), 404

    @app.get("/")
    def serve_root():
        if dist_dir.exists() and (dist_dir / "index.html").exists():
            return send_from_directory(str(dist_dir), "index.html")
        return jsonify(
            {
                "message": "SentinelOS Backend API is running. Start the Vite frontend or build frontend/dist."
            }
        )

    cors_origins = "*" if Config.CORS_ORIGINS == ["*"] else Config.CORS_ORIGINS
    socketio.init_app(app, cors_allowed_origins=cors_origins)
    orchestrator.set_socketio(socketio)

    @socketio.on("connect")
    def handle_ws_connect():
        # Reject unauthenticated socket connections cleanly
        if not session.get("user_id"):
            return False
        return True

    if start_monitor:
        orchestrator.start()

    return app


if __name__ == "__main__":
    application = create_app(start_monitor=True)
    socketio.run(
        application,
        host=Config.HOST,
        port=Config.PORT,
        debug=False,
        allow_unsafe_werkzeug=True,
    )
