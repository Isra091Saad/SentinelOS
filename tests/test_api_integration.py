"""End-to-end Flask API integration tests covering auth, monitoring, alerts, and reports."""

import os
import tempfile

from backend.app import create_app


def test_api_end_to_end():
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "api_test.db")
        app = create_app(db_path=db_path, start_monitor=False, testing=True)
        client = app.test_client()

        # Unauthenticated dashboard access is rejected
        unauth = client.get("/api/dashboard/overview")
        assert unauth.status_code == 401

        # Login as admin
        login_res = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "SentinelAdmin!2026"},
        )
        assert login_res.status_code == 200
        assert login_res.get_json()["user"]["role"] == "admin"

        # Run a monitoring cycle
        refresh_res = client.post("/api/system/refresh")
        assert refresh_res.status_code == 200

        # Dashboard & all module endpoints return 200
        for endpoint in (
            "/api/dashboard/overview",
            "/api/system/live",
            "/api/processes",
            "/api/threats/detections",
            "/api/analytics/overview",
            "/api/integrity/overview",
            "/api/network/overview",
            "/api/alerts",
            "/api/reports/preview",
            "/api/settings",
        ):
            r = client.get(endpoint)
            assert r.status_code == 200, f"Endpoint {endpoint} failed with {r.status_code}"

        # Export PDF & CSV
        pdf_res = client.get("/api/reports/export?format=pdf")
        assert pdf_res.status_code == 200
        assert pdf_res.data.startswith(b"%PDF")

        csv_res = client.get("/api/reports/export?format=csv")
        assert csv_res.status_code == 200
        assert b"SentinelOS Security Report" in csv_res.data

        # Logout clears session
        client.post("/api/auth/logout")
        assert client.get("/api/auth/me").status_code == 401
