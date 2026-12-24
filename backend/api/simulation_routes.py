"""Safe, controlled threat simulation API routes."""

from flask import Blueprint, current_app, jsonify, request

from backend.auth.security import login_required

simulation_bp = Blueprint("simulation", __name__, url_prefix="/api/simulation")


@simulation_bp.post("/run")
@login_required
def run_simulation():
    data = request.get_json(silent=True) or {}
    scenario = (data.get("scenario") or "").strip()
    simulator = current_app.extensions["simulator"]
    db_path = current_app.config.get("DB_PATH")

    if scenario == "temp_process":
        res = simulator.simulate_temp_process(duration_sec=int(data.get("duration_sec", 18)))
    elif scenario == "fim_activity":
        res = simulator.simulate_fim_activity(db_path=db_path)
    elif scenario == "cpu_burst":
        res = simulator.simulate_cpu_burst(duration_sec=int(data.get("duration_sec", 8)))
    else:
        return (
            jsonify(
                {
                    "error": "Unknown simulation scenario. Choose 'temp_process', 'fim_activity', or 'cpu_burst'."
                }
            ),
            400,
        )

    return jsonify(res)
