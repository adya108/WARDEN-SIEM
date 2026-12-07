"""Module B Tests: Controlled Attack Simulation Lab & End-to-End SOC Workflow."""

import pytest


@pytest.mark.parametrize(
    "scenario_key",
    [
        "brute_force_login",
        "suspicious_powershell",
        "unauthorized_account_creation",
        "suspicious_remote_login",
        "privilege_activity",
    ],
)
def test_all_five_simulation_scenarios_execute_and_label_simulated(client, analyst_headers, scenario_key):
    from app.services.simulation_service import clear_simulation_rate_limits

    clear_simulation_rate_limits()
    resp = client.post(
        "/api/simulations/run",
        headers=analyst_headers,
        json={
            "scenario_key": scenario_key,
            "hostname": f"WIN-LAB-{scenario_key[:5].upper()}",
            "username": f"lab_{scenario_key[:5]}",
            "source_ip": "185.220.101.47",
            "authorized_lab_mode": "simulated",
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "completed"
    assert data["data_source"] == "simulated"
    assert data["events_generated_count"] >= 1
    assert len(data["workflow_steps"]) == 9
    assert all(ev["data_source"] == "simulated" for ev in data["events"])


def test_simulation_history_detail_and_cancellation(client, analyst_headers):
    from app.services.simulation_service import clear_simulation_rate_limits
    from app.models import SimulationRun
    from tests.conftest import TestingSessionLocal

    clear_simulation_rate_limits()
    scenarios = client.get("/api/simulations/scenarios", headers=analyst_headers).json()
    assert len(scenarios) == 5

    # Create a running simulation record to test cancellation endpoint
    db = TestingSessionLocal()
    try:
        run = SimulationRun(
            simulation_uid="SIM-CANCEL-TEST",
            scenario_key="brute_force_login",
            scenario_name="Brute-Force Login Simulation",
            scenario_description="Test cancellation",
            severity="high",
            status="running",
            hostname="WIN-LAB-CANCEL",
            username="lab_user",
            source_ip="185.220.101.47",
            initiated_by="analyst",
            data_source="simulated",
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        sim_id = run.id
    finally:
        db.close()

    cancel_resp = client.post(f"/api/simulations/{sim_id}/cancel", headers=analyst_headers)
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == "cancelled"

    hist = client.get("/api/simulations/history", headers=analyst_headers)
    assert hist.status_code == 200
    assert len(hist.json()) >= 1
