"""Detection Engine Tests covering all 7 required Windows/Sysmon scenarios and rule tuning."""

import pytest


@pytest.mark.parametrize(
    "scenario",
    [
        "brute_force",
        "multiple_failed_auth",
        "suspicious_powershell",
        "privilege_escalation",
        "unauthorized_account",
        "suspicious_login",
        "fail_then_success",
    ],
)
def test_all_seven_detection_scenarios_generate_events_and_alerts(client, analyst_headers, scenario):
    resp = client.post(
        "/api/events/simulate",
        headers=analyst_headers,
        json={
            "scenario": scenario,
            "hostname": f"WIN-SIM-{scenario[:6].upper()}",
            "username": f"user_{scenario[:6]}",
            "source_ip": "185.220.101.47",
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["events_generated"] >= 1
    assert data["alerts_triggered"] >= 1


def test_configurable_detection_rule_threshold_update(client, analyst_headers):
    resp = client.patch(
        "/api/rules/brute_force_login",
        headers=analyst_headers,
        json={"threshold": 7, "time_window_minutes": 10},
    )
    assert resp.status_code == 200
    updated = resp.json()
    assert updated["threshold"] == 7
    assert updated["time_window_minutes"] == 10

    # Restore default threshold for consistency
    client.patch(
        "/api/rules/brute_force_login",
        headers=analyst_headers,
        json={"threshold": 5, "time_window_minutes": 15},
    )
