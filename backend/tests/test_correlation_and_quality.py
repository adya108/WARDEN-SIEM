"""Tests for Alert Correlation, Confidence Scoring, Duplicate Prevention, and False-Positive Guards."""

from datetime import datetime, timezone


def test_duplicate_event_prevention_returns_409(client, analyst_headers):
    ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    payload = {
        "timestamp": ts,
        "event_id": 4624,
        "source_type": "WindowsSecurity",
        "hostname": "WIN-DUP-TEST",
        "username": "d.chen",
        "source_ip": "10.10.30.19",
        "logon_type": 2,
        "status": "success",
        "severity": "low",
        "description": "Routine interactive workstation logon for duplicate test",
    }
    first = client.post("/api/events", headers=analyst_headers, json=payload)
    assert first.status_code == 201

    second = client.post("/api/events", headers=analyst_headers, json=payload)
    assert second.status_code == 409


def test_false_positive_scenarios_do_not_trigger_alerts(client, analyst_headers):
    alerts_before = len(client.get("/api/alerts", headers=analyst_headers).json())

    benign_events = [
        {
            "event_id": 4672,
            "source_type": "WindowsSecurity",
            "hostname": "WIN-BENIGN-01",
            "username": "SYSTEM",
            "source_ip": "127.0.0.1",
            "status": "success",
            "severity": "low",
            "description": "Special privileges assigned to new logon (routine SYSTEM session)",
        },
        {
            "event_id": 4688,
            "source_type": "WindowsSecurity",
            "hostname": "WIN-BENIGN-01",
            "username": "d.chen",
            "source_ip": "10.10.30.19",
            "process_name": "powershell.exe",
            "command_line": "powershell.exe -Command Get-Date",
            "status": "info",
            "severity": "low",
            "description": "Benign PowerShell date check",
        },
        {
            "event_id": 4720,
            "source_type": "WindowsSecurity",
            "hostname": "WIN-BENIGN-01",
            "username": "svc_iam_provisioner",
            "source_ip": "10.10.1.50",
            "status": "info",
            "severity": "low",
            "description": "User account created via approved change ticket CHG-9012",
        },
        {
            "event_id": 4624,
            "source_type": "WindowsSecurity",
            "hostname": "WIN-BENIGN-01",
            "username": "d.chen",
            "source_ip": "10.10.30.19",
            "logon_type": 2,
            "status": "success",
            "severity": "low",
            "description": "Standard business-hours interactive logon",
        },
    ]

    for ev in benign_events:
        resp = client.post("/api/events", headers=analyst_headers, json=ev)
        assert resp.status_code == 201

    alerts_after = len(client.get("/api/alerts", headers=analyst_headers).json())
    assert alerts_after == alerts_before


def test_alert_correlation_and_confidence_scoring(client, analyst_headers):
    # Trigger two related scenarios from same external IP & host to verify correlation grouping
    client.post(
        "/api/events/simulate",
        headers=analyst_headers,
        json={
            "scenario": "brute_force",
            "hostname": "WIN-CORR-01",
            "username": "corr_user",
            "source_ip": "185.220.101.47",
        },
    )
    client.post(
        "/api/events/simulate",
        headers=analyst_headers,
        json={
            "scenario": "unauthorized_account",
            "hostname": "WIN-CORR-01",
            "username": "corr_user",
            "source_ip": "185.220.101.47",
        },
    )

    alerts = client.get("/api/alerts", headers=analyst_headers).json()
    corr_alerts = [a for a in alerts if a["hostname"] == "WIN-CORR-01"]
    assert len(corr_alerts) >= 2
    assert all(35 <= a["confidence_score"] <= 99 for a in corr_alerts)

    corr_resp = client.get("/api/alerts/correlations", headers=analyst_headers)
    assert corr_resp.status_code == 200
    clusters = corr_resp.json()
    assert any("WIN-CORR-01" in c["hosts"] for c in clusters)
