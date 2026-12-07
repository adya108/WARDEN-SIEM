"""Alert Triage, Escalation, and Incident Lifecycle Tests."""


def test_alert_escalation_notes_timeline_and_resolution(client, analyst_headers):
    # Ensure at least one alert exists
    alerts_resp = client.get("/api/alerts", headers=analyst_headers)
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()
    assert len(alerts) > 0

    target_alert = next((a for a in alerts if a["incident_id"] is None), alerts[0])

    # Update alert status
    ack_resp = client.patch(
        f"/api/alerts/{target_alert['id']}/status",
        headers=analyst_headers,
        json={"status": "acknowledged"},
    )
    assert ack_resp.status_code == 200
    assert ack_resp.json()["status"] == "acknowledged"

    # Escalate to incident
    esc_resp = client.post(f"/api/alerts/{target_alert['id']}/escalate", headers=analyst_headers)
    assert esc_resp.status_code == 201
    inc = esc_resp.json()
    inc_id = inc["id"]
    assert inc["status"] in ("open", "investigating")

    # Add investigation note
    note_resp = client.post(
        f"/api/incidents/{inc_id}/notes",
        headers=analyst_headers,
        json={"content": "Verified malicious IP and isolated workstation WIN-WKSTN-04."},
    )
    assert note_resp.status_code == 201

    # Resolve incident
    res_resp = client.patch(
        f"/api/incidents/{inc_id}",
        headers=analyst_headers,
        json={"status": "resolved", "resolution_notes": "Password rotated and host remediated."},
    )
    assert res_resp.status_code == 200
    resolved = res_resp.json()
    assert resolved["status"] == "resolved"
    assert resolved["resolved_at"] is not None
    assert len(resolved["notes"]) >= 1
    assert len(resolved["timeline"]) >= 2


def test_incident_acknowledge_and_evidence_retrieval(client, analyst_headers):
    create_resp = client.post(
        "/api/incidents",
        headers=analyst_headers,
        json={
            "title": "Ack & Evidence Lifecycle Test",
            "severity": "high",
            "summary": "Verifying incident acknowledgement and evidence correlation.",
        },
    )
    assert create_resp.status_code == 201
    inc_id = create_resp.json()["id"]

    ack_resp = client.post(f"/api/incidents/{inc_id}/acknowledge", headers=analyst_headers)
    assert ack_resp.status_code == 200
    assert ack_resp.json()["acknowledged_at"] is not None
    assert ack_resp.json()["status"] == "investigating"

    ev_resp = client.get(f"/api/incidents/{inc_id}/evidence", headers=analyst_headers)
    assert ev_resp.status_code == 200
    assert "linked_alerts" in ev_resp.json()
    assert "related_events" in ev_resp.json()
