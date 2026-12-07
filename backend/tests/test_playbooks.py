"""Module C Tests: Investigation Playbook Automation & End-to-End SOC Acceptance Workflow."""


def test_builtin_playbooks_and_execution_checklist(client, analyst_headers):
    pbs_resp = client.get("/api/playbooks", headers=analyst_headers)
    assert pbs_resp.status_code == 200
    pbs = pbs_resp.json()
    assert len(pbs) >= 7

    brute_pb = next(p for p in pbs if p["alert_type"] == "brute_force_login")

    exec_resp = client.post(
        f"/api/playbooks/{brute_pb['id']}/execute",
        headers=analyst_headers,
        json={"analyst_notes": "Starting brute-force triage"},
    )
    assert exec_resp.status_code == 201
    ex = exec_resp.json()
    assert ex["status"] == "in_progress"
    assert len(ex["steps"]) == 8

    # Complete first two steps
    for st in ex["steps"][:2]:
        upd = client.patch(
            f"/api/playbooks/steps/{st['id']}",
            headers=analyst_headers,
            json={"status": "completed", "analyst_notes": f"Verified step {st['step_order']}"},
        )
        assert upd.status_code == 200

    detail = client.get(f"/api/playbooks/executions/{ex['id']}", headers=analyst_headers).json()
    assert detail["completed_steps"] >= 2
    assert detail["progress_percent"] > 0


def test_full_end_to_end_soc_acceptance_workflow(client, analyst_headers):
    """10-Step WARDEN SOC Investigation Workflow Verification."""
    from app.services.simulation_service import clear_simulation_rate_limits

    clear_simulation_rate_limits()

    # 1 & 2. Generate simulated brute-force scenario & Windows Event ID 4625 records
    sim = client.post(
        "/api/simulations/run",
        headers=analyst_headers,
        json={
            "scenario_key": "brute_force_login",
            "hostname": "WIN-E2E-DC01",
            "username": "e2e_admin",
            "source_ip": "185.220.101.47",
            "authorized_lab_mode": "simulated",
        },
    )
    assert sim.status_code == 200
    sim_data = sim.json()
    assert sim_data["events_generated_count"] == 6
    assert all(ev["event_id"] == 4625 and ev["data_source"] == "simulated" for ev in sim_data["events"])

    persisted_4625 = client.get(
        "/api/events?hostname=WIN-E2E-DC01&event_id=4625",
        headers=analyst_headers,
    ).json()
    assert len(persisted_4625) >= 6

    # 3 & 4. Evaluate detection rule & verify security alert generated
    alert_uids = sim_data["generated_alert_uids"]
    assert len(alert_uids) >= 1
    alerts = client.get("/api/alerts", headers=analyst_headers).json()
    target_alert = next(a for a in alerts if a["alert_uid"] == alert_uids[0])
    assert target_alert["rule_key"] == "brute_force_login"
    assert target_alert["data_source"] == "simulated"

    # 5. Map alert to MITRE ATT&CK Enterprise (T1110.001)
    mitre = client.get("/api/mitre/matrix", headers=analyst_headers).json()
    t1110 = next(t for t in mitre["techniques"] if t["technique_id"] == "T1110.001")
    assert any(r["rule_key"] == target_alert["rule_key"] for r in t1110["covering_rules"])

    # 6 & 7. Launch brute-force investigation playbook & verify collected event evidence
    pbs = client.get("/api/playbooks", headers=analyst_headers).json()
    brute_pb = next(p for p in pbs if p["alert_type"] == "brute_force_login")
    pb_exec = client.post(
        f"/api/playbooks/{brute_pb['id']}/execute",
        headers=analyst_headers,
        json={"alert_id": target_alert["id"], "analyst_notes": "Investigating E2E brute-force"},
    )
    assert pb_exec.status_code == 201
    pb_data = pb_exec.json()
    assert len(pb_data["evidence_summary"]) >= 1
    assert all(ev["event_id"] == 4625 for ev in pb_data["evidence_summary"])

    # 8. Create and investigate an incident (escalate, acknowledge, add note, inspect evidence)
    inc = client.post(f"/api/alerts/{target_alert['id']}/escalate", headers=analyst_headers).json()
    inc_id = inc["id"]
    ack = client.post(f"/api/incidents/{inc_id}/acknowledge", headers=analyst_headers)
    assert ack.status_code == 200
    assert ack.json()["acknowledged_at"] is not None

    note = client.post(
        f"/api/incidents/{inc_id}/notes",
        headers=analyst_headers,
        json={"content": "Completed brute-force playbook and verified password reset."},
    )
    assert note.status_code == 201

    inc_evidence = client.get(f"/api/incidents/{inc_id}/evidence", headers=analyst_headers)
    assert inc_evidence.status_code == 200
    assert len(inc_evidence.json()["linked_alerts"]) >= 1
    assert len(inc_evidence.json()["related_events"]) >= 1

    # 9. Resolve the incident and update SOC analytics
    resolved = client.patch(
        f"/api/incidents/{inc_id}",
        headers=analyst_headers,
        json={"status": "resolved", "resolution_notes": "Contained and remediated."},
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"

    perf = client.get("/api/analytics/performance", headers=analyst_headers).json()
    assert perf["incident_statistics"]["resolved_or_closed"] >= 1
    assert perf["mttr_minutes"] is not None
    assert perf["mtta_minutes"] is not None

    # 10. Verify the complete audit trail
    audit_logs = client.get("/api/settings/audit-logs", headers=analyst_headers).json()
    actions = {row["action"] for row in audit_logs}
    for expected_action in (
        "SIMULATION_LAB_EXECUTED",
        "PLAYBOOK_EXECUTION_STARTED",
        "ALERT_ESCALATED_TO_INCIDENT",
        "INCIDENT_ACKNOWLEDGED",
        "INCIDENT_NOTE_ADDED",
        "INCIDENT_UPDATED",
    ):
        assert expected_action in actions
