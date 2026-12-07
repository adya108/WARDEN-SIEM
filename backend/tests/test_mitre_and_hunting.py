"""MITRE ATT&CK Mapping and Proactive Threat Hunting Tests."""


def test_mitre_enterprise_mapping_covers_all_seven_rules(client, analyst_headers):
    resp = client.get("/api/mitre/matrix", headers=analyst_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["framework"] == "MITRE ATT&CK Enterprise"
    assert data["total_techniques_mapped"] >= 7
    assert data["covered_techniques"] >= 7

    mapped_rule_keys = {
        rule["rule_key"]
        for tech in data["techniques"]
        for rule in tech["covering_rules"]
    }
    expected_rules = {
        "brute_force_login",
        "multiple_failed_auth",
        "suspicious_powershell",
        "privilege_escalation",
        "unauthorized_account_creation",
        "suspicious_user_login",
        "fail_then_success",
    }
    assert expected_rules.issubset(mapped_rule_keys)


def test_threat_hunting_execute_save_and_history(client, analyst_headers):
    # Built-in templates exist
    tpl_resp = client.get("/api/hunting/queries", headers=analyst_headers)
    assert tpl_resp.status_code == 200
    assert len(tpl_resp.json()) >= 4

    # Save a custom hunting query
    save_resp = client.post(
        "/api/hunting/queries",
        headers=analyst_headers,
        json={
            "name": "Custom Pytest Hunt",
            "description": "Hunt Event 4625 against WIN-DC-01",
            "spl_query": "index=windows_security EventCode=4625",
            "filters_json": '{"event_id":4625}',
        },
    )
    assert save_resp.status_code == 201
    saved_id = save_resp.json()["id"]

    # Execute hunt
    exec_resp = client.post(
        "/api/hunting/execute",
        headers=analyst_headers,
        json={
            "query_name": "Custom Pytest Hunt",
            "spl_query": "index=windows_security EventCode=4625",
            "event_id": 4625,
            "time_range": "24h",
        },
    )
    assert exec_resp.status_code == 200
    exec_data = exec_resp.json()
    assert exec_data["mode"] == "simulated_preview"
    assert exec_data["count"] >= 1
    assert all(row["data_source"] == "simulated" for row in exec_data["results"])

    # Verify history recorded
    hist_resp = client.get("/api/hunting/history", headers=analyst_headers)
    assert hist_resp.status_code == 200
    assert any(h["query_name"] == "Custom Pytest Hunt" for h in hist_resp.json())

    # Cleanup saved query
    del_resp = client.delete(f"/api/hunting/queries/{saved_id}", headers=analyst_headers)
    assert del_resp.status_code == 204
