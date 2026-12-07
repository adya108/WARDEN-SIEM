"""Module A Tests: Detection Rule Lifecycle, Versioning, History, RBAC & Feedback."""


def test_detection_rule_create_edit_version_and_history(client, analyst_headers):
    create_resp = client.post(
        "/api/detection-rules",
        headers=analyst_headers,
        json={
            "rule_key": "custom_certutil_download",
            "name": "Suspicious Certutil Execution",
            "description": "Detects certutil.exe URLCache download usage.",
            "severity": "high",
            "event_ids": "4688,1",
            "threshold": 1,
            "time_window_minutes": 30,
            "mitre_tactic": "Command and Control",
            "mitre_technique": "T1105",
            "condition_keyword": "certutil",
            "spl_query": "index=windows_security (EventCode=4688 OR EventCode=1) certutil",
            "change_reason": "Initial custom rule",
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    rule = create_resp.json()
    rule_id = rule["id"]
    assert rule["version"] == 1
    assert rule["is_custom"] is True

    # Edit rule -> bumps to v2
    edit_resp = client.put(
        f"/api/detection-rules/{rule_id}",
        headers=analyst_headers,
        json={"threshold": 2, "change_reason": "Reduce noise on build servers"},
    )
    assert edit_resp.status_code == 200
    assert edit_resp.json()["version"] == 2
    assert edit_resp.json()["threshold"] == 2

    # Toggle -> bumps to v3
    toggle_resp = client.patch(f"/api/detection-rules/{rule_id}/toggle", headers=analyst_headers)
    assert toggle_resp.status_code == 200
    assert toggle_resp.json()["enabled"] is False
    assert toggle_resp.json()["version"] == 3

    # Verify version history & modification audit trail
    vers = client.get(f"/api/detection-rules/{rule_id}/versions", headers=analyst_headers).json()
    assert len(vers) == 3
    assert [v["version"] for v in vers] == [3, 2, 1]

    hist = client.get(f"/api/detection-rules/{rule_id}/history", headers=analyst_headers).json()
    assert len(hist) >= 3
    assert hist[0]["modified_by"] == "analyst"

    # Dry-run rule test
    test_resp = client.post(f"/api/detection-rules/{rule_id}/test", headers=analyst_headers)
    assert test_resp.status_code == 200
    assert "matching_events_count" in test_resp.json()


def test_viewer_cannot_modify_detection_rules(client, viewer_headers, analyst_headers):
    rules = client.get("/api/detection-rules", headers=viewer_headers).json()
    assert len(rules) >= 7
    rid = rules[0]["id"]

    assert client.patch(f"/api/detection-rules/{rid}/toggle", headers=viewer_headers).status_code == 403
    assert (
        client.post(
            "/api/detection-rules",
            headers=viewer_headers,
            json={
                "rule_key": "viewer_blocked_rule",
                "name": "Blocked",
                "description": "Viewer cannot create",
                "event_ids": "4625",
                "spl_query": "index=windows_security",
            },
        ).status_code
        == 403
    )


def test_reviewed_false_positive_feedback_calculates_accurate_rate(client, analyst_headers):
    rules = client.get("/api/detection-rules", headers=analyst_headers).json()
    rid = rules[0]["id"]

    client.post(
        f"/api/detection-rules/{rid}/feedback",
        headers=analyst_headers,
        json={"verdict": "true_positive", "notes": "Confirmed attack"},
    )
    fb_resp = client.post(
        f"/api/detection-rules/{rid}/feedback",
        headers=analyst_headers,
        json={"verdict": "false_positive", "notes": "Authorized scanner"},
    )
    assert fb_resp.status_code == 200
    stats = fb_resp.json()["feedback_stats"]
    assert stats["reviewed_total"] >= 2
    assert stats["false_positives"] >= 1
    assert 0.0 < stats["false_positive_rate_percent"] <= 100.0
