"""Authentication, JWT, RBAC, and Audit Logging Tests."""


def test_login_success_and_me(client, analyst_headers):
    resp = client.get("/api/auth/me", headers=analyst_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["username"] == "analyst"
    assert body["role"] == "soc_analyst"


def test_login_invalid_password_rejected(client):
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert resp.status_code == 401


def test_unauthenticated_access_blocked(client):
    resp = client.get("/api/dashboard/summary")
    assert resp.status_code == 401


def test_viewer_rbac_blocks_mutations(client, viewer_headers):
    resp = client.post(
        "/api/events/simulate",
        headers=viewer_headers,
        json={"scenario": "brute_force", "hostname": "WIN-TEST-01", "username": "bob", "source_ip": "1.2.3.4"},
    )
    assert resp.status_code == 403


def test_admin_can_provision_user_and_audit_logged(client, admin_headers):
    resp = client.post(
        "/api/auth/users",
        headers=admin_headers,
        json={
            "username": "tier1_soc",
            "email": "tier1@warden-soc.local",
            "full_name": "Tier 1 Responder",
            "password": "StrongPassword#2026",
            "role": "soc_analyst",
        },
    )
    assert resp.status_code == 201
    assert resp.json()["username"] == "tier1_soc"

    audit_resp = client.get("/api/settings/audit-logs", headers=admin_headers)
    assert audit_resp.status_code == 200
    actions = [row["action"] for row in audit_resp.json()]
    assert "USER_CREATED" in actions


def test_jwt_refresh_flow_and_token_type_isolation(client):
    login_resp = client.post(
        "/api/auth/login",
        json={"username": "analyst", "password": "WardenAnalyst#2026"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()
    refresh_token = tokens["refresh_token"]
    assert refresh_token

    # Refresh token must NOT be accepted directly as an API bearer token
    bad_use = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {refresh_token}"},
    )
    assert bad_use.status_code == 401

    # Valid refresh endpoint returns new access & refresh tokens
    ref_resp = client.post("/api/auth/refresh", json={"refresh_token": refresh_token})
    assert ref_resp.status_code == 200
    new_access = ref_resp.json()["access_token"]
    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {new_access}"})
    assert me_resp.status_code == 200


def test_login_rate_limiting_blocks_brute_force(client):
    from app.auth import clear_all_rate_limits

    clear_all_rate_limits()
    for _ in range(5):
        resp = client.post("/api/auth/login", json={"username": "victim_rate_test", "password": "wrong"})
        assert resp.status_code == 401

    blocked = client.post("/api/auth/login", json={"username": "victim_rate_test", "password": "wrong"})
    assert blocked.status_code == 429
    clear_all_rate_limits()
