"""Splunk Integration & SPL Query Validation Tests."""


def test_splunk_status_honestly_reports_demo_mode_when_unconfigured(client, analyst_headers):
    resp = client.get("/api/splunk/status", headers=analyst_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["configured"] is False
    assert body["connected"] is False
    assert body["mode"] == "simulated_demo"


def test_splunk_spl_library_and_search_preview(client, analyst_headers):
    lib_resp = client.get("/api/splunk/queries", headers=analyst_headers)
    assert lib_resp.status_code == 200
    queries = lib_resp.json()
    assert "brute_force_login" in queries
    assert "fail_then_success" in queries

    search_resp = client.post(
        "/api/splunk/search",
        headers=analyst_headers,
        json={"spl_query": queries["brute_force_login"]["spl"], "max_results": 10},
    )
    assert search_resp.status_code == 200
    res = search_resp.json()
    assert res["splunk_connected"] is False
    assert res["mode"] == "simulated_preview"


def test_splunk_integration_failure_handling_when_unreachable(client, analyst_headers, monkeypatch):
    import httpx
    from app.services.splunk_service import SplunkService

    svc = SplunkService()
    monkeypatch.setattr(svc.settings, "SPLUNK_HOST", "unreachable-splunk.example.invalid")
    monkeypatch.setattr(svc.settings, "SPLUNK_TOKEN", "dummy-test-token")

    def raise_connect_error(*args, **kwargs):
        raise httpx.ConnectError("Simulated connection failure")

    monkeypatch.setattr(httpx.Client, "get", raise_connect_error)
    monkeypatch.setattr(httpx.Client, "post", raise_connect_error)

    status_out = svc.get_status()
    assert status_out["configured"] is True
    assert status_out["connected"] is False
    assert "unreachable" in status_out["message"].lower()

    # Search failure returns structured error without crashing
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        search_out = svc.execute_spl_search(db, "index=windows_security | head 5")
        assert search_out["mode"] == "splunk_error"
        assert search_out["splunk_connected"] is False
        assert search_out["count"] == 0
    finally:
        db.close()
