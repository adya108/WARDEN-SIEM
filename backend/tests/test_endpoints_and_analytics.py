"""Tests for Endpoint Asset Management, SOC Performance Analytics, Backups, and Health Monitor."""


def test_endpoint_asset_crud_and_details(client, analyst_headers):
    reg_resp = client.post(
        "/api/endpoints",
        headers=analyst_headers,
        json={
            "hostname": "WIN-ASSET-99",
            "ip_address": "10.10.99.5",
            "operating_system": "Windows 11 Enterprise",
            "monitoring_health": "healthy",
            "data_source": "simulated",
        },
    )
    assert reg_resp.status_code == 201
    ep = reg_resp.json()
    ep_id = ep["id"]

    upd_resp = client.patch(
        f"/api/endpoints/{ep_id}",
        headers=analyst_headers,
        json={"monitoring_health": "degraded", "notes": "Sysmon driver update pending"},
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["monitoring_health"] == "degraded"

    list_resp = client.get("/api/endpoints", headers=analyst_headers)
    assert list_resp.status_code == 200
    assert any(item["hostname"] == "WIN-ASSET-99" for item in list_resp.json())

    det_resp = client.get("/api/endpoints/WIN-DC-01/details", headers=analyst_headers)
    assert det_resp.status_code == 200
    assert det_resp.json()["asset"]["hostname"] == "WIN-DC-01"


def test_soc_performance_analytics_real_db_metrics(client, analyst_headers):
    resp = client.get("/api/analytics/performance", headers=analyst_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "mtta_minutes" in data
    assert "mttr_minutes" in data
    assert "false_positive_rate_percent" in data
    assert "avg_detection_confidence" in data
    assert len(data["rule_effectiveness"]) == 7


def test_integration_health_and_admin_database_backup(client, admin_headers, analyst_headers):
    health_resp = client.get("/api/settings/health-monitor", headers=analyst_headers)
    assert health_resp.status_code == 200
    assert health_resp.json()["database"]["status"] == "healthy"

    # Analyst cannot create DB backup (Admin-only)
    forbidden = client.post("/api/settings/backup", headers=analyst_headers)
    assert forbidden.status_code == 403

    # Admin can create DB backup and list backups
    bkp = client.post("/api/settings/backup", headers=admin_headers)
    assert bkp.status_code == 200
    assert bkp.json()["filename"].startswith("warden_backup_")

    lst = client.get("/api/settings/backups", headers=admin_headers)
    assert lst.status_code == 200
    assert len(lst.json()) >= 1


def test_sync_endpoint_from_event_deduplicates_within_same_session():
    from datetime import datetime, timezone
    from app.models import EndpointAsset, SecurityEvent
    from app.services.detection_engine import sync_endpoint_from_event
    from tests.conftest import TestingSessionLocal

    db = TestingSessionLocal()
    try:
        host = "WIN-BATCH-DEDUP-01"
        for idx in range(3):
            ev = SecurityEvent(
                event_uid=f"EVT-BATCH-{idx}",
                timestamp=datetime.now(timezone.utc),
                event_id=4625,
                source_type="WindowsSecurity",
                channel="Security",
                hostname=host,
                username="batch_user",
                source_ip="10.10.1.55",
                status="failure",
                severity="medium",
                description=f"Batch test event {idx}",
                raw_log="{}",
                data_source="simulated",
            )
            sync_endpoint_from_event(db, ev)
        db.commit()

        count = db.query(EndpointAsset).filter(EndpointAsset.hostname == host).count()
        assert count == 1
    finally:
        db.close()
