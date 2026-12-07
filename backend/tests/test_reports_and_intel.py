"""Threat Intelligence, Dashboard Summary, and CSV/PDF Reporting Tests."""


def test_threat_intel_ioc_crud_and_lookup(client, analyst_headers):
    create_resp = client.post(
        "/api/threat-intel/iocs",
        headers=analyst_headers,
        json={
            "indicator": "203.0.113.99",
            "ioc_type": "ip",
            "threat_level": "malicious",
            "category": "Test C2",
            "confidence": 90,
            "description": "Synthetic C2 indicator for pytest validation",
        },
    )
    assert create_resp.status_code == 201
    ioc_id = create_resp.json()["id"]

    lookup_resp = client.post(
        "/api/threat-intel/lookup",
        headers=analyst_headers,
        json={"indicator": "203.0.113.99", "ioc_type": "ip"},
    )
    assert lookup_resp.status_code == 200
    lookup = lookup_resp.json()
    assert lookup["local_ioc_match"] is True
    assert lookup["threat_level"] == "malicious"

    del_resp = client.delete(f"/api/threat-intel/iocs/{ioc_id}", headers=analyst_headers)
    assert del_resp.status_code == 204


def test_dashboard_and_csv_pdf_report_exports(client, analyst_headers):
    dash = client.get("/api/dashboard/summary", headers=analyst_headers)
    assert dash.status_code == 200
    assert "kpis" in dash.json()
    assert "endpoints" in dash.json()

    csv_resp = client.get("/api/reports/export/csv", headers=analyst_headers)
    assert csv_resp.status_code == 200
    assert "WARDEN SIEM" in csv_resp.text

    pdf_resp = client.get("/api/reports/export/pdf", headers=analyst_headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")
