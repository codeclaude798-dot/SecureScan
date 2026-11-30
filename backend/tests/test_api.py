from fastapi.testclient import TestClient

from app import main


def test_health():
    response = TestClient(main.app).get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_scan_requires_authorization():
    response = TestClient(main.app).post(
        "/api/v1/scan/url",
        json={"url": "https://example.com", "authorized": False},
    )
    assert response.status_code == 403


def test_scan_rejects_loopback_target():
    response = TestClient(main.app).post(
        "/api/v1/scan/url",
        json={"url": "http://127.0.0.1:8000", "authorized": True},
    )
    assert response.status_code == 400


def test_scan_is_saved_and_report_is_available(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "test.sqlite")
    main.init_db()

    async def fake_assess(url):
        return {
            "target": url,
            "status_code": 200,
            "redirect_location": None,
            "resolved_addresses": ["93.184.216.34"],
            "tls": None,
            "findings_count": 0,
            "findings": [],
            "scanned_at": "2026-11-30T00:00:00+00:00",
            "note": "test",
        }

    monkeypatch.setattr(main, "assess_url", fake_assess)
    client = TestClient(main.app)
    created = client.post(
        "/api/v1/scan/url",
        json={"url": "https://example.com", "authorized": True},
    )
    assert created.status_code == 200
    scan_id = created.json()["id"]

    history = client.get("/api/v1/scans")
    assert history.status_code == 200
    assert history.json()["items"][0]["id"] == scan_id

    detail = client.get(f"/api/v1/scans/{scan_id}")
    assert detail.status_code == 200
    assert detail.json()["target"] == "https://example.com/"

    report = client.get(f"/api/v1/scans/{scan_id}/report")
    assert report.status_code == 200
    assert report.headers["content-disposition"].startswith("attachment;")
