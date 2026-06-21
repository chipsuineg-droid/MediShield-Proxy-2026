from fastapi.testclient import TestClient
from server import app

client = TestClient(app)
VALID_API_KEY = "MEDISHIELD-API-KEY-2026"

def test_read_root():
    """Test that the main dashboard UI is served correctly."""
    response = client.get("/")
    assert response.status_code == 200
    assert "MediShield-Proxy" in response.text

def test_health():
    """Test the public healthcheck endpoint."""
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "online"

def test_process_text_no_auth():
    """Test that anonymization is rejected without an API key."""
    response = client.post("/api/process", json={"raw_text": "Test"})
    assert response.status_code == 403
    assert response.json()["detail"] == "Not authenticated"

def test_process_text_invalid_auth():
    """Test that anonymization is rejected with an invalid API key."""
    response = client.post("/api/process", headers={"X-API-Key": "WRONG-KEY"}, json={"raw_text": "Test"})
    assert response.status_code == 403
    assert response.json()["detail"] == "Could not validate API KEY"

def test_process_text_with_auth():
    """Test successful anonymization with valid API key."""
    headers = {"X-API-Key": VALID_API_KEY}
    payload = {"raw_text": "Genius Moyo from Harare is suffering from malaria. He is 34."}
    response = client.post("/api/process", headers=headers, json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "sanitized_payload" in data
    assert "performance_metrics" in data
    assert "total_masked" in data
    assert data["total_masked"] > 0

def test_leakage_test_no_auth():
    """Test that the leakage simulation is rejected without an API key."""
    response = client.get("/api/leakage-test")
    assert response.status_code == 403

def test_leakage_test_with_auth():
    """Test successful execution of the leakage simulation with valid API key."""
    headers = {"X-API-Key": VALID_API_KEY}
    response = client.get("/api/leakage-test", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert "observed_leakage_rate_pct" in data
    assert "vectors" in data
