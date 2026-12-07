"""
Unit and integration tests for GET /api/check/<ip> and GET /api/blocklist.txt.
"""
from datetime import datetime, timedelta, timezone
import os
import sqlite3
import tempfile
from unittest.mock import patch

import pytest

os.environ.setdefault("THREAT_API_KEYS", "test-key-1")

import security
import threat_api


AUTH_HEADERS = {"X-API-Key": "test-key-1"}


@pytest.fixture(autouse=True)
def reset_state():
    security._rate_store.clear()
    security.ALLOWED_API_KEYS.add("test-key-1")
    threat_api.clear_blocklist_cache()
    yield
    security._rate_store.clear()
    threat_api.clear_blocklist_cache()


@pytest.fixture
def temp_db():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    db_path = tmp.name

    now = datetime.now(timezone.utc)
    ts_recent = (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    ts_older = (now - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S")
    ts_old = (now - timedelta(days=40)).strftime("%Y-%m-%d %H:%M:%S")

    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE anomalies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME,
            src_ip TEXT,
            dst_ip TEXT,
            dst_port INTEGER,
            protocol TEXT,
            type TEXT,
            severity TEXT,
            score REAL,
            bytes_transferred INTEGER,
            description TEXT,
            label INTEGER DEFAULT 0
        )
        """
    )
    rows = [
        # Honeypot + CRITICAL + 2 hits -> 65 + 20 (<=24h) + 10 (honeypot) + 5 (2 hits) = 100 -> block
        (ts_older, "71.6.134.234", "10.0.0.1", 23, "TCP", "TELNET_BRUTE", "HIGH", 0.9, 100, "CyberShield Oracle Honeypot (Telnet, NL)", 1),
        (ts_recent, "71.6.134.234", "10.0.0.1", 445, "TCP", "SMB_SCAN", "CRITICAL", 0.95, 200, "CyberShield Oracle Honeypot (SMB, NL)", 1),
        # Non-honeypot MEDIUM recent -> 25 + 20 = 45 -> challenge
        (ts_recent, "45.133.1.20", "10.0.0.1", 80, "TCP", "PORT_SCAN", "MEDIUM", 0.55, 120, "Emerging Threats compromised host IP", 1),
        # Old (>14 days) CRITICAL -> excluded from default days=14 blocklist
        (ts_old, "91.198.174.192", "10.0.0.1", 443, "TCP", "MALWARE_C2", "CRITICAL", 0.99, 500, "Abuse.ch Feodo Tracker botnet C2 IP", 1),
        # Private IP seeded in DB (should still be skipped by blocklist and private check)
        (ts_recent, "192.168.1.50", "10.0.0.1", 22, "TCP", "SSH_BRUTE_FORCE", "HIGH", 0.9, 50, "CyberShield Oracle Honeypot (SSH)", 1),
    ]
    conn.executemany(
        """
        INSERT INTO anomalies (timestamp, src_ip, dst_ip, dst_port, protocol, type, severity, score, bytes_transferred, description, label)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    conn.commit()
    conn.close()

    with patch.object(threat_api.db, "db_path", db_path), patch.object(threat_api.db, "is_postgres", False):
        threat_api.app.config["TESTING"] = True
        with threat_api.app.test_client() as client:
            yield client

    os.unlink(db_path)


def test_check_ip_malicious_honeypot(temp_db):
    resp = temp_db.get("/api/check/71.6.134.234", headers=AUTH_HEADERS)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert data["ip_address"] == "71.6.134.234"
    assert data["is_malicious"] is True
    assert data["is_private"] is False
    assert data["risk_score"] == 100
    assert data["recommendation"] == "block"
    assert data["highest_severity"] == "CRITICAL"
    assert data["honeypot_confirmed"] is True
    assert data["hit_count"] == 2
    assert set(data["categories"]) == {"TELNET_BRUTE", "SMB_SCAN"}
    assert "CyberShield Oracle Honeypot" in data["sources"]
    assert data["first_seen"] is not None
    assert data["last_seen"] is not None


def test_check_ip_medium_challenge(temp_db):
    resp = temp_db.get("/api/check/45.133.1.20", headers=AUTH_HEADERS)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["risk_score"] == 45
    assert data["recommendation"] == "challenge"
    assert data["is_malicious"] is True
    assert data["honeypot_confirmed"] is False


def test_check_ip_clean(temp_db):
    resp = temp_db.get("/api/check/8.8.8.8", headers=AUTH_HEADERS)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "success"
    assert data["ip_address"] == "8.8.8.8"
    assert data["is_malicious"] is False
    assert data["is_private"] is False
    assert data["risk_score"] == 0
    assert data["recommendation"] == "allow"
    assert data["hit_count"] == 0
    assert data["categories"] == []
    assert data["sources"] == []


def test_check_ip_private_skips_db(temp_db):
    with patch("threat_api.get_db_connection", side_effect=AssertionError("DB must not be queried for private IP")):
        resp = temp_db.get("/api/check/192.168.1.1", headers=AUTH_HEADERS)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["is_private"] is True
    assert data["is_malicious"] is False
    assert data["risk_score"] == 0
    assert data["recommendation"] == "allow"


def test_check_ip_invalid(temp_db):
    resp = temp_db.get("/api/check/abc", headers=AUTH_HEADERS)
    assert resp.status_code == 400
    data = resp.get_json()
    assert data["status"] == "error"
    assert data["message"] == "Invalid IP address"


def test_blocklist_plain_default(temp_db):
    resp = temp_db.get("/api/blocklist.txt?severity=HIGH&limit=10", headers=AUTH_HEADERS)
    assert resp.status_code == 200
    assert resp.mimetype == "text/plain"
    assert resp.headers.get("Cache-Control") == "public, max-age=300"
    text = resp.data.decode("utf-8")
    assert text.startswith("# CyberShield Threat Intelligence Blocklist")
    lines = [l for l in text.splitlines() if l and not l.startswith("#")]
    assert lines == ["71.6.134.234"]
    assert "192.168.1.50" not in lines
    assert "45.133.1.20" not in lines
    assert "91.198.174.192" not in lines


def test_blocklist_nginx_no_header_honeypot(temp_db):
    resp = temp_db.get(
        "/api/blocklist.txt?source=honeypot&format=nginx&header=0&limit=5",
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    lines = resp.data.decode("utf-8").splitlines()
    assert not any(l.startswith("#") for l in lines)
    assert lines == ["deny 71.6.134.234;"]


def test_blocklist_boundary_params_and_all_severity(temp_db):
    resp = temp_db.get(
        "/api/blocklist.txt?severity=ALL&days=999&limit=99999&header=0",
        headers=AUTH_HEADERS,
    )
    assert resp.status_code == 200
    lines = resp.data.decode("utf-8").splitlines()
    assert "71.6.134.234" in lines
    assert "45.133.1.20" in lines
    assert "91.198.174.192" in lines

    # Second identical call should hit in-memory cache without querying DB
    with patch("threat_api.get_db_connection", side_effect=AssertionError("Should use cache")):
        cached_resp = temp_db.get(
            "/api/blocklist.txt?severity=ALL&days=999&limit=99999&header=0",
            headers=AUTH_HEADERS,
        )
    assert cached_resp.status_code == 200
    assert cached_resp.data == resp.data
