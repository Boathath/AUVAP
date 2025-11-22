import pytest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime, timedelta
import json
from pathlib import Path
from src.safety.safety_governor import SafetyGovernor
from src.safety.rate_limiter import RateLimiter
from src.models.cve_candidate import CVECandidate
from src.utils.logger import log_audit_event, AUDIT_LOG_FILE

@pytest.fixture
def mock_config_manager():
    config = Mock()
    config.get_safety_config.return_value = {
        'max_exploits_per_hour': 10,
        'authorized_targets': ['192.168.1.1', 'example.com'],
        'require_approval_for': ['CRITICAL'],
        'business_hours_only': False
    }
    return config

@pytest.fixture
def safety_governor(mock_config_manager):
    return SafetyGovernor(mock_config_manager)

@pytest.fixture
def cve_candidate():
    cve = Mock(spec=CVECandidate)
    cve.cve_id = "CVE-2023-1234"
    cve.target = "192.168.1.1"
    cve.severity = "HIGH"
    cve.description = "Test CVE"
    cve.get_target_string.return_value = "192.168.1.1"
    return cve

def test_safety_governor_authorized_target(safety_governor, cve_candidate):
    """Test authorized target passes safety check"""
    authorized, reason = safety_governor.authorize_execution(cve_candidate, "nmap_scan")
    assert authorized is True
    assert "All safety checks passed" in reason

def test_safety_governor_unauthorized_target(safety_governor, cve_candidate):
    """Test unauthorized target fails safety check"""
    cve_candidate.target = "10.0.0.1"
    authorized, reason = safety_governor.authorize_execution(cve_candidate, "nmap_scan")
    assert authorized is False
    assert "not in authorized list" in reason

def test_rate_limiter_allows_within_limit():
    """Test rate limiter allows requests within limit"""
    limiter = RateLimiter(max_exploits=2, window_hours=1)
    assert limiter.allow_exploit("target1") is True
    assert limiter.allow_exploit("target1") is True

def test_rate_limiter_blocks_exceeded():
    """Test rate limiter blocks after limit exceeded"""
    limiter = RateLimiter(max_exploits=1, window_hours=1)
    assert limiter.allow_exploit("target1") is True
    assert limiter.allow_exploit("target1") is False

def test_audit_log_writes(tmp_path):
    """Test audit events are written to log"""
    # Mock AUDIT_LOG_FILE to use tmp_path
    log_file = tmp_path / "audit.log"
    with patch("src.utils.logger.AUDIT_LOG_FILE", log_file):
        log_audit_event("test_event", {"key": "value"})
        
        assert log_file.exists()
        content = log_file.read_text()
        entry = json.loads(content.strip())
        assert entry["event_type"] == "test_event"
        assert entry["key"] == "value"

def test_force_flag_bypasses(safety_governor, cve_candidate):
    """Test --force flag bypasses safety checks"""
    cve_candidate.target = "10.0.0.1" # Unauthorized
    authorized, reason = safety_governor.authorize_execution(cve_candidate, "nmap_scan", force=True)
    assert authorized is True
    assert "Force flag enabled" in reason

def test_manual_approval_required(safety_governor, cve_candidate):
    """Test manual approval is requested for CRITICAL severity"""
    cve_candidate.severity = "CRITICAL"
    
    with patch('builtins.input', return_value='y'):
        authorized, reason = safety_governor.authorize_execution(cve_candidate, "nmap_scan")
        assert authorized is True

    with patch('builtins.input', return_value='n'):
        authorized, reason = safety_governor.authorize_execution(cve_candidate, "nmap_scan")
        assert authorized is False
        assert "Manual approval denied" in reason
