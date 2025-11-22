import pytest
import json
from pathlib import Path
from src.config.config_manager import ConfigManager
from src.models.cve_candidate import CVECandidate

@pytest.fixture
def sample_cve():
    """Sample CVE candidate for testing"""
    return CVECandidate(
        cve_id="CVE-2017-5638",
        target="192.168.79.128",
        port="8080",
        service="http",
        version="Apache Tomcat/9.0.31",
        severity="CRITICAL",
        cvss_score=9.8,
        description="Apache Struts2 RCE via Content-Type header"
    )

@pytest.fixture
def sample_cve_list():
    """List of sample CVEs"""
    return [
        CVECandidate("CVE-2017-5638", "192.168.79.128", "8080", "http"),
        CVECandidate("CVE-2018-15473", "192.168.79.128", "22", "ssh"),
        CVECandidate("CVE-2017-0144", "192.168.79.129", "445", "smb")
    ]

@pytest.fixture
def config_manager(tmp_path):
    """Config manager with temporary config files"""
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    
    # Create minimal config files
    llm_config = {
        "default_model": "test-model",
        "models": {
            "test-model": {
                "provider": "openai",
                "api_key": "test-key",
                "model_name": "gpt-4o"
            }
        },
        "safety": {
            "authorized_targets": ["192.168.79.128"],
            "max_exploits_per_hour": 10
        }
    }
    
    (config_dir / "llm_config.json").write_text(json.dumps(llm_config))
    
    return ConfigManager(config_dir)

@pytest.fixture
def mock_llm_response():
    """Mock LLM response"""
    return {
        "tool": "nmap_scan",
        "params": {"target": "192.168.79.128", "port": 8080},
        "rationale": "Test rationale",
        "expected_result": "Service version detected"
    }
