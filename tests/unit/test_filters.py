import pytest
from src.cli.filters import CVEFilter
from src.models.cve_candidate import CVECandidate

class TestCVEFilter:
    
    @pytest.fixture
    def sample_cves(self):
        return [
            CVECandidate(
                cve_id="CVE-2023-0001",
                target="192.168.1.10",
                port="80",
                service="http",
                severity="HIGH",
                confidence=90
            ),
            CVECandidate(
                cve_id="CVE-2023-0002",
                target="192.168.1.10",
                port="443",
                service="https",
                severity="MEDIUM",
                confidence=70
            ),
            CVECandidate(
                cve_id="CVE-2023-0003",
                target="192.168.1.20",
                port="22",
                service="ssh",
                severity="CRITICAL",
                confidence=95
            ),
            CVECandidate(
                cve_id="CVE-2023-0004",
                target="192.168.1.20",
                port="80",
                service="http",
                severity="LOW",
                confidence=40
            )
        ]
    
    @pytest.fixture
    def filter_engine(self):
        return CVEFilter()
    
    def test_filter_by_target(self, filter_engine, sample_cves):
        filtered = filter_engine.filter_by_target(sample_cves, "192.168.1.10")
        assert len(filtered) == 2
        assert all(c.target == "192.168.1.10" for c in filtered)
        
    def test_filter_by_port(self, filter_engine, sample_cves):
        # Single port
        filtered = filter_engine.filter_by_port(sample_cves, "80")
        assert len(filtered) == 2
        assert all(c.port == "80" for c in filtered)
        
        # Port range
        filtered = filter_engine.filter_by_port(sample_cves, "20-25")
        assert len(filtered) == 1
        assert filtered[0].port == "22"
        
    def test_filter_by_service(self, filter_engine, sample_cves):
        filtered = filter_engine.filter_by_service(sample_cves, "http")
        assert len(filtered) == 2
        assert all(c.service == "http" for c in filtered)
        
        # Case insensitive
        filtered = filter_engine.filter_by_service(sample_cves, "HTTP")
        assert len(filtered) == 2
        
    def test_filter_by_severity(self, filter_engine, sample_cves):
        # HIGH should include HIGH and CRITICAL
        filtered = filter_engine.filter_by_severity(sample_cves, "HIGH")
        assert len(filtered) == 2
        assert set(c.severity for c in filtered) == {"HIGH", "CRITICAL"}
        
        # MEDIUM should include MEDIUM, HIGH, CRITICAL
        filtered = filter_engine.filter_by_severity(sample_cves, "MEDIUM")
        assert len(filtered) == 3
        
    def test_filter_by_cve_ids(self, filter_engine, sample_cves):
        ids = ["CVE-2023-0001", "CVE-2023-0003"]
        filtered = filter_engine.filter_by_cve_ids(sample_cves, ids)
        assert len(filtered) == 2
        assert set(c.cve_id for c in filtered) == set(ids)
        
    def test_filter_by_confidence(self, filter_engine, sample_cves):
        filtered = filter_engine.filter_by_confidence(sample_cves, 80)
        assert len(filtered) == 2
        assert all(c.confidence >= 80 for c in filtered)
        
    def test_apply_filters_combined(self, filter_engine, sample_cves):
        # Filter by target AND severity
        filtered = filter_engine.apply_filters(
            sample_cves,
            target="192.168.1.10",
            severity="HIGH"
        )
        assert len(filtered) == 1
        assert filtered[0].cve_id == "CVE-2023-0001"
