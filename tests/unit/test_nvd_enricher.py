"""Tests for NVD enricher"""

import pytest
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.enrichers.nvd_enricher import NVDEnricher
from src.models.cve_candidate import CVECandidate


@pytest.fixture
def temp_cache_file(tmp_path):
    """Temporary cache file"""
    cache_file = tmp_path / 'test_cache.json'
    cache_file.write_text('{}')
    return cache_file


@pytest.fixture
def nvd_enricher(temp_cache_file):
    """NVD enricher instance"""
    return NVDEnricher(temp_cache_file)


@pytest.fixture
def sample_cve():
    """Sample CVE candidate"""
    return CVECandidate(
        cve_id='CVE-2017-5638',
        target='192.168.79.128',
        port='8080',
        service='http',
        version='Struts 2.3.31',
        scan_source='nessus'
    )


def test_nvd_enricher_cache_hit(nvd_enricher, sample_cve, temp_cache_file):
    """Test NVD enricher uses cache when available"""
    # Pre-populate cache
    cache_data = {
        'CVE-2017-5638': {
            'cvss_score': 9.8,
            'cvss_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'severity': 'CRITICAL',
            'description': 'Apache Struts RCE',
            'published_date': '2017-03-06',
            'patch_available': True,
            'affected_cpes': ['cpe:2.3:a:apache:struts:*:*:*:*:*:*:*:*'],
            'references': ['https://struts.apache.org/docs/s2-045.html'],
            'fetched_at': '2025-11-21T00:00:00Z'
        }
    }
    temp_cache_file.write_text(json.dumps(cache_data))
    
    # Reload enricher to pick up cache
    nvd_enricher = NVDEnricher(temp_cache_file)
    
    # Enrich should use cache (no API call)
    enriched = nvd_enricher.enrich_cve(sample_cve)
    
    assert enriched.cvss_score == 9.8
    assert enriched.severity == 'CRITICAL'
    assert enriched.description == 'Apache Struts RCE'


def test_nvd_enricher_api_call(nvd_enricher, sample_cve):
    """Test NVD enricher fetches from API on cache miss"""
    # Mock API response
    mock_response = {
        'vulnerabilities': [
            {
                'cve': {
                    'id': 'CVE-2017-5638',
                    'published': '2017-03-06T07:59:00.767',
                    'descriptions': [
                        {
                            'lang': 'en',
                            'value': 'Apache Struts 2 remote code execution'
                        }
                    ],
                    'metrics': {
                        'cvssMetricV31': [
                            {
                                'cvssData': {
                                    'baseScore': 9.8,
                                    'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
                                }
                            }
                        ]
                    },
                    'references': [
                        {
                            'url': 'https://struts.apache.org/docs/s2-045.html'
                        }
                    ],
                    'configurations': []
                }
            }
        ]
    }
    
    with patch('requests.get') as mock_get:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = mock_response
        
        enriched = nvd_enricher.enrich_cve(sample_cve)
        
        assert enriched.cvss_score == 9.8
        assert enriched.severity == 'CRITICAL'
        assert 'Apache Struts' in enriched.description


def test_nvd_enricher_api_failure(nvd_enricher, sample_cve):
    """Test NVD enricher handles API failures gracefully"""
    with patch('requests.get') as mock_get, \
         patch('time.sleep'):  # Mock sleep to skip retry delays
        mock_get.side_effect = Exception('Network error')
        
        # Should return un-enriched CVE, not raise exception
        enriched = nvd_enricher.enrich_cve(sample_cve)
        
        assert enriched.cve_id == sample_cve.cve_id
        assert enriched.cvss_score is None  # Not enriched


def test_nvd_enricher_batch(nvd_enricher):
    """Test batch enrichment"""
    cves = [
        CVECandidate('CVE-2017-5638', '192.168.1.1', '80', 'http'),
        CVECandidate('CVE-2018-15473', '192.168.1.1', '22', 'ssh'),
    ]
    
    with patch.object(nvd_enricher, 'enrich_cve') as mock_enrich:
        mock_enrich.side_effect = lambda cve: cve
        
        enriched = nvd_enricher.enrich_batch(cves)
        
        assert len(enriched) == 2
        assert mock_enrich.call_count == 2


def test_nvd_enricher_cache_persistence(temp_cache_file):
    """Test cache is persisted to file"""
    enricher = NVDEnricher(temp_cache_file)
    
    # Add data to cache
    enricher.cache['CVE-2017-5638'] = {
        'cvss_score': 9.8,
        'severity': 'CRITICAL'
    }
    enricher._save_cache()
    
    # Load cache from file
    with open(temp_cache_file, 'r') as f:
        cache_data = json.load(f)
    
    assert 'CVE-2017-5638' in cache_data
    assert cache_data['CVE-2017-5638']['cvss_score'] == 9.8


def test_severity_calculation(nvd_enricher):
    """Test CVSS score to severity mapping"""
    assert nvd_enricher._calculate_severity(0.0) == 'LOW'
    assert nvd_enricher._calculate_severity(3.5) == 'LOW'
    assert nvd_enricher._calculate_severity(5.0) == 'MEDIUM'
    assert nvd_enricher._calculate_severity(6.9) == 'MEDIUM'
    assert nvd_enricher._calculate_severity(7.0) == 'HIGH'
    assert nvd_enricher._calculate_severity(8.9) == 'HIGH'
    assert nvd_enricher._calculate_severity(9.0) == 'CRITICAL'
    assert nvd_enricher._calculate_severity(10.0) == 'CRITICAL'


def test_patch_availability_detection(nvd_enricher):
    """Test patch availability detection from references"""
    refs_with_patch = [
        'https://example.com/security-patch.html',
        'https://example.com/advisory',
    ]
    
    assert nvd_enricher._check_patch_available(refs_with_patch) is True
    
    refs_without_patch = [
        'https://example.com/news.html',
        'https://example.com/blog',
    ]
    
    assert nvd_enricher._check_patch_available(refs_without_patch) is False


def test_cvss_extraction_v3(nvd_enricher):
    """Test CVSS v3 extraction"""
    cve_item = {
        'metrics': {
            'cvssMetricV31': [
                {
                    'cvssData': {
                        'baseScore': 9.8,
                        'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
                    }
                }
            ]
        }
    }
    
    score, vector = nvd_enricher._extract_cvss_score(cve_item)
    
    assert score == 9.8
    assert vector == 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'


def test_cvss_extraction_fallback_v2(nvd_enricher):
    """Test CVSS v2 fallback when v3 not available"""
    cve_item = {
        'metrics': {
            'cvssMetricV2': [
                {
                    'cvssData': {
                        'baseScore': 7.5,
                        'vectorString': 'AV:N/AC:L/Au:N/C:P/I:P/A:P'
                    }
                }
            ]
        }
    }
    
    score, vector = nvd_enricher._extract_cvss_score(cve_item)
    
    assert score == 7.5
    assert vector == 'AV:N/AC:L/Au:N/C:P/I:P/A:P'


def test_description_extraction(nvd_enricher):
    """Test description extraction from NVD data"""
    cve_item = {
        'descriptions': [
            {
                'lang': 'en',
                'value': 'Remote code execution vulnerability'
            }
        ]
    }
    
    description = nvd_enricher._extract_description(cve_item)
    
    assert description == 'Remote code execution vulnerability'


def test_cpe_extraction(nvd_enricher):
    """Test CPE extraction"""
    cve_item = {
        'configurations': [
            {
                'nodes': [
                    {
                        'cpeMatch': [
                            {
                                'criteria': 'cpe:2.3:a:apache:struts:2.3.31:*:*:*:*:*:*:*'
                            }
                        ]
                    }
                ]
            }
        ]
    }
    
    cpes = nvd_enricher._extract_cpes(cve_item)
    
    assert len(cpes) > 0
    assert 'cpe:2.3:a:apache:struts:2.3.31:*:*:*:*:*:*:*' in cpes
