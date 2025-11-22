import pytest
from pathlib import Path

@pytest.mark.slow
def test_parse_large_scan(benchmark):
    """Benchmark parsing large scan file"""
    from src.parsers import parse_scan_file
    
    # Use the sample file for now as we don't have a large one
    result = benchmark(parse_scan_file, Path('tests/fixtures/sample_nessus.xml'))
    assert len(result) > 0

@pytest.mark.slow
def test_enrich_100_cves(benchmark, sample_cve_list):
    """Benchmark enrichment of 100 CVEs"""
    from src.enrichers.nvd_enricher import NVDEnricher
    
    # Create 100 CVEs
    cves = sample_cve_list * 34  # ~100 CVEs
    enricher = NVDEnricher(Path('config/nvd_cache.json'))
    
    def enrich_all():
        return enricher.enrich_batch(cves)
    
    # Mock the actual enrichment to avoid network calls during benchmark if possible
    # But NVDEnricher might use local cache.
    # If it uses network, this benchmark will be slow and flaky.
    # Assuming it uses cache or we should mock it.
    # For now, let's run it as is, but be aware.
    
    # Actually, let's mock the _fetch_from_nvd method to simulate work without network
    import unittest.mock as mock
    mock_nvd_data = {
        'cvss_score': 7.5,
        'cvss_vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
        'severity': 'HIGH',
        'description': 'Test CVE description',
        'published_date': '2023-01-01',
        'patch_available': True,
        'affected_cpes': ['cpe:2.3:a:test:product:1.0:*:*:*:*:*:*:*'],
        'references': ['https://example.com/patch']
    }
    with mock.patch.object(enricher, '_fetch_from_nvd', return_value=mock_nvd_data):
        result = benchmark(enrich_all)
    
    assert len(result) > 0

@pytest.mark.slow
def test_pipeline_performance(sample_cve_list, config_manager):
    """Test pipeline can process 10 CVEs in < 5 minutes (dry-run)"""
    from src.pipeline.pentest_pipeline import PentestPipeline
    import time
    from unittest.mock import patch
    
    pipeline = PentestPipeline(config_manager, dry_run=True, use_rag=False)
    
    # Mock LLM to be fast
    with patch.object(pipeline.llm_manager, 'call_with_rag') as mock_llm:
        def side_effect(*args, **kwargs):
            prompt = kwargs.get('prompt', '')
            if 'Analyze' in prompt or 'Plan' in prompt:
                return '{"tool":"nmap_scan","params":{},"rationale":"test","expected_result":"test"}'
            else:
                return '{"verdict":"CONFIRMED","confidence":90,"evidence":["test evidence"]}'
        mock_llm.side_effect = side_effect
        
        start = time.time()
        results = pipeline.execute(sample_cve_list * 4, max_cves=10)  # 10 CVEs
        duration = time.time() - start
        
        assert duration < 300  # < 5 minutes
        assert len(results) == 10
