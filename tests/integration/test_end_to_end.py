import pytest
from unittest.mock import patch
from pathlib import Path

@pytest.mark.integration
def test_full_workflow_dry_run(sample_cve_list, config_manager, tmp_path):
    """Test complete workflow in dry-run mode"""
    # Create pipeline
    from src.pipeline.pentest_pipeline import PentestPipeline
    
    pipeline = PentestPipeline(
        config_manager=config_manager,
        dry_run=True,
        use_rag=False  # Disable RAG for simpler test
    )
    
    # Mock LLM calls
    with patch.object(pipeline.llm_manager, 'call_with_rag') as mock_llm:
        # Mock response for plan generation
        mock_llm.return_value = '{"tool":"nmap_scan","params":{},"rationale":"test","expected_result":"test"}'
        
        # Also need to mock _evaluate_result calls which also use call_with_rag
        # But since we are mocking the same method, it will return the same JSON.
        # The verifier expects different JSON structure for evaluation.
        # We should probably mock the verifier methods instead or make the mock smarter.
        
        # Let's make the mock return different values based on the prompt or just mock the verifier.
        # But the test is testing the pipeline, which uses the verifier.
        
        # If we mock call_with_rag, we need to handle both plan generation and evaluation.
        # Plan generation expects: tool, params, rationale, expected_result
        # Evaluation expects: verdict, confidence, evidence
        
        def side_effect(*args, **kwargs):
            prompt = kwargs.get('prompt', '')
            if 'Analyze the following CVE' in prompt or 'Plan exploitation' in prompt:
                return '{"tool":"nmap_scan","params":{},"rationale":"test","expected_result":"test"}'
            else:
                return '{"verdict":"CONFIRMED","confidence":90,"evidence":["test evidence"]}'
        
        mock_llm.side_effect = side_effect
        
        # Execute pipeline
        results = pipeline.execute(sample_cve_list, max_cves=3)
        
        # Validate results
        assert len(results) == 3
        for result in results:
            assert 'cve_id' in result
            assert 'verdict' in result
            assert result['verdict'] in ['EXPLOITED', 'CONFIRMED', 'FALSE_POSITIVE', 'ERROR']

@pytest.mark.integration
def test_scan_to_report_workflow(tmp_path):
    """Test complete scan-to-report workflow"""
    # 1. Parse scan
    from src.parsers import parse_scan_file
    cves = parse_scan_file(Path('tests/fixtures/sample_nessus.xml'))
    assert len(cves) > 0
    
    # 2. Filter CVEs
    from src.cli.filters import CVEFilter
    filtered = CVEFilter().apply_filters(cves, severity='HIGH')
    
    # 3. Generate mock results
    results = [
        {
            "cve_id": cve.cve_id, 
            "verdict": "CONFIRMED", 
            "confidence": 90,
            "target": cve.target,
            "tool_used": "nmap_scan",
            "evidence": ["Service version confirmed"]
        }
        for cve in filtered[:3]
    ]
    
    # 4. Generate report
    from src.reporting.report_generator import ReportGenerator
    generator = ReportGenerator()
    generated = generator.generate_report(
        results=results,
        summary={'total_cves': 3, 'exploited': 0, 'confirmed': 3, 'false_positives': 0, 'errors': 0},
        format='both',
        output_path=tmp_path / "test_report"
    )
    
    # Validate reports exist
    assert Path(generated['json']).exists()
    assert Path(generated['markdown']).exists()
