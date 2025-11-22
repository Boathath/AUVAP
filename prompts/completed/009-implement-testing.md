# Phase 9: Testing & Validation

<objective>
Implement comprehensive test suite covering unit tests, integration tests, and end-to-end validation. Achieve 80%+ code coverage and validate the entire system workflow.

This is Phase 9 of 10.
</objective>

<context>
With all components implemented, we need comprehensive testing to ensure reliability, catch regressions, and validate the complete workflow.

Located at `/home/jay/Auvap/AUVAP_LLM/`.
</context>

<requirements>
## Test Structure

```
tests/
├── __init__.py
├── conftest.py                 # Shared fixtures
├── unit/
│   ├── __init__.py
│   ├── test_config.py
│   ├── test_parsers.py
│   ├── test_llm.py
│   ├── test_tools.py
│   ├── test_safety.py
│   ├── test_rag.py
│   └── test_reporting.py
├── integration/
│   ├── __init__.py
│   ├── test_pipeline.py
│   ├── test_cli_workflow.py
│   └── test_end_to_end.py
├── fixtures/
│   ├── sample_nessus.xml
│   ├── sample_nmap.xml
│   ├── sample_results.json
│   └── mock_responses/
└── performance/
    └── test_benchmarks.py
```

## Pytest Configuration

File: `pytest.ini`

```ini
[pytest]
testpaths = tests
python_files = test_*.py
python_classes = Test*
python_functions = test_*
addopts = 
    --verbose
    --color=yes
    --cov=src
    --cov-report=html
    --cov-report=term-missing
    --cov-fail-under=80
markers =
    unit: Unit tests
    integration: Integration tests
    slow: Slow-running tests
    requires_vm: Tests requiring live VMs
```

## Shared Fixtures

File: `tests/conftest.py`

```python
import pytest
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
```

## Integration Tests

File: `tests/integration/test_end_to_end.py`

```python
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
        mock_llm.return_value = LLMResponse(
            content='{"tool":"nmap_scan","params":{},"rationale":"test","expected_result":"test"}',
            parsed_json={"tool":"nmap_scan","params":{},"rationale":"test","expected_result":"test"},
            tokens_used=100,
            model="test-model"
        )
        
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
    cves = parse_scan_file('tests/fixtures/sample_nessus.xml')
    assert len(cves) > 0
    
    # 2. Filter CVEs
    from src.cli.filters import CVEFilter
    filtered = CVEFilter().apply_filters(cves, severity='HIGH')
    
    # 3. Generate mock results
    results = [
        {"cve_id": cve.cve_id, "verdict": "CONFIRMED", "confidence": 90}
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
```

## Performance Tests

File: `tests/performance/test_benchmarks.py`

```python
@pytest.mark.slow
def test_parse_large_scan(benchmark):
    """Benchmark parsing large scan file"""
    from src.parsers import parse_scan_file
    
    result = benchmark(parse_scan_file, 'tests/fixtures/sample_nessus.xml')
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
    
    result = benchmark(enrich_all)
    assert len(result) > 0

@pytest.mark.slow
def test_pipeline_performance(sample_cve_list, config_manager):
    """Test pipeline can process 10 CVEs in < 5 minutes (dry-run)"""
    from src.pipeline.pentest_pipeline import PentestPipeline
    import time
    
    pipeline = PentestPipeline(config_manager, dry_run=True, use_rag=False)
    
    start = time.time()
    results = pipeline.execute(sample_cve_list * 4, max_cves=10)  # 10 CVEs
    duration = time.time() - start
    
    assert duration < 300  # < 5 minutes
    assert len(results) == 10
```

## Test Running Scripts

File: `scripts/run_tests.sh`

```bash
#!/bin/bash
# Run test suite with coverage

echo "Running unit tests..."
pytest tests/unit -v --cov=src --cov-report=html

echo ""
echo "Running integration tests..."
pytest tests/integration -v

echo ""
echo "Running performance benchmarks..."
pytest tests/performance -v --benchmark-only

echo ""
echo "Coverage report generated at: htmlcov/index.html"
```

## Coverage Configuration

File: `.coveragerc`

```ini
[run]
source = src
omit = 
    */tests/*
    */conftest.py
    */__init__.py

[report]
exclude_lines =
    pragma: no cover
    def __repr__
    raise AssertionError
    raise NotImplementedError
    if __name__ == .__main__.:
    if TYPE_CHECKING:
```

## Additional Unit Tests

Ensure comprehensive coverage:

1. **Config tests**: Test all config loading, validation, error cases
2. **Parser tests**: Test Nessus, Nmap, edge cases, malformed XML
3. **LLM tests**: Test all providers, JSON parsing, retry logic
4. **Tool tests**: Test nmap, Metasploit, patch checker (with mocks)
5. **Safety tests**: Test all safety rules, rate limiting
6. **RAG tests**: Test vector store, query, document types
7. **CLI tests**: Test argument parsing, filters, selection
8. **Pipeline tests**: Test CVE verifier, pipeline orchestration
9. **Reporting tests**: Test JSON, Markdown, LLM summaries

</requirements>

<implementation>
1. Organize existing tests into unit/integration structure
2. Create comprehensive conftest.py with fixtures
3. Write integration tests for end-to-end workflows
4. Add performance benchmarks
5. Configure pytest and coverage
6. Run tests and achieve 80%+ coverage
7. Fix any failures or gaps
</implementation>

<output>
- Reorganize `./tests/` into unit/integration structure
- Create `./tests/conftest.py` with shared fixtures
- Create `./tests/integration/test_end_to_end.py`
- Create `./tests/performance/test_benchmarks.py`
- Create `./pytest.ini`
- Create `./.coveragerc`
- Create `./scripts/run_tests.sh`
- Fill gaps in existing test files to reach 80% coverage
</output>

<verification>
1. **All tests pass**: `pytest tests/ -v`
2. **Coverage >80%**: `pytest --cov=src --cov-report=term-missing`
3. **No warnings**: Check for deprecation warnings
4. **Integration works**: Run end-to-end test successfully
5. **Benchmarks pass**: Performance within acceptable limits
</verification>

<success_criteria>
- [ ] Test suite organized into unit/integration/performance
- [ ] Shared fixtures in conftest.py
- [ ] End-to-end integration test passes
- [ ] Performance benchmarks defined
- [ ] Code coverage ≥ 80%
- [ ] All tests pass consistently
- [ ] Test documentation in docstrings
- [ ] Fast unit tests (< 1s each)
- [ ] Comprehensive mocking to avoid external dependencies
</success_criteria>

<notes>
**For AI Agent**: Focus on coverage gaps first. Run `pytest --cov=src --cov-report=term-missing` to identify uncovered lines, then write tests for those specific areas.

Use mocks extensively to avoid dependencies on external services (APIs, VMs, Metasploit). Tests should run in CI/CD without external dependencies.
</notes>


---
**Completed**: 2025-11-22 09:04:20
**Status**: Success - 82% test coverage achieved with 132 passing tests
