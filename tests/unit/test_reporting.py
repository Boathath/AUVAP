import pytest
import json
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock
from src.reporting.json_reporter import JSONReporter
from src.reporting.markdown_reporter import MarkdownReporter
from src.reporting.report_generator import ReportGenerator

@pytest.fixture
def sample_results():
    return [
        {
            "cve_id": "CVE-2023-1234",
            "target": "192.168.1.10",
            "verdict": "EXPLOITED",
            "confidence": 100,
            "tool_used": "metasploit",
            "evidence": ["Shell session opened", "uid=0(root)"]
        },
        {
            "cve_id": "CVE-2023-5678",
            "target": "192.168.1.11",
            "verdict": "CONFIRMED",
            "confidence": 90,
            "tool_used": "nmap",
            "evidence": ["Vulnerable version detected"]
        },
        {
            "cve_id": "CVE-2023-9012",
            "target": "192.168.1.12",
            "verdict": "FALSE_POSITIVE",
            "confidence": 0,
            "tool_used": "manual",
            "evidence": ["Patch applied"]
        },
        {
            "cve_id": "CVE-2023-3456",
            "target": "192.168.1.13",
            "verdict": "ERROR",
            "confidence": 0,
            "tool_used": "unknown",
            "evidence": ["Connection timeout"]
        }
    ]

@pytest.fixture
def sample_summary():
    return {
        "total_cves": 4,
        "exploited": 1,
        "confirmed": 1,
        "false_positives": 1,
        "errors": 1,
        "model": "gpt-4",
        "rag_session": "test-session"
    }

def test_json_reporter(tmp_path, sample_results, sample_summary):
    """Test JSON report generation"""
    output_path = tmp_path / "report.json"
    reporter = JSONReporter()
    reporter.generate(sample_results, sample_summary, output_path)
    
    assert output_path.exists()
    with open(output_path) as f:
        data = json.load(f)
        
    assert data["summary"]["total_cves_tested"] == 4
    assert len(data["verified_vulnerabilities"]) == 2
    assert len(data["false_positives"]) == 1
    assert len(data["errors"]) == 1
    assert data["detailed_results"] == sample_results

def test_markdown_reporter(tmp_path, sample_results, sample_summary):
    """Test Markdown report generation"""
    output_path = tmp_path / "report.md"
    reporter = MarkdownReporter()
    reporter.generate(sample_results, sample_summary, output_path)
    
    assert output_path.exists()
    content = output_path.read_text()
    
    assert "# CVE Penetration Test Report" in content
    assert "## Executive Summary" in content
    assert "## Verified Vulnerabilities" in content
    assert "CVE-2023-1234" in content
    assert "Shell session opened" in content
    assert "## False Positives" in content
    assert "## Errors" in content
    assert "## Recommendations" in content

def test_report_generator_both_formats(tmp_path, sample_results, sample_summary):
    """Test generating both JSON and Markdown"""
    generator = ReportGenerator()
    output_base = tmp_path / "test_report"
    
    generated = generator.generate_report(
        sample_results, 
        sample_summary, 
        format='both', 
        output_path=output_base
    )
    
    assert 'json' in generated
    assert 'markdown' in generated
    assert Path(generated['json']).exists()
    assert Path(generated['markdown']).exists()

def test_markdown_with_llm_summary(tmp_path, sample_results, sample_summary):
    """Test LLM-generated executive summary"""
    mock_llm = Mock()
    mock_llm.call.return_value = "LLM Generated Summary"
    
    output_path = tmp_path / "report_llm.md"
    reporter = MarkdownReporter(llm_manager=mock_llm)
    reporter.generate(sample_results, sample_summary, output_path)
    
    content = output_path.read_text()
    assert "LLM Generated Summary" in content
    mock_llm.call.assert_called_once()

def test_recommendations_generation(tmp_path, sample_results, sample_summary):
    """Test recommendation section generation"""
    output_path = tmp_path / "report_recs.md"
    reporter = MarkdownReporter()
    reporter.generate(sample_results, sample_summary, output_path)
    
    content = output_path.read_text()
    assert "Patch CVE-2023-1234" in content
    assert "Patch CVE-2023-5678" in content
    assert "192.168.1.10" in content
