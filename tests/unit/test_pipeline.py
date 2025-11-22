import pytest
from unittest.mock import MagicMock, patch
from src.pipeline.cve_verifier import CVEVerifier
from src.pipeline.pentest_pipeline import PentestPipeline
from src.models.cve_candidate import CVECandidate
from src.tools.base import ToolResult

@pytest.fixture
def mock_llm_manager():
    mock = MagicMock()
    # Mock plan generation
    mock.call_with_rag.return_value = '{"tool": "nmap_scan", "params": {"target": "127.0.0.1", "port": 80}, "rationale": "test", "expected_result": "open"}'
    mock.parse_json_response.return_value = {
        "tool": "nmap_scan",
        "params": {"target": "127.0.0.1", "port": 80},
        "rationale": "test",
        "expected_result": "open",
        "verdict": "CONFIRMED",
        "confidence": 90,
        "evidence": ["test evidence"]
    }
    return mock

@pytest.fixture
def mock_tool_executor():
    mock = MagicMock()
    mock.execute_tool.return_value = ToolResult(
        success=True,
        output="PORT 80/tcp open",
        error=None,
        metadata={"execution_time": 0.5, "tool_name": "nmap_scan"}
    )
    return mock

@pytest.fixture
def mock_rag_manager():
    mock = MagicMock()
    mock.current_session_id = "test_session"
    return mock

@pytest.fixture
def sample_cve():
    return CVECandidate(
        cve_id="CVE-2023-1234",
        target="127.0.0.1",
        port="80",
        service="http",
        severity="HIGH",
        confidence=100,
        description="Test CVE"
    )

def test_cve_verifier_workflow(mock_llm_manager, mock_tool_executor, mock_rag_manager, sample_cve):
    """Test complete CVE verification workflow"""
    verifier = CVEVerifier(mock_llm_manager, mock_tool_executor, mock_rag_manager)
    
    result = verifier.verify(sample_cve)
    
    assert result['verdict'] == 'CONFIRMED'
    assert result['confidence'] == 90
    assert result['tool_used'] == 'nmap_scan'
    
    # Verify calls
    mock_llm_manager.call_with_rag.assert_called()
    mock_tool_executor.execute_tool.assert_called_once()
    mock_rag_manager.add_tool_output.assert_called_once()
    mock_rag_manager.add_verification_result.assert_called_once()

def test_pipeline_execute(mock_llm_manager, mock_tool_executor, mock_rag_manager, sample_cve):
    """Test pipeline execution with mock components"""
    with patch('src.pipeline.pentest_pipeline.LLMManager', return_value=mock_llm_manager), \
         patch('src.pipeline.pentest_pipeline.ToolExecutor', return_value=mock_tool_executor), \
         patch('src.pipeline.pentest_pipeline.RAGManager', return_value=mock_rag_manager):
        
        pipeline = PentestPipeline(MagicMock(), use_rag=True)
        # Mock verifier to avoid re-instantiation issues if any
        pipeline.verifier = CVEVerifier(mock_llm_manager, mock_tool_executor, mock_rag_manager)
        
        results = pipeline.execute([sample_cve])
        
        assert len(results) == 1
        assert results[0]['verdict'] == 'CONFIRMED'

def test_pipeline_handles_errors(mock_llm_manager, mock_tool_executor, mock_rag_manager, sample_cve):
    """Test pipeline continues after CVE verification error"""
    mock_tool_executor.execute_tool.side_effect = Exception("Tool failure")
    
    verifier = CVEVerifier(mock_llm_manager, mock_tool_executor, mock_rag_manager)
    result = verifier.verify(sample_cve)
    
    assert result['verdict'] == 'ERROR'
    assert "Tool failure" in result['evidence'][0]

def test_pipeline_respects_max_cves(mock_llm_manager, mock_tool_executor, mock_rag_manager, sample_cve):
    """Test pipeline stops at max_cves limit"""
    with patch('src.pipeline.pentest_pipeline.LLMManager', return_value=mock_llm_manager), \
         patch('src.pipeline.pentest_pipeline.ToolExecutor', return_value=mock_tool_executor), \
         patch('src.pipeline.pentest_pipeline.RAGManager', return_value=mock_rag_manager):
        
        pipeline = PentestPipeline(MagicMock(), use_rag=True)
        pipeline.verifier = CVEVerifier(mock_llm_manager, mock_tool_executor, mock_rag_manager)
        
        cves = [sample_cve, sample_cve, sample_cve]
        results = pipeline.execute(cves, max_cves=2)
        
        assert len(results) == 2

def test_dry_run_mode(mock_llm_manager, mock_tool_executor, mock_rag_manager, sample_cve):
    """Test dry-run mode skips tool execution"""
    verifier = CVEVerifier(mock_llm_manager, mock_tool_executor, mock_rag_manager, dry_run=True)
    
    result = verifier.verify(sample_cve)
    
    mock_tool_executor.execute_tool.assert_not_called()
    assert result['tool_used'] == 'nmap_scan'
