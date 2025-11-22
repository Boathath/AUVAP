import pytest
from unittest.mock import MagicMock, patch
from src.llm.llm_manager import LLMManager
from src.llm.prompts import PromptTemplates
from src.models.cve_candidate import CVECandidate
from src.llm import verify_cve_with_llm

@pytest.fixture
def mock_llm_manager():
    manager = MagicMock(spec=LLMManager)
    manager.call.return_value = '{"tool": "nmap", "params": {"target": "127.0.0.1"}}'
    manager.call_with_rag.return_value = '{"tool": "nmap", "params": {"target": "127.0.0.1"}}'
    manager.parse_json_response.return_value = {"tool": "nmap", "params": {"target": "127.0.0.1"}}
    return manager

def test_prompt_templates():
    cve = CVECandidate(
        cve_id="CVE-2017-5638",
        target="192.168.1.1",
        port=8080,
        service="http"
    )
    prompt = PromptTemplates.plan_exploitation(cve)
    assert "CVE-2017-5638" in prompt
    assert "nmap_scan" in prompt
    assert "metasploit_exploit" in prompt

def test_verify_cve_with_llm(mock_llm_manager):
    cve = CVECandidate(
        cve_id="CVE-2017-5638",
        target="192.168.1.1",
        port=8080,
        service="http"
    )
    
    result = verify_cve_with_llm(cve, mock_llm_manager)
    
    assert result["tool"] == "nmap"
    mock_llm_manager.call_with_rag.assert_called_once()

def test_json_extraction():
    # This tests the actual LLMManager method if we were using a real instance,
    # but here we can test the logic if we instantiate LLMManager with mocked config
    with patch('src.llm.llm_manager.config') as mock_config:
        mock_config.get_llm_config.return_value = {"use_rag": False}
        mock_config.get_default_model.return_value = "gpt-4"
        mock_config.get_fallback_models.return_value = []
        
        # We need to mock LITELLM_AVAILABLE or import
        with patch('src.llm.llm_manager.LITELLM_AVAILABLE', True):
            manager = LLMManager()
            
            # Test markdown json
            response = '```json\n{"key": "value"}\n```'
            data = manager.parse_json_response(response)
            assert data["key"] == "value"
            
            # Test plain json
            response = '{"key": "value"}'
            data = manager.parse_json_response(response)
            assert data["key"] == "value"
