import pytest
from unittest.mock import MagicMock, patch

from src.llm.session_manager import LLMSessionManager
from src.llm.llm_manager import LLMManager


class TestLLMSessionManager:
    
    @pytest.fixture
    def llm_manager(self):
        """Mock LLM manager"""
        manager = MagicMock(spec=LLMManager)
        manager.call_with_history.return_value = "Test response"
        return manager
    
    @pytest.fixture
    def session_manager(self, llm_manager):
        return LLMSessionManager(llm_manager)
    
    def test_init(self, session_manager, llm_manager):
        assert session_manager.llm_manager == llm_manager
        assert session_manager.sessions == {}
    
    def test_start_session(self, session_manager):
        session_manager.start_session("CVE-2021-1234")
        
        assert "CVE-2021-1234" in session_manager.sessions
        assert session_manager.sessions["CVE-2021-1234"] == []
    
    def test_add_message(self, session_manager):
        session_manager.start_session("CVE-2021-1234")
        session_manager.add_message("CVE-2021-1234", "user", "Test message")
        
        assert len(session_manager.sessions["CVE-2021-1234"]) == 1
        assert session_manager.sessions["CVE-2021-1234"][0]["role"] == "user"
        assert session_manager.sessions["CVE-2021-1234"][0]["content"] == "Test message"
    
    def test_add_message_creates_session(self, session_manager):
        # Adding message without starting session should auto-create it
        session_manager.add_message("CVE-2021-5678", "user", "Hello")
        
        assert "CVE-2021-5678" in session_manager.sessions
        assert len(session_manager.sessions["CVE-2021-5678"]) == 1
    
    def test_call_with_history(self, session_manager, llm_manager):
        session_manager.start_session("CVE-2021-1234")
        
        response = session_manager.call_with_history("CVE-2021-1234", "User prompt")
        
        assert response == "Test response"
        # Should have user message and assistant response
        assert len(session_manager.sessions["CVE-2021-1234"]) == 2
        assert session_manager.sessions["CVE-2021-1234"][0]["role"] == "user"
        assert session_manager.sessions["CVE-2021-1234"][0]["content"] == "User prompt"
        assert session_manager.sessions["CVE-2021-1234"][1]["role"] == "assistant"
        assert session_manager.sessions["CVE-2021-1234"][1]["content"] == "Test response"
        
        # Verify llm_manager was called
        llm_manager.call_with_history.assert_called_once()
    
    def test_call_with_history_creates_session(self, session_manager, llm_manager):
        # Should auto-create session if it doesn't exist
        response = session_manager.call_with_history("CVE-2021-9999", "Test")
        
        assert "CVE-2021-9999" in session_manager.sessions
        assert response == "Test response"
    
    def test_call_with_history_with_model(self, session_manager, llm_manager):
        response = session_manager.call_with_history(
            "CVE-2021-1234",
            "Test message",
            model_name="gpt-4"
        )
        
        # Verify model_name was passed
        call_args = llm_manager.call_with_history.call_args
        assert call_args.kwargs['model'] == "gpt-4"
    
    def test_clear_session(self, session_manager):
        session_manager.start_session("CVE-2021-1234")
        session_manager.add_message("CVE-2021-1234", "user", "Test")
        
        session_manager.clear_session("CVE-2021-1234")
        
        assert "CVE-2021-1234" not in session_manager.sessions
    
    def test_clear_nonexistent_session(self, session_manager):
        # Should not raise error when clearing non-existent session
        session_manager.clear_session("CVE-DOES-NOT-EXIST")
        assert "CVE-DOES-NOT-EXIST" not in session_manager.sessions
    
    def test_multi_turn_conversation(self, session_manager, llm_manager):
        cve_id = "CVE-2021-1234"
        
        # Turn 1
        llm_manager.call_with_history.return_value = "Response 1"
        response1 = session_manager.call_with_history(cve_id, "Question 1")
        
        # Turn 2
        llm_manager.call_with_history.return_value = "Response 2"
        response2 = session_manager.call_with_history(cve_id, "Question 2")
        
        # Should have 4 messages (2 user + 2 assistant)
        assert len(session_manager.sessions[cve_id]) == 4
        assert response1 == "Response 1"
        assert response2 == "Response 2"
        
        # Verify history is preserved
        messages = session_manager.sessions[cve_id]
        assert messages[0]["content"] == "Question 1"
        assert messages[1]["content"] == "Response 1"
        assert messages[2]["content"] == "Question 2"
        assert messages[3]["content"] == "Response 2"
