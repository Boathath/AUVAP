import pytest
from unittest.mock import MagicMock, patch
from src.rag.rag_manager import RAGManager

class TestRAGManager:
    
    @pytest.fixture
    def rag_manager(self, tmp_path):
        # Mock VectorStore completely
        mock_vector_store = MagicMock()
        mock_vector_store.add_document.return_value = None
        mock_vector_store.search.return_value = []
        
        manager = RAGManager(vector_store=mock_vector_store)
        return manager

    def test_init(self, rag_manager):
        assert rag_manager.vector_store is not None
        assert rag_manager.current_session_id is None

    def test_start_session(self, rag_manager):
        session_id = rag_manager.start_session("192.168.1.1", "CVE-2021-1234")
        assert session_id is not None
        assert rag_manager.current_session_id == session_id
        # Verify add_document was called for session
        rag_manager.vector_store.add_document.assert_called_once()
        
    def test_end_session(self, rag_manager):
        session_id = rag_manager.start_session("192.168.1.1")
        rag_manager.end_session(session_id)
        assert rag_manager.current_session_id is None
        
    def test_add_tool_output(self, rag_manager):
        rag_manager.start_session("target")
        rag_manager.add_tool_output("nmap", "output", {"cve": "CVE-1"})
        
        # Check add_document was called (at least twice: once for session, once for tool output)
        assert rag_manager.vector_store.add_document.call_count >= 2
        
        # Get the last call (tool output)
        last_call = rag_manager.vector_store.add_document.call_args_list[-1]
        assert last_call.kwargs['collection_name'] == 'tool_outputs'
        assert last_call.kwargs['text'] == 'output'
        assert last_call.kwargs['metadata']['tool_name'] == 'nmap'

    def test_add_verification_result(self, rag_manager):
        rag_manager.start_session("target")
        rag_manager.add_verification_result("CVE-1", "target", "result", True)
        
        # Check add_document was called
        assert rag_manager.vector_store.add_document.call_count >= 2
        
        # Get the last call (verification result)
        last_call = rag_manager.vector_store.add_document.call_args_list[-1]
        assert last_call.kwargs['collection_name'] == 'verification_results'
        assert last_call.kwargs['text'] == 'result'
        assert last_call.kwargs['metadata']['success'] is True
        assert last_call.kwargs['metadata']['cve_id'] == 'CVE-1'

    def test_add_false_positive(self, rag_manager):
        rag_manager.add_false_positive("CVE-2021-1234", "192.168.1.1", "Not exploitable")
        
        # Check add_document was called
        rag_manager.vector_store.add_document.assert_called_once()
        
        call_args = rag_manager.vector_store.add_document.call_args
        assert call_args.kwargs['collection_name'] == 'false_positives'
        assert call_args.kwargs['text'] == 'Not exploitable'
        assert call_args.kwargs['metadata']['cve_id'] == 'CVE-2021-1234'
    
    def test_add_llm_call(self, rag_manager):
        rag_manager.add_llm_call("CVE-1", "prompt", "response", "gpt-4o")
        
        rag_manager.vector_store.add_document.assert_called_once()
        call_args = rag_manager.vector_store.add_document.call_args
        assert call_args.kwargs['collection_name'] == 'llm_history'
        assert 'Prompt: prompt' in call_args.kwargs['text']
        assert 'Response: response' in call_args.kwargs['text']

    def test_get_relevant_context(self, rag_manager):
        # Mock search to return results
        rag_manager.vector_store.search.return_value = [
            {"document": "doc1", "metadata": {"type": "tool_output", "tool_name": "nmap"}},
            {"document": "doc2", "metadata": {"type": "verification_result"}}
        ]
        
        context = rag_manager.get_relevant_context("query", "CVE-1")
        
        # Should have called search for verification results
        assert rag_manager.vector_store.search.called
        # Context should contain formatted results
        assert "## Previous Verification Results:" in context
        assert "doc1" in context or "doc2" in context

    def test_get_relevant_context_empty(self, rag_manager):
        rag_manager.vector_store.search.return_value = []
        context = rag_manager.get_relevant_context("query")
        assert context == "No relevant context found."
        
    def test_get_session_history(self, rag_manager):
        session_id = rag_manager.start_session("192.168.1.1")
        
        # Mock search return
        rag_manager.vector_store.search.return_value = [
            {"document": "history1", "metadata": {"session_id": session_id}}
        ]
        
        history = rag_manager.get_session_history(session_id)
        assert len(history) >= 1
        
    def test_get_llm_history(self, rag_manager):
        rag_manager.vector_store.search.return_value = [
            {"document": "llm call", "metadata": {"cve_id": "CVE-1", "model": "gpt-4o"}}
        ]
        
        history = rag_manager.get_llm_history("CVE-1")
        assert len(history) == 1
        assert history[0]["metadata"]["model"] == "gpt-4o"
