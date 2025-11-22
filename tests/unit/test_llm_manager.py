import pytest
from unittest.mock import MagicMock, patch, call
from src.llm.llm_manager import LLMManager

class TestLLMManager:
    
    @pytest.fixture
    def mock_config(self):
        """Create a mock config that persists across calls"""
        with patch('src.llm.llm_manager.config') as mock_config:
            mock_config.get_llm_config.return_value = {"use_rag": True, "rag_context_k": 3}
            mock_config.get_default_model.return_value = "test-model"
            mock_config.get_fallback_models.return_value = ["test-model", "fallback-model"]
            mock_config.get_model_config.return_value = {
                "provider": "openai",
                "api_key": "test-key",
                "model_name": "gpt-4o",
                "temperature": 0.1,
                "max_tokens": 2000
            }
            yield mock_config
    
    @pytest.fixture
    def llm_manager(self, mock_config):
        with patch('src.llm.llm_manager.LITELLM_AVAILABLE', True):
            manager = LLMManager()
            return manager

    def test_init(self, llm_manager):
        assert llm_manager.default_model == "test-model"
        assert llm_manager.fallback_models == ["test-model", "fallback-model"]
        assert llm_manager.use_rag is True

    def test_call_success(self, llm_manager, mock_config):
        with patch('src.llm.llm_manager.completion') as mock_completion:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock(message=MagicMock(content="Test response"))]
            mock_completion.return_value = mock_response
            
            response = llm_manager.call("Test prompt")
            assert response == "Test response"
            mock_completion.assert_called_once()

    def test_call_fallback(self, llm_manager, mock_config):
        with patch('src.llm.llm_manager.completion') as mock_completion:
            # First call fails, second succeeds
            mock_response = MagicMock()
            mock_response.choices = [MagicMock(message=MagicMock(content="Fallback response"))]
            
            mock_completion.side_effect = [Exception("Model failed"), mock_response]
            
            response = llm_manager.call("Test prompt")
            assert response == "Fallback response"
            assert mock_completion.call_count == 2

    def test_call_all_failed(self, llm_manager, mock_config):
        with patch('src.llm.llm_manager.completion') as mock_completion:
            mock_completion.side_effect = Exception("All failed")
            
            with pytest.raises(RuntimeError):
                llm_manager.call("Test prompt")

    def test_call_with_rag_disabled(self, llm_manager):
        llm_manager.use_rag = False
        with patch.object(llm_manager, 'call') as mock_call:
            mock_call.return_value = "Response"
            
            response = llm_manager.call_with_rag("Prompt", "CVE-123")
            assert response == "Response"
            mock_call.assert_called_with(
                prompt="Prompt",
                system_prompt=None,
                model=None,
                json_mode=False
            )

    def test_call_with_rag_enabled(self, llm_manager):
        mock_rag = MagicMock()
        mock_rag.get_relevant_context.return_value = "Context info"
        llm_manager.rag_manager = mock_rag
        
        with patch.object(llm_manager, 'call') as mock_call:
            mock_call.return_value = "Response"
            
            response = llm_manager.call_with_rag("Prompt", "CVE-123")
            
            assert response == "Response"
            # Check that prompt contains context
            call_args = mock_call.call_args
            assert "Context info" in call_args.kwargs['prompt']
            assert "Prompt" in call_args.kwargs['prompt']
            
            mock_rag.add_llm_call.assert_called_once()

    def test_parse_json_response_clean(self, llm_manager):
        json_str = '{"key": "value"}'
        result = llm_manager.parse_json_response(json_str)
        assert result == {"key": "value"}

    def test_parse_json_response_markdown(self, llm_manager):
        json_str = '```json\n{"key": "value"}\n```'
        result = llm_manager.parse_json_response(json_str)
        assert result == {"key": "value"}

    def test_parse_json_response_dirty(self, llm_manager):
        json_str = 'Some text {"key": "value"} more text'
        result = llm_manager.parse_json_response(json_str)
        assert result == {"key": "value"}

    def test_parse_json_response_fail(self, llm_manager):
        json_str = 'Invalid JSON'
        with pytest.raises(ValueError):
            llm_manager.parse_json_response(json_str)

    def test_call_with_json_mode(self, llm_manager, mock_config):
        with patch('src.llm.llm_manager.completion') as mock_completion:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock(message=MagicMock(content='{"result": "json"}'))]
            mock_completion.return_value = mock_response
            
            response = llm_manager.call("Test prompt", json_mode=True)
            
            # Check that completion was called with response_format
            call_kwargs = mock_completion.call_args[1]
            assert "response_format" in call_kwargs
            assert call_kwargs["response_format"] == {"type": "json_object"}
    
    def test_call_with_system_prompt(self, llm_manager, mock_config):
        with patch('src.llm.llm_manager.completion') as mock_completion:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock(message=MagicMock(content="Response"))]
            mock_completion.return_value = mock_response
            
            response = llm_manager.call("User prompt", system_prompt="System instruction")
            
            # Check that messages include system prompt
            call_kwargs = mock_completion.call_args[1]
            messages = call_kwargs["messages"]
            assert len(messages) == 2
            assert messages[0]["role"] == "system"
            assert messages[0]["content"] == "System instruction"
            assert messages[1]["role"] == "user"
            assert messages[1]["content"] == "User prompt"
    
    def test_call_with_temperature_override(self, llm_manager, mock_config):
        with patch('src.llm.llm_manager.completion') as mock_completion:
            mock_response = MagicMock()
            mock_response.choices = [MagicMock(message=MagicMock(content="Response"))]
            mock_completion.return_value = mock_response
            
            response = llm_manager.call("Test", temperature=0.8)
            
            call_kwargs = mock_completion.call_args[1]
            assert call_kwargs["temperature"] == 0.8
