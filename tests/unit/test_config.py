"""
Unit tests for core infrastructure components.
"""

import json
import pytest
from pathlib import Path
import sys

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.config.config_manager import ConfigManager
from src.utils.logger import LoggerManager
from src.tools.base import Tool, ToolResult


class TestConfigManager:
    """Test configuration loading and validation."""
    
    def test_singleton_pattern(self):
        """Test that ConfigManager is a singleton."""
        config1 = ConfigManager()
        config2 = ConfigManager()
        assert config1 is config2
    
    def test_load_llm_config(self):
        """Test loading LLM configuration."""
        config = ConfigManager()
        llm_config = config.get_llm_config()
        
        assert llm_config is not None
        assert "default_model" in llm_config
        assert "fallback_models" in llm_config
        assert "models" in llm_config
        # Just check that we have a default model string
        assert isinstance(llm_config["default_model"], str)
        assert len(llm_config["default_model"]) > 0
    
    def test_get_authorized_targets(self):
        """Test getting authorized targets."""
        config = ConfigManager()
        targets = config.get_authorized_targets()
        
        assert isinstance(targets, list)
        assert len(targets) >= 2
        assert "192.168.79.128" in targets
        assert "192.168.79.129" in targets
    
    def test_is_target_authorized(self):
        """Test target authorization check."""
        config = ConfigManager()
        
        assert config.is_target_authorized("192.168.79.128") is True
        assert config.is_target_authorized("192.168.79.129") is True
        assert config.is_target_authorized("10.0.0.1") is False
        assert config.is_target_authorized("8.8.8.8") is False
    
    def test_get_model_config(self):
        """Test getting model-specific configuration."""
        config = ConfigManager()
        
        # Test Ollama model
        ollama_config = config.get_model_config("ollama/local-codellama")
        assert ollama_config is not None
        assert ollama_config["provider"] == "ollama"
        assert ollama_config["priority"] == 1
        assert "api_base" in ollama_config
        
        # Test OpenAI model
        openai_config = config.get_model_config("gpt-4o-mini")
        assert openai_config is not None
        assert openai_config["provider"] == "openai"
        assert openai_config["priority"] == 2
    
    def test_get_fallback_models(self):
        """Test getting fallback model list."""
        config = ConfigManager()
        fallback = config.get_fallback_models()
        
        assert isinstance(fallback, list)
        assert len(fallback) >= 2
        # Check that fallback models are strings
        assert all(isinstance(model, str) for model in fallback)
    
    def test_get_safety_config(self):
        """Test getting safety configuration."""
        config = ConfigManager()
        safety = config.get_safety_config()
        
        assert isinstance(safety, dict)
        assert "authorized_targets" in safety
        assert "max_exploits_per_hour" in safety
        assert safety["max_exploits_per_hour"] == 10


class TestLogging:
    """Test logging functionality."""
    
    def test_logger_singleton(self):
        """Test that LoggerManager is a singleton."""
        logger1 = LoggerManager()
        logger2 = LoggerManager()
        assert logger1 is logger2
    
    def test_log_file_creation(self):
        """Test that log files are created."""
        logger = LoggerManager()
        log_file = logger.logs_dir / "cve_pentest.log"
        
        logger.info("Test message")
        assert log_file.exists()
    
    def test_audit_logging(self):
        """Test audit logging."""
        logger = LoggerManager()
        audit_file = logger.logs_dir / "exploit_audit.log"
        
        logger.audit("test_event", {
            "action": "test",
            "target": "192.168.79.128"
        })
        
        assert audit_file.exists()
        
        # Verify JSONL format
        with open(audit_file, 'r') as f:
            lines = f.readlines()
            if lines:
                last_line = lines[-1]
                entry = json.loads(last_line)
                assert "timestamp" in entry
                assert "event_type" in entry


class TestToolBase:
    """Test tool base classes."""
    
    def test_tool_result_creation(self):
        """Test ToolResult dataclass."""
        result = ToolResult(
            success=True,
            output="Test output",
            error=None,
            metadata={"test": "data"}
        )
        
        assert result.success is True
        assert result.output == "Test output"
        assert result.error is None
        assert result.metadata is not None and result.metadata["test"] == "data"
    
    def test_tool_result_to_dict(self):
        """Test ToolResult serialization."""
        result = ToolResult(
            success=False,
            output="",
            error="Test error"
        )
        
        data = result.to_dict()
        assert isinstance(data, dict)
        assert data["success"] is False
        assert data["error"] == "Test error"
        assert "metadata" in data
    
    def test_tool_abstract_base(self):
        """Test Tool abstract base class."""
        # Should not be able to instantiate directly
        with pytest.raises(TypeError):
            Tool("test", "description")  # type: ignore


class TestVectorStore:
    """Test VectorStore operations."""
    
    @pytest.mark.skipif(
        not Path(__file__).parent.parent.joinpath("src/rag/vector_store.py").exists(),
        reason="VectorStore not implemented"
    )
    def test_vector_store_import(self):
        """Test that VectorStore can be imported."""
        try:
            from src.rag.vector_store import VectorStore
            assert VectorStore is not None
        except ImportError as e:
            if "chromadb" in str(e).lower():
                pytest.skip("ChromaDB not installed")
            raise


class TestLLMManager:
    """Test LLM Manager."""
    
    @pytest.mark.skipif(
        not Path(__file__).parent.parent.joinpath("src/llm/llm_manager.py").exists(),
        reason="LLMManager not implemented"
    )
    def test_llm_manager_import(self):
        """Test that LLMManager can be imported."""
        try:
            from src.llm.llm_manager import LLMManager
            assert LLMManager is not None
        except ImportError as e:
            if "litellm" in str(e).lower():
                pytest.skip("LiteLLM not installed")
            raise
    
    def test_json_parsing(self):
        """Test JSON response parsing."""
        try:
            from src.llm.llm_manager import LLMManager
            
            # Skip if LiteLLM not available
            try:
                manager = LLMManager()
            except ImportError:
                pytest.skip("LiteLLM not installed")
                return
            
            # Test markdown code block
            response1 = '''```json
{
    "result": "success",
    "data": [1, 2, 3]
}
```'''
            parsed1 = manager.parse_json_response(response1)
            assert parsed1["result"] == "success"
            assert parsed1["data"] == [1, 2, 3]
            
            # Test raw JSON
            response2 = '{"status": "ok"}'
            parsed2 = manager.parse_json_response(response2)
            assert parsed2["status"] == "ok"
            
        except ImportError:
            pytest.skip("Required modules not available")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
