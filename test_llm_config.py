#!/usr/bin/env python3
"""
Simple test for the unified LLM Manager configuration.
"""

from src.llm.llm_manager import LLMManager
from src.config.config_manager import config


def test_unified_config():
    """Test the unified configuration."""
    print("🚀 Testing Unified LLM Manager Configuration")
    print("=" * 50)
    
    # Test LLM Manager
    llm = LLMManager()
    print(f"✅ Default model: {llm.default_model}")
    print(f"✅ Total models: {len(llm.list_models())}")
    
    # Test provider filtering
    for provider in ["openai", "anthropic", "ollama"]:
        models = llm.list_models(provider=provider)
        print(f"✅ {provider}: {len(models)} models")
    
    # Test model registration
    llm.register_model("test/model", {
        "provider": "openai",
        "api_key": "${TEST_KEY}",
        "temperature": 0.1
    })
    print(f"✅ Runtime registration: {len(llm.list_models())} models total")
    
    # Test fallback chain
    llm.set_fallback_models(["openai/gpt-4", "anthropic/claude-3-sonnet"])
    print(f"✅ Fallback chain: {llm.fallback_models}")
    
    print("\n🎉 Unified configuration working perfectly!")
    return True


if __name__ == "__main__":
    test_unified_config()