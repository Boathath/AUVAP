# Phase 1: Core Infrastructure & Project Setup

<objective>
Set up the foundational project structure, configuration system, and core abstractions for the CVE Pentest Automation CLI. This establishes the base architecture that all subsequent phases will build upon.

This is Phase 1 of 10 in building a complete penetration testing automation system that uses LLMs to intelligently verify CVE findings from vulnerability scans.
</objective>

<context>
You are building a brand new Python-based CLI tool from scratch in `/home/jay/Auvap/AUVAP_LLM`. The project will automate CVE verification by:
1. Parsing vulnerability scans (Nessus/Nmap)
2. Using LLMs to plan exploitation attempts
3. Executing tools (nmap, Metasploit) against authorized VMs
4. Using RAG for cross-CVE pattern learning
5. Generating professional security reports

This phase creates the foundation: directory structure, abstract classes, configuration system, and core utilities.
</context>

<requirements>
## 1. Project Structure
Create this exact directory structure:
```
cve-pentest-cli/
├── src/
│   ├── __init__.py
│   ├── cli.py                    # CLI entry point (stub for now)
│   ├── config/
│   │   ├── __init__.py
│   │   └── config_manager.py     # Configuration loader
│   ├── llm/
│   │   ├── __init__.py
│   │   └── llm_manager.py        # LiteLLM wrapper (unified interface)
│   ├── rag/
│   │   ├── __init__.py
│   │   ├── vector_store.py       # ChromaDB wrapper
│   │   └── rag_manager.py
│   ├── tools/
│   │   ├── __init__.py
│   │   └── base.py               # Tool abstract class
│   ├── tasks/
│   │   └── __init__.py
│   └── utils/
│       ├── __init__.py
│       └── logger.py             # Logging utilities
├── config/
│   ├── llm_config.json
│   ├── authorized_targets.json
│   └── task_config.json
├── logs/
│   └── .gitkeep
├── reports/
│   └── .gitkeep
├── tests/
│   ├── __init__.py
│   └── test_config.py
├── requirements.txt
├── setup.py
├── README.md
└── .gitignore
```

## 2. LLM Integration with LiteLLM

### LLMManager (src/llm/llm_manager.py)

Use **LiteLLM** for unified LLM interface - no need for custom providers!

```python
import litellm
from litellm import completion
import json
import re
from dataclasses import dataclass
from typing import Optional, List

@dataclass
class LLMResponse:
    """Standardized LLM response"""
    content: str
    parsed_json: Optional[dict]
    tokens_used: int
    model: str
    error: Optional[str] = None

class LLMManager:
    """Unified LLM interface using LiteLLM with fallback support"""
    
    def __init__(self, config_manager):
        self.config = config_manager.get_llm_config()
        self.default_model = self.config.get('default_model', 'ollama/llama3.1:70b')
        self.fallback_models = self.config.get('fallback_models', [self.default_model])
        self.logger = logging.getLogger(__name__)
        
        # Configure LiteLLM
        litellm.set_verbose = False  # Set to True for debugging
        litellm.drop_params = True  # Drop unsupported params instead of erroring
        
        # Set API keys from config or environment
        self._setup_api_keys()
    
    def _setup_api_keys(self):
        """Setup API keys from config"""
        models_config = self.config.get('models', {})
        for model_name, model_config in models_config.items():
            provider = model_config.get('provider')
            api_key = model_config.get('api_key')
            api_base = model_config.get('api_base')
            
            if api_key and api_key != "YOUR_API_KEY_HERE":
                # Set environment variable for LiteLLM
                if provider == 'openai':
                    os.environ['OPENAI_API_KEY'] = api_key
                elif provider == 'anthropic':
                    os.environ['ANTHROPIC_API_KEY'] = api_key
            
            if api_base:
                # Set base URL for local models
                os.environ['OLLAMA_API_BASE'] = api_base
    
    def call(self, prompt: str, model: Optional[str] = None, 
             temperature: Optional[float] = None, max_tokens: Optional[int] = None,
             use_fallback: bool = True) -> LLMResponse:
        """
        Stateless LLM call using LiteLLM with automatic fallback
        
        Args:
            prompt: User prompt
            model: Model to use (None = default)
            temperature: Sampling temperature (None = use model's config)
            max_tokens: Max tokens to generate (None = use model's config)
            use_fallback: Try fallback models if primary fails
        
        Fallback priority:
        1. Try specified model (or default)
        2. If fails, try next model in fallback_models list
        3. Continue until success or all models exhausted
        """
        models_to_try = [model] if model else self.fallback_models.copy()
        
        if use_fallback and model:
            # If specific model requested, add fallbacks after it
            models_to_try.extend([m for m in self.fallback_models if m != model])
        
        last_error = None
        
        for attempt_model in models_to_try:
            try:
                # Get model config for defaults
                model_config = self.config['models'].get(attempt_model, {})
                final_temp = temperature if temperature is not None else model_config.get('temperature', 0.1)
                final_tokens = max_tokens if max_tokens is not None else model_config.get('max_tokens', 2000)
                
                self.logger.info(f"Attempting LLM call with model: {attempt_model}")
                
                response = completion(
                    model=attempt_model,
                    messages=[{"role": "user", "content": prompt}],
                    temperature=final_temp,
                    max_tokens=final_tokens,
                    num_retries=2  # LiteLLM built-in retries
                )
                
                content = response.choices[0].message.content
                tokens = response.usage.total_tokens
                
                # Try to extract JSON
                parsed_json = self._parse_json_response(content)
                
                self.logger.info(f"✅ Success with model: {attempt_model} ({tokens} tokens)")
                
                return LLMResponse(
                    content=content,
                    parsed_json=parsed_json,
                    tokens_used=tokens,
                    model=attempt_model,
                    error=None if parsed_json else "Failed to parse JSON from response"
                )
            
            except Exception as e:
                last_error = str(e)
                self.logger.warning(f"❌ Model {attempt_model} failed: {e}")
                
                # If this is the last model, return error
                if attempt_model == models_to_try[-1]:
                    self.logger.error(f"All {len(models_to_try)} models failed. Last error: {e}")
                    return LLMResponse(
                        content="",
                        parsed_json=None,
                        tokens_used=0,
                        model=attempt_model,
                        error=f"All models failed. Last error: {last_error}"
                    )
                else:
                    self.logger.info(f"Trying next fallback model...")
                    continue
        
        # Shouldn't reach here, but just in case
        return LLMResponse(
            content="",
            parsed_json=None,
            tokens_used=0,
            model=models_to_try[0],
            error=f"All models failed. Last error: {last_error}"
        )
    
    def call_with_history(self, messages: List[dict], model: Optional[str] = None,
                         temperature: Optional[float] = None, max_tokens: Optional[int] = None,
                         use_fallback: bool = True) -> LLMResponse:
        """
        Stateful LLM call with conversation history
        
        messages: [{"role": "user/assistant", "content": "..."}]
        Uses same fallback logic as call()
        """
        models_to_try = [model] if model else self.fallback_models.copy()
        
        if use_fallback and model:
            models_to_try.extend([m for m in self.fallback_models if m != model])
        
        last_error = None
        
        for attempt_model in models_to_try:
            try:
                model_config = self.config['models'].get(attempt_model, {})
                final_temp = temperature if temperature is not None else model_config.get('temperature', 0.1)
                final_tokens = max_tokens if max_tokens is not None else model_config.get('max_tokens', 2000)
                
                response = completion(
                    model=attempt_model,
                    messages=messages,
                    temperature=final_temp,
                    max_tokens=final_tokens,
                    num_retries=2
                )
                
                content = response.choices[0].message.content
                tokens = response.usage.total_tokens
                parsed_json = self._parse_json_response(content)
                
                return LLMResponse(
                    content=content,
                    parsed_json=parsed_json,
                    tokens_used=tokens,
                    model=attempt_model
                )
            
            except Exception as e:
                last_error = str(e)
                if attempt_model == models_to_try[-1]:
                    return LLMResponse(
                        content="",
                        parsed_json=None,
                        tokens_used=0,
                        model=attempt_model,
                        error=f"All models failed. Last error: {last_error}"
                    )
                continue
        
        return LLMResponse(
            content="",
            parsed_json=None,
            tokens_used=0,
            model=models_to_try[0],
            error=f"All models failed. Last error: {last_error}"
        )
    
    def _parse_json_response(self, response: str) -> Optional[dict]:
        """Extract JSON from response (handles markdown blocks)"""
        # Try extracting from markdown block first
        json_match = re.search(r'```json\s*(\{.*?\})\s*```', response, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(1))
            except json.JSONDecodeError:
                pass
        
        # Try parsing entire response as JSON
        try:
            return json.loads(response)
        except json.JSONDecodeError:
            return None
```

### Why LiteLLM?
- ✅ Supports 100+ providers (OpenAI, Anthropic, Ollama, etc.)
- ✅ Automatic retry logic with exponential backoff
- ✅ Built-in cost tracking
- ✅ No need for custom provider implementations
- ✅ 1 line to switch models: `model="gpt-4o"` → `model="claude-3-5-sonnet"`

### Fallback Model Priority System

The system automatically tries models in priority order:

**Example fallback flow:**
1. Try `ollama/llama3.1:70b` (local, free, fast) ← **DEFAULT**
2. If fails → Try `gpt-4o-mini` (cheap, reliable)
3. If fails → Try `gpt-4o` (expensive, most capable)
4. If fails → Try `claude-3-5-sonnet-20241022` (alternative provider)

**Benefits:**
- 💰 **Cost optimization**: Use free local models first
- 🔄 **High availability**: Automatic failover if model unavailable
- 🛡️ **Resilience**: System keeps working even if one provider is down
- 📊 **Transparent**: Logs which model actually responded

**Usage:**
```python
# Auto-fallback enabled (tries all models in priority order)
response = llm_manager.call(prompt)  # Uses fallback_models list

# Specific model with fallback
response = llm_manager.call(prompt, model="gpt-4o")  # Tries gpt-4o, then fallbacks

# Disable fallback (use only specified model)
response = llm_manager.call(prompt, model="gpt-4o", use_fallback=False)
```

### Tool (src/tools/base.py)
Create abstract base class with:
- `execute(self, params: dict) -> ToolResult`: Execute tool
- `validate_params(self, params: dict) -> bool`: Validate parameters

ToolResult dataclass should have:
- `success: bool`
- `output: str`
- `error: Optional[str]`
- `execution_time: float`
- `tool_name: str`

## 3. Configuration System

### config_manager.py
Create ConfigManager class that:
- Loads all JSON configs from `config/` directory
- Validates required fields
- Provides getter methods: `get_llm_config()`, `get_safety_config()`, `get_authorized_targets()`
- Implements singleton pattern
- Raises clear errors if configs are missing or invalid

### Configuration Files

**config/llm_config.json:**
```json
{
  "default_model": "ollama/llama3.1:70b",
  "stateless_mode": true,
  "use_rag": true,
  "fallback_models": [
    "ollama/llama3.1:70b",
    "gpt-4o-mini",
    "gpt-4o",
    "claude-3-5-sonnet-20241022"
  ],
  "models": {
    "ollama/llama3.1:70b": {
      "provider": "ollama",
      "api_base": "http://localhost:11434",
      "temperature": 0.1,
      "max_tokens": 4000,
      "priority": 1
    },
    "gpt-4o-mini": {
      "provider": "openai",
      "api_key": "YOUR_OPENAI_API_KEY",
      "temperature": 0.1,
      "max_tokens": 2000,
      "priority": 2
    },
    "gpt-4o": {
      "provider": "openai",
      "api_key": "YOUR_OPENAI_API_KEY",
      "temperature": 0.1,
      "max_tokens": 2000,
      "priority": 3
    },
    "claude-3-5-sonnet-20241022": {
      "provider": "anthropic",
      "api_key": "YOUR_ANTHROPIC_API_KEY",
      "temperature": 0.1,
      "max_tokens": 2000,
      "priority": 4
    }
  },
  "safety": {
    "authorized_targets": ["192.168.79.128", "192.168.79.129"],
    "max_exploits_per_hour": 10,
    "business_hours_only": false,
    "require_approval_for": ["CRITICAL"]
  }
}
```

**config/authorized_targets.json:**
```json
{
  "targets": {
    "192.168.79.128": {
      "os": "linux",
      "ssh_user": "audit",
      "ssh_pass": "audit_pass",
      "winrm_user": null,
      "winrm_pass": null
    },
    "192.168.79.129": {
      "os": "windows",
      "ssh_user": null,
      "ssh_pass": null,
      "winrm_user": "audit",
      "winrm_pass": "audit_pass"
    }
  },
  "exploit_policies": {
    "max_sessions_per_target": 3,
    "allowed_payloads": ["cmd/unix/reverse_bash", "generic/shell_reverse_tcp"]
  }
}
```

**config/task_config.json:**
```json
{
  "verification": {
    "max_retries": 3,
    "require_json_output": true,
    "rag_context_k": 2
  },
  "report": {
    "include_raw_data": false,
    "formats": ["json", "markdown"],
    "sections": ["executive_summary", "verified_vulns", "false_positives", "recommendations"]
  }
}
```

## 4. RAG Foundation

### vector_store.py
Implement VectorStore class using ChromaDB:
- `__init__(self, collection_name: str, persist_directory: str)`
- `add_documents(self, documents: List[str], metadatas: List[dict], ids: List[str])`
- `query(self, query_text: str, k: int = 3) -> List[dict]`
- `get_by_id(self, doc_id: str) -> Optional[dict]`
- `delete_collection()`
- Use `sentence-transformers/all-MiniLM-L6-v2` for embeddings

### rag_manager.py
Implement RAGManager class:
- `__init__(self, session_id: str)`
- `add_verification_result(self, cve_id: str, verdict: str, confidence: int, evidence: List[str])`
- `add_tool_output(self, cve_id: str, tool_name: str, output: str)`
- `add_false_positive(self, cve_id: str, pattern: str)`
- `get_relevant_context(self, query: str, k: int = 3) -> List[dict]`
- `get_cve_context(self, cve_id: str) -> List[dict]`
- `get_session_summary() -> dict`

## 5. RAG-Augmented LLM Calls

Add RAG integration to LLMManager:

```python
def call_with_rag(self, prompt: str, cve_id: str, 
                 rag_manager: Optional['RAGManager'] = None,
                 model: Optional[str] = None) -> LLMResponse:
    """
    Call LLM with RAG context augmentation
    
    If RAG manager provided, inject relevant context into prompt
    """
    if rag_manager and self.config.get('use_rag', True):
        # Get relevant context from RAG
        context = rag_manager.get_relevant_context(
            query=f"Similar to {cve_id}",
            k=2
        )
        
        if context:
            context_str = self._format_rag_context(context)
            augmented_prompt = f"{context_str}\n\n{prompt}"
        else:
            augmented_prompt = prompt
    else:
        augmented_prompt = prompt
    
    # Call LLM via LiteLLM
    response = self.call(augmented_prompt, model=model)
    
    # Log call to RAG if available
    if rag_manager:
        rag_manager.add_llm_call(cve_id, prompt, response.content, model or self.default_model)
    
    return response

def _format_rag_context(self, context: List[dict]) -> str:
    """Format RAG context for prompt injection"""
    lines = ["[Previous findings and patterns:]"]
    for item in context:
        lines.append(f"- {item['content']}")
    return "\n".join(lines)
```

## 6. Logging System

### utils/logger.py
Create logging utilities:
- Console logger with color-coded levels (INFO=green, WARNING=yellow, ERROR=red)
- File logger that writes to `logs/cve_pentest.log`
- Audit logger for `logs/exploit_audit.log` (JSONL format, append-only)
- Function: `setup_logging(log_level: str = "INFO")`
- Function: `log_audit_event(event_type: str, data: dict)`

## 7. Dependencies

**requirements.txt:**
```
# LLM Integration (ONE library for all providers!)
litellm==1.49.3

# Security Tools
pymetasploit3==1.0.4
paramiko==3.4.0
requests==2.31.0

# RAG/Vector Store
chromadb==0.4.22
sentence-transformers==2.2.2

# CLI/UI
textual==0.44.1
tabulate==0.9.0
click==8.1.7

# Testing
pytest==7.4.3
pytest-cov==4.1.0
pytest-mock==3.12.0

# Utilities
pydantic==2.5.0
python-dotenv==1.0.0
colorama==0.4.6
tenacity==8.2.3
```

**setup.py:**
```python
from setuptools import setup, find_packages

setup(
    name="cve-pentest-cli",
    version="0.1.0",
    packages=find_packages(),
    install_requires=[
        # Read from requirements.txt
    ],
    entry_points={
        'console_scripts': [
            'cve-pentest-cli=src.cli:main',
        ],
    },
)
```

## 8. Basic CLI Entry Point

**src/cli.py (stub):**
```python
#!/usr/bin/env python3
"""CVE Pentest Automation CLI - Entry Point"""

def main():
    print("CVE Pentest CLI v0.1.0")
    print("Phase 1: Core infrastructure initialized")
    print("Run with --help for usage (coming in Phase 3)")

if __name__ == "__main__":
    main()
```

## 9. Basic Test

**tests/test_config.py:**
- Test ConfigManager loads all configs successfully
- Test ConfigManager raises error on missing config file
- Test ConfigManager validates required fields
- Test LLMManager can call LiteLLM with mock responses
- Test JSON extraction from markdown blocks
- Test VectorStore can initialize and add/query documents
</requirements>

<implementation>
## Step-by-Step Implementation Order

1. **Create project structure**: All directories and `__init__.py` files
2. **Implement base classes**: Start with abstract classes before concrete implementations
3. **Implement configuration system**: ConfigManager must work before anything else
4. **Implement logging**: Needed for debugging subsequent components
5. **Implement RAG foundation**: VectorStore then RAGManager
6. **Implement LLM providers**: Base class, then concrete providers, then manager
7. **Create configuration files**: With placeholder API keys
8. **Create dependencies file**: requirements.txt and setup.py
9. **Create CLI stub**: Basic entry point
10. **Write basic tests**: Verify core infrastructure works

## Code Quality Standards

- Use type hints everywhere: `def function(param: str) -> dict:`
- Use dataclasses for data structures (LLMResponse, ToolResult, etc.)
- Add docstrings to all classes and public methods (Google style)
- Use `pathlib.Path` for file operations, not string concatenation
- Handle errors gracefully with try/except and clear error messages
- Use f-strings for string formatting
- Follow PEP 8 style guide
- Add `# TODO` comments for features to be implemented in later phases

## What NOT to Implement Yet

- DO NOT implement actual tool execution (nmap, Metasploit) - that's Phase 5
- DO NOT implement Nessus parsing - that's Phase 2
- DO NOT implement full CLI argument parsing - that's Phase 3
- DO NOT implement reporting - that's Phase 8
- DO NOT implement safety governor - that's Phase 6

Focus ONLY on the foundation: abstract classes, configuration, RAG infrastructure, and LLM provider framework.
</implementation>

<output>
Create all files with the structure above in `/home/jay/Auvap/AUVAP_LLM/`.

Key files to create:
- `./src/llm/llm_manager.py` - LiteLLM wrapper (unified interface for all providers)
- `./src/rag/vector_store.py` - ChromaDB wrapper
- `./src/rag/rag_manager.py` - RAG session manager
- `./src/tools/base.py` - Tool abstract class
- `./src/config/config_manager.py` - Configuration loader
- `./src/utils/logger.py` - Logging utilities
- `./src/cli.py` - CLI entry point stub
- `./config/llm_config.json` - LLM configuration
- `./config/authorized_targets.json` - Target whitelist
- `./config/task_config.json` - Task configuration
- `./requirements.txt` - Python dependencies
- `./setup.py` - Package setup
- `./tests/test_config.py` - Basic configuration tests
- `./README.md` - Project overview (brief, will expand in Phase 10)
- `./.gitignore` - Git ignore patterns
</output>

<verification>
After implementation, verify the following:

1. **Directory structure exists**: Run `tree -L 3` (or equivalent) to verify all directories
2. **Imports work**: Run `python -c "from src.config.config_manager import ConfigManager; print('OK')"`
3. **Configuration loads**: Run `python -c "from src.config.config_manager import ConfigManager; cm = ConfigManager(); print(cm.get_llm_config()['default_model'])"`
4. **VectorStore initializes**: Run `python -c "from src.rag.vector_store import VectorStore; vs = VectorStore('test', 'config/rag_db'); print('OK')"`
5. **LLM manager works**: Run `python -c "from src.llm.llm_manager import LLMManager; print('OK')"`
6. **CLI runs**: Run `python src/cli.py` and verify it prints version message
7. **Tests pass**: Run `pytest tests/test_config.py -v` and ensure all tests pass
8. **No syntax errors**: Run `python -m py_compile src/**/*.py` to check all files compile

If all verifications pass, Phase 1 is complete and ready for Phase 2 (Parsing & Enrichment).
</verification>

<success_criteria>
- [ ] All directories and `__init__.py` files created
- [ ] LLMManager using LiteLLM for unified interface (all providers supported!)
- [ ] **Fallback model system** implemented (tries models in priority order)
- [ ] **Local Ollama model** set as default (cost optimization)
- [ ] Priority-based model configuration with fallback list
- [ ] LLMResponse dataclass with JSON parsing
- [ ] Tool abstract base class implemented
- [ ] ConfigManager loads and validates all three config files
- [ ] VectorStore can initialize ChromaDB and perform basic operations
- [ ] RAGManager can add documents and query them
- [ ] Logging system writes to both console and files
- [ ] Audit logging writes JSONL format
- [ ] CLI entry point runs without errors
- [ ] Basic tests pass (at least 5 test cases)
- [ ] All Python files have no syntax errors
- [ ] Type hints present on all function signatures
- [ ] Docstrings present on all public classes/methods
</success_criteria>

<notes>
## Important Considerations

**Security:**
- Mark `config/authorized_targets.json` with chmod 600 after creation
- Add `config/*.json` to .gitignore to prevent committing credentials
- API keys in config files should be placeholders ("YOUR_API_KEY_HERE")

**Model Priority Configuration:**
- `default_model`: Primary model to use (set to local Ollama for cost savings)
- `fallback_models`: Array of models to try in order (priority 1 → N)
- `priority` field in each model: Used for sorting/display (1 = highest priority)
- Local models (Ollama) should have priority 1 for free inference
- Cloud models ordered by cost: gpt-4o-mini (cheap) → gpt-4o (expensive)

**ChromaDB Setup:**
- ChromaDB will auto-create `config/rag_db/` directory on first run
- Use ephemeral client for testing, persistent for production
- Embedding model will download automatically on first use (~80MB)

**Error Handling:**
- ConfigManager should raise `FileNotFoundError` with clear message if config missing
- LLM providers should raise `ValueError` on invalid API keys
- VectorStore should raise `ConnectionError` if ChromaDB fails to initialize

**For AI Agent:**
This is the foundation phase. All subsequent phases depend on this infrastructure being solid. Take time to implement proper error handling and logging - it will save debugging time later.

Focus on clean abstractions: other phases will extend these base classes without modifying them. Think "Open/Closed Principle" - open for extension, closed for modification.
</notes>
