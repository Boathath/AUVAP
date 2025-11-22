# Phase 4: LLM Integration

<objective>
Implement the LLM integration layer with provider implementations, RAG-augmented prompting, and specialized prompt templates for CVE verification. This phase enables AI-driven exploitation planning and result evaluation.

This is Phase 4 of 10, building on the CLI from Phase 3, parsing from Phase 2, and core infrastructure from Phase 1.
</objective>

<context>
The CVE verification workflow relies on LLMs to:
1. Generate exploitation plans for each CVE
2. Evaluate tool execution results
3. Determine vulnerability verdicts (EXPLOITED/CONFIRMED/FALSE_POSITIVE)
4. Generate professional reports

This phase completes the LLM integration started in Phase 1, adding RAG augmentation and task-specific prompt templates.

The project is located at `/home/jay/Auvap/AUVAP_LLM/`.
</context>

<requirements>
## 1. LLM Integration is Already Done! ✅

**Good news**: Phase 1 already implemented LLMManager using **LiteLLM**, which provides unified access to 100+ LLM providers. No need for custom provider implementations!

### What LiteLLM Provides:

✅ **Single interface** for OpenAI, Anthropic, Ollama, Google, Cohere, etc.  
✅ **Automatic retries** with exponential backoff  
✅ **Cost tracking** built-in  
✅ **Streaming** support  
✅ **Fallback logic** (try multiple models)  
✅ **Environment variable** support for API keys  

### Using LiteLLM in the Project:

The LLMManager from Phase 1 already handles:
- Stateless calls: `llm_manager.call(prompt, model="gpt-4o")`
- Stateful calls: `llm_manager.call_with_history(messages, model="claude-sonnet")`
- JSON parsing from responses
- RAG context augmentation

**No additional provider implementations needed!** 🎉

## 2. Enhanced LLM Manager with RAG Integration

Update `src/llm/llm_manager.py` to add RAG augmentation:

```python
# Add this method to the existing LLMManager from Phase 1

def call_with_rag(self, 
                 prompt: str,
                 cve_id: str,
                 model: Optional[str] = None,
                 rag_manager: Optional['RAGManager'] = None) -> LLMResponse:
    """
    Call LLM with RAG context augmentation
    
    Injects relevant historical context before calling LiteLLM
    """
    if rag_manager and self.config.get('use_rag', True):
        # Get relevant context from RAG
        context = rag_manager.get_relevant_context(
            query=f"Similar to {cve_id}",
            k=self.config.get('rag_context_k', 2)
        )
        
        if context:
            context_str = self._format_rag_context(context)
            augmented_prompt = f"{context_str}\n\n{prompt}"
            self.logger.info(f"Augmented prompt with {len(context)} RAG contexts")
        else:
            augmented_prompt = prompt
    else:
        augmented_prompt = prompt
    
    # Call LiteLLM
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

### Why This Is Better:
- LiteLLM handles ALL provider differences (OpenAI vs Anthropic vs Ollama)
- Just focus on RAG augmentation logic
- Switch models with one parameter: `model="gpt-4o"` → `model="claude-sonnet"`

## 3. Prompt Templates

Create `src/llm/prompts.py`:

```python
class PromptTemplates:
    """Task-specific prompt templates"""
    
    @staticmethod
    def plan_exploitation(cve: CVECandidate) -> str:
        """Generate exploitation plan prompt"""
        return f"""You are a penetration tester. Verify CVE {cve.cve_id} on {cve.get_target_string()}.

Service: {cve.service} {cve.version or '(version unknown)'}
CVSS: {cve.cvss_score or 'N/A'}
Severity: {cve.severity or 'UNKNOWN'}
Description: {cve.description or 'No description'}

Available tools:
- nmap_scan: Verify service version and detect vulnerabilities
- metasploit_exploit: Execute Metasploit exploit module
- patch_check: Check if patch is installed via SSH/WinRM

Your task: Choose the BEST tool to verify this vulnerability and provide parameters.

Return ONLY valid JSON (no explanation):
{{
  "tool": "tool_name",
  "params": {{"target": "{cve.target}", "port": {cve.port}, ...}},
  "rationale": "Why this tool and approach",
  "expected_result": "What output indicates vulnerability"
}}

Choose wisely. Consider:
- Reliability of detection method
- Risk of false positives
- Least invasive approach first (nmap before metasploit)
"""
    
    @staticmethod
    def evaluate_result(cve: CVECandidate, tool_name: str, 
                       tool_output: str, expected_result: str) -> str:
        """Evaluate tool execution result prompt"""
        return f"""Evaluate if {cve.cve_id} is exploitable based on tool execution.

CVE: {cve.cve_id}
Target: {cve.get_target_string()}
Service: {cve.service} {cve.version or ''}
Description: {cve.description or 'No description'}

Tool executed: {tool_name}
Expected result: {expected_result}

Actual output:
{tool_output}

Analyze the output and determine:
1. Does the output indicate the vulnerability exists?
2. Is this a true positive or false positive?
3. What evidence supports your conclusion?

Return ONLY valid JSON:
{{
  "verdict": "EXPLOITED|CONFIRMED|FALSE_POSITIVE",
  "confidence": 0-100,
  "evidence": ["specific observation 1", "observation 2", "..."]
}}

Verdict definitions:
- EXPLOITED: Successfully exploited (e.g., shell obtained, RCE confirmed)
- CONFIRMED: Vulnerability confirmed but not fully exploited (e.g., service version vulnerable, but no shell)
- FALSE_POSITIVE: Vulnerability does not exist (patch installed, wrong version, compensating controls)

Be conservative. Consider:
- Does output match expected vulnerable behavior?
- Are there compensating controls (firewall, IPS)?
- Is version check alone reliable?
"""
    
    @staticmethod
    def generate_report(results: List[dict]) -> str:
        """Generate final report prompt"""
        results_json = json.dumps(results, indent=2)
        
        return f"""Generate a professional penetration test report from these CVE verification results:

{results_json}

Include these sections:

1. Executive Summary
   - Total CVEs tested
   - Successfully exploited vulnerabilities
   - Confirmed vulnerabilities
   - False positives
   - Overall risk assessment

2. Verified Vulnerabilities
   - For each EXPLOITED/CONFIRMED CVE:
     - CVE ID and CVSS score
     - Target and service
     - Exploitation method
     - Evidence
     - Risk level

3. False Positives
   - List CVEs marked as false positives
   - Brief reason for each

4. Exploitation Details
   - Tools and modules used
   - Sessions established
   - Exploitation timeline

5. Recommendations
   - Prioritized patching list
   - Compensating controls
   - Remediation steps

Format as professional markdown. Be concise but thorough.
Use tables where appropriate. Include severity indicators.
"""
    
    @staticmethod
    def summarize_session(session_summary: dict) -> str:
        """Summarize RAG session prompt"""
        return f"""Analyze this penetration testing session and provide insights:

Session data:
- CVEs processed: {session_summary.get('total_cves', 0)}
- Exploited: {session_summary.get('exploited_count', 0)}
- Confirmed: {session_summary.get('confirmed_count', 0)}
- False Positives: {session_summary.get('false_positive_count', 0)}
- Tools used: {', '.join(session_summary.get('tools_used', []))}

Provide:
1. Pattern analysis (common false positives, effective tools)
2. Success rate by service type
3. Recommendations for future testing
4. Areas for improvement

Return markdown-formatted analysis.
"""
```

## 4. Update RAG Manager for LLM Calls

Add to `src/rag/rag_manager.py`:

```python
def add_llm_call(self, cve_id: str, prompt: str, response: str, model: str):
    """Log LLM call to RAG for audit and learning"""
    content = f"LLM call for {cve_id} using {model}"
    metadata = {
        "type": "llm_call",
        "cve_id": cve_id,
        "model": model,
        "prompt_preview": prompt[:200],
        "response_preview": response[:200],
        "timestamp": datetime.now().isoformat()
    }
    self.vector_store.add_documents(
        documents=[content],
        metadatas=[metadata],
        ids=[f"llm_{cve_id}_{datetime.now().timestamp()}"]
    )

def get_llm_history(self, cve_id: str) -> List[dict]:
    """Get all LLM calls for a specific CVE"""
    all_docs = self.vector_store.query(cve_id, k=100)
    return [doc for doc in all_docs 
            if doc['metadata'].get('type') == 'llm_call']
```

## 5. Stateful vs Stateless Mode

Create `src/llm/session_manager.py`:

```python
class LLMSessionManager:
    """Manage stateful LLM conversations"""
    
    def __init__(self, llm_manager: LLMManager):
        self.llm_manager = llm_manager
        self.sessions = {}  # cve_id -> message history
        self.logger = logging.getLogger(__name__)
    
    def start_session(self, cve_id: str):
        """Start a new stateful session for a CVE"""
        self.sessions[cve_id] = []
        self.logger.info(f"Started session for {cve_id}")
    
    def add_message(self, cve_id: str, role: str, content: str):
        """Add message to session history"""
        if cve_id not in self.sessions:
            self.start_session(cve_id)
        
        self.sessions[cve_id].append({
            "role": role,
            "content": content
        })
    
    def call_with_history(self, cve_id: str, user_message: str,
                         model_name: Optional[str] = None) -> LLMResponse:
        """Call LLM with conversation history"""
        if cve_id not in self.sessions:
            self.start_session(cve_id)
        
        # Add user message to history
        self.add_message(cve_id, "user", user_message)
        
        # Get provider and call with history
        provider = self.llm_manager.get_provider(model_name)
        response = provider.call_with_history(self.sessions[cve_id])
        
        # Add assistant response to history
        if response.content:
            self.add_message(cve_id, "assistant", response.content)
        
        return response
    
    def clear_session(self, cve_id: str):
        """Clear session history"""
        if cve_id in self.sessions:
            del self.sessions[cve_id]
            self.logger.info(f"Cleared session for {cve_id}")
```

## 6. Integration Helper

Create `src/llm/__init__.py`:

```python
def create_llm_manager(config_path: Optional[Path] = None) -> LLMManager:
    """Factory function to create LLM manager"""
    from src.config.config_manager import ConfigManager
    
    config_manager = ConfigManager(config_path)
    return LLMManager(config_manager)

def verify_cve_with_llm(cve: CVECandidate, 
                       llm_manager: LLMManager,
                       rag_manager: Optional['RAGManager'] = None,
                       model_name: Optional[str] = None) -> dict:
    """
    High-level function to verify CVE using LLM
    
    Returns:
        Exploitation plan dict
    """
    prompt = PromptTemplates.plan_exploitation(cve)
    response = llm_manager.call_with_rag(
        prompt=prompt,
        cve_id=cve.cve_id,
        model_name=model_name,
        rag_manager=rag_manager
    )
    
    if response.error:
        raise ValueError(f"LLM call failed: {response.error}")
    
    if not response.parsed_json:
        raise ValueError("LLM did not return valid JSON")
    
    return response.parsed_json
```

## 7. Testing

Create `tests/test_llm_integration.py`:

```python
def test_openai_provider_call():
    """Test OpenAI provider with mock"""
    # Mock openai.ChatCompletion.create
    
def test_anthropic_provider_call():
    """Test Anthropic provider with mock"""
    
def test_json_extraction_from_markdown():
    """Test JSON extraction from markdown blocks"""
    response = '```json\n{"tool": "nmap"}\n```'
    # Test parse_json_response
    
def test_llm_manager_get_provider():
    """Test LLM manager provider factory"""
    
def test_llm_manager_rag_augmentation():
    """Test prompt augmentation with RAG context"""
    
def test_prompt_templates():
    """Test all prompt template functions"""
    cve = CVECandidate(
        cve_id="CVE-2017-5638",
        target="192.168.1.1",
        port="8080",
        service="http"
    )
    prompt = PromptTemplates.plan_exploitation(cve)
    assert "CVE-2017-5638" in prompt
    assert "nmap_scan" in prompt
```

</requirements>

<implementation>
## Implementation Order

1. **Enhance LLM manager** - Add RAG augmentation to existing LiteLLM wrapper
2. **Create prompt templates** - Task-specific prompts (plan, evaluate, report)
3. **Update RAG manager** - Add LLM call logging
4. **Create session manager** - Stateful conversation support (if needed)
5. **Integration helpers** - High-level verification function
6. **Testing** - Mock LiteLLM calls, test JSON parsing, test RAG augmentation

## Key Considerations

- **Token efficiency**: Keep prompts concise but complete
- **JSON reliability**: Always validate parsed JSON has required fields
- **Error recovery**: Graceful degradation if LLM fails
- **RAG relevance**: Only inject RAG context if truly relevant
- **Cost tracking**: Log token usage for monitoring
</implementation>

<output>
Create/update these files in `/home/jay/Auvap/AUVAP_LLM/`:

- Update `./src/llm/llm_manager.py` - Add RAG augmentation (call_with_rag method)
- Create `./src/llm/prompts.py` - Prompt templates
- Create `./src/llm/session_manager.py` - Stateful sessions
- Update `./src/llm/__init__.py` - Integration helpers
- Update `./src/rag/rag_manager.py` - Add LLM call logging
- Create `./tests/test_llm_integration.py` - LLM integration tests
- Update `./requirements.txt` - Add tenacity library

</output>

<verification>
After implementation, verify:

1. **Providers work**: Test each provider with mock responses
2. **JSON parsing works**: `python -c "from src.llm.openai_provider import OpenAIProvider; provider = OpenAIProvider('gpt-4o', 'test'); json_data = provider.parse_json_response('{\"key\": \"value\"}'); print(json_data)"`
3. **LLM manager works**: `python -c "from src.llm import create_llm_manager; manager = create_llm_manager(); print(manager)"`
4. **Prompts generate**: `python -c "from src.llm.prompts import PromptTemplates; from src.models.cve_candidate import CVECandidate; cve = CVECandidate('CVE-2017-5638', '192.168.1.1', '80', 'http'); print(PromptTemplates.plan_exploitation(cve)[:100])"`
5. **RAG integration works**: Test call_with_rag with mock RAG manager
6. **Tests pass**: `pytest tests/test_llm_integration.py -v`

If all verifications pass, Phase 4 is complete.
</verification>

<success_criteria>
- [ ] LLM manager enhanced with RAG augmentation (call_with_rag method)
- [ ] LiteLLM handles retries automatically (built-in)
- [ ] JSON extraction from markdown blocks and plain text works
- [ ] RAG-augmented prompting
- [ ] Three prompt templates (plan, evaluate, report)
- [ ] Session manager for stateful conversations
- [ ] LLM call logging to RAG
- [ ] Error handling for API failures
- [ ] Token usage tracking
- [ ] At least 8 test cases for LLM integration
- [ ] Integration helper function (verify_cve_with_llm)
</success_criteria>

<notes>
## API Key Management

For testing, use mock responses to avoid API costs. For production:
- Store API keys in `config/llm_config.json` (git-ignored)
- Or use environment variables: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`
- Add API key validation on provider initialization

## Prompt Engineering Tips

The prompts should:
1. Be specific about output format (JSON only)
2. Provide clear context (CVE details, available tools)
3. Set expectations (what indicates success)
4. Include reasoning guidance (consider compensating controls, false positives)

Test prompts with different models - they may respond differently to formatting.

## For AI Agent

LLM integration is critical for the entire system. Focus on:
- **Robust JSON parsing**: Real LLMs sometimes wrap JSON in markdown or add explanations
- **Clear error messages**: Distinguish between API errors, parsing errors, and logic errors
- **Graceful degradation**: If LLM fails, system should still function (maybe with manual input)

The prompt templates will evolve based on real-world testing. These are starting points - they may need refinement after Phase 7 integration testing.
</notes>
