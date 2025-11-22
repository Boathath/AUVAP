# Architecture Documentation

System design and technical architecture of the CVE Pentest Automation CLI.

## Table of Contents

1. [System Overview](#system-overview)
2. [Component Architecture](#component-architecture)
3. [Data Flow](#data-flow)
4. [LLM Integration](#llm-integration)
5. [RAG System Design](#rag-system-design)
6. [Safety Mechanisms](#safety-mechanisms)
7. [Tool Execution Flow](#tool-execution-flow)
8. [Extension Points](#extension-points)
9. [Performance Considerations](#performance-considerations)
10. [Security Architecture](#security-architecture)

## System Overview

The CVE Pentest Automation CLI is a modular system that combines traditional security tools with AI-powered decision-making to automate vulnerability verification.

### High-Level Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                        CLI Interface                          │
│  (arg_parser, interactive_selector, tui_selector)             │
└────────────────────────────┬─────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────┐
│                      Input Processing                         │
│                                                                │
│  ┌─────────────┐    ┌─────────────┐    ┌──────────────┐     │
│  │   Parsers   │───▶│  Enrichers  │───▶│   Filters    │     │
│  │ Nessus/Nmap │    │     NVD     │    │  Selection   │     │
│  └─────────────┘    └─────────────┘    └──────────────┘     │
└────────────────────────────┬─────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────┐
│                        Core Pipeline                          │
│                                                                │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐   │
│  │   Planning   │───▶│  Execution   │───▶│  Evaluation  │   │
│  │  (LLM-based) │    │    (Tools)   │    │  (LLM-based) │   │
│  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘   │
│         │                    │                    │           │
│         └────────────────────┼────────────────────┘           │
│                              │                                │
│  ┌───────────────────────────▼──────────────────────────┐    │
│  │              Safety Governor                          │    │
│  │  (Target Auth, Rate Limiting, Audit Logging)         │    │
│  └───────────────────────────────────────────────────────┘    │
└────────────────────────────┬─────────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────────┐
│                      Output Generation                        │
│  (JSON Reporter, Markdown Reporter)                           │
└──────────────────────────────────────────────────────────────┘

                   Supporting Systems
┌─────────────────┐  ┌──────────────┐  ┌─────────────────┐
│   RAG Memory    │  │  LLM Manager │  │  Tool Executors │
│  (ChromaDB)     │  │  (LiteLLM)   │  │ Nmap/Metasploit │
└─────────────────┘  └──────────────┘  └─────────────────┘
```

### Design Principles

1. **Modularity**: Each component has a single, well-defined responsibility
2. **Safety-First**: Multiple layers of safety controls prevent unauthorized actions
3. **LLM-Agnostic**: Supports multiple LLM providers through unified interface
4. **Extensibility**: Easy to add new tools, parsers, and LLM providers
5. **Observability**: Comprehensive logging and audit trails

## Component Architecture

### 1. CLI Layer (`src/cli/`)

Handles user interaction and argument parsing.

**Components:**

- **ArgumentParser** (`arg_parser.py`)
  - Parses command-line arguments
  - Validates input
  - Provides help text
  
- **InteractiveCLISelector** (`interactive_selector.py`)
  - Text-based CVE selection
  - Simple number-based interface
  
- **TUISelector** (`tui_selector.py`)
  - Full-screen terminal UI using Textual
  - Rich interactive experience
  
- **CVEFilter** (`filters.py`)
  - Applies filtering criteria
  - Supports multiple filter types

**Key Interfaces:**

```python
class ArgumentParser:
    def parse_args(self, args=None) -> argparse.Namespace
    def _validate_args(self, args) -> None

class InteractiveCLISelector:
    def select_cves(self, cves: List[CVECandidate]) -> List[CVECandidate]

class TUISelector:
    def run(self, cves: List[CVECandidate]) -> List[CVECandidate]
```

### 2. Parsing Layer (`src/parsers/`)

Converts scan files into structured CVE candidates.

**Components:**

- **NessusParser** (`nessus_parser.py`)
  - Parses Nessus XML format
  - Extracts plugin-based vulnerabilities
  
- **NmapParser** (`nmap_parser.py`)
  - Parses Nmap XML format
  - Handles script output and vuln scripts
  
- **CVEMapper** (`cve_mapper.py`)
  - Maps plugin/script IDs to CVE IDs
  - Handles multiple CVEs per finding

**Data Model:**

```python
@dataclass
class CVECandidate:
    cve_id: str
    target_ip: str
    target_hostname: Optional[str]
    port: str
    service: str
    severity: str
    confidence: int
    description: str
    cvss_score: Optional[float]
    references: List[str]
```

### 3. Enrichment Layer (`src/enrichers/`)

Adds external data to CVE candidates.

**Components:**

- **NVDEnricher** (`nvd_enricher.py`)
  - Queries NVD API for CVE details
  - Caches results locally
  - Handles rate limiting

**Enrichment Data:**

- Full CVE description
- CVSS v2/v3 scores
- CWE classification
- Exploit availability
- Patch status

### 4. LLM Layer (`src/llm/`)

Manages AI interactions for planning and evaluation.

**Components:**

- **LLMManager** (`llm_manager.py`)
  - Unified interface to multiple LLM providers
  - Handles model fallback
  - Manages conversation state
  
- **SessionManager** (`session_manager.py`)
  - Maintains conversation history
  - Supports stateful and stateless modes
  
- **Prompts** (`prompts.py`)
  - Templated prompts for different tasks
  - System prompts and few-shot examples

**Key Operations:**

1. **Exploitation Planning**: Given CVE details, create exploitation plan
2. **Result Evaluation**: Analyze tool output to determine vulnerability status
3. **Risk Assessment**: Evaluate impact and exploitability
4. **Remediation Advice**: Suggest mitigation strategies

### 5. RAG Layer (`src/rag/`)

Provides memory and context retrieval.

**Components:**

- **RAGManager** (`rag_manager.py`)
  - High-level RAG operations
  - Stores and retrieves verification history
  
- **VectorStore** (`vector_store.py`)
  - ChromaDB wrapper
  - Vector similarity search

**Stored Information:**

- Past CVE verifications
- Successful exploitation techniques
- False positive patterns
- Tool output examples

**Query Process:**

```
CVE → Embed description → Search vector DB → Retrieve similar cases → 
Augment LLM prompt → Get contextualized response
```

### 6. Safety Layer (`src/safety/`)

Enforces security and operational controls.

**Components:**

- **SafetyGovernor** (`safety_governor.py`)
  - Target authorization checks
  - Business hours enforcement
  - Approval workflows
  
- **RateLimiter** (`rate_limiter.py`)
  - Per-hour exploitation limits
  - Per-target limits
  - API rate limiting

**Safety Checks:**

```python
class SafetyGovernor:
    def authorize_target(self, ip: str) -> bool
    def check_rate_limit(self) -> bool
    def require_approval(self, severity: str) -> bool
    def audit_log(self, action: dict) -> None
```

### 7. Tool Layer (`src/tools/`)

Executes security tools and parses results.

**Components:**

- **BaseTool** (`base.py`)
  - Abstract base for all tools
  - Standard interface
  
- **NmapTool** (`nmap_tool.py`)
  - Runs Nmap scans
  - Parses output
  
- **MetasploitTool** (`metasploit_tool.py`)
  - Executes Metasploit modules
  - Handles RPC communication
  
- **PatchChecker** (`patch_checker.py`)
  - Checks patch status via SSH/WinRM
  - Verifies system configuration
  
- **ToolExecutor** (`tool_executor.py`)
  - Orchestrates tool execution
  - Handles timeouts and errors

**Tool Interface:**

```python
class BaseTool(ABC):
    @abstractmethod
    def execute(self, params: dict) -> ToolResult
    
    @abstractmethod
    def parse_output(self, output: str) -> dict

@dataclass
class ToolResult:
    tool_name: str
    success: bool
    output: str
    parsed_data: dict
    execution_time: float
    error: Optional[str]
```

### 8. Pipeline Layer (`src/pipeline/`)

Orchestrates the verification workflow.

**Components:**

- **PentestPipeline** (`pentest_pipeline.py`)
  - Main orchestration logic
  - Parallel execution support
  
- **CVEVerifier** (`cve_verifier.py`)
  - Verifies a single CVE
  - Coordinates LLM, tools, and safety checks

**Verification Flow:**

```
1. CVE Selection
2. Safety Check (target authorization)
3. LLM Planning (exploitation strategy)
4. Rate Limit Check
5. Tool Execution (based on LLM plan)
6. Result Collection
7. LLM Evaluation (analyze results)
8. Audit Logging
9. Report Generation
```

### 9. Reporting Layer (`src/reporting/`)

Generates structured outputs.

**Components:**

- **ReportGenerator** (`report_generator.py`)
  - Coordinates report creation
  - Handles multiple formats
  
- **JSONReporter** (`json_reporter.py`)
  - Generates JSON reports
  - Structured data for automation
  
- **MarkdownReporter** (`markdown_reporter.py`)
  - Generates Markdown reports
  - Human-readable format

### 10. Configuration Layer (`src/config/`)

Manages system configuration.

**Components:**

- **ConfigManager** (`config_manager.py`)
  - Loads and validates configuration
  - Provides typed access to settings

### 11. Utilities (`src/utils/`)

Shared utility functions.

**Components:**

- **Logger** (`logger.py`)
  - Multi-channel logging (console, file, audit)
  - Structured logging
  
- **Display** (`display.py`)
  - Rich terminal formatting
  - Table display

## Data Flow

### End-to-End Verification Flow

```
1. USER INPUT
   └─▶ Scan file + CLI arguments

2. PARSING
   └─▶ Nessus/Nmap XML → List[CVECandidate]

3. ENRICHMENT
   └─▶ CVECandidate + NVD data → Enriched CVECandidate

4. FILTERING
   └─▶ Filter by severity, target, service, etc.

5. SELECTION
   └─▶ User selects CVEs (interactive/TUI/auto)

6. VERIFICATION (per CVE)
   ├─▶ Safety Check
   │   ├─▶ Target authorized?
   │   ├─▶ Rate limit OK?
   │   └─▶ Approval needed?
   │
   ├─▶ LLM Planning
   │   ├─▶ Retrieve RAG context
   │   ├─▶ Generate exploitation plan
   │   └─▶ Select tools and parameters
   │
   ├─▶ Tool Execution
   │   ├─▶ Execute tools in sequence
   │   ├─▶ Collect outputs
   │   └─▶ Handle errors/timeouts
   │
   ├─▶ LLM Evaluation
   │   ├─▶ Analyze tool outputs
   │   ├─▶ Determine vulnerability status
   │   └─▶ Assess confidence
   │
   └─▶ Audit Logging
       └─▶ Log all actions to audit trail

7. REPORTING
   └─▶ Generate JSON and/or Markdown report

8. OUTPUT
   └─▶ Report files + console summary
```

### Data Structures

**CVE Candidate:**
```python
CVECandidate(
    cve_id="CVE-2021-34527",
    target_ip="192.168.1.100",
    target_hostname="test-server",
    port="445",
    service="microsoft-ds",
    severity="CRITICAL",
    confidence=95,
    description="Windows Print Spooler RCE",
    cvss_score=9.8,
    references=["https://nvd.nist.gov/..."]
)
```

**Verification Result:**
```python
VerificationResult(
    cve=cve_candidate,
    status="VULNERABLE",  # VULNERABLE, NOT_VULNERABLE, INCONCLUSIVE
    confidence="HIGH",     # LOW, MEDIUM, HIGH
    llm_analysis={
        "exploitation_plan": "...",
        "risk_assessment": "...",
        "recommendations": "..."
    },
    tools_used=[
        ToolResult(...),
        ToolResult(...)
    ],
    execution_time=127.3,
    timestamp="2025-01-22T15:30:45Z"
)
```

## LLM Integration

### Multi-Provider Support

The system uses LiteLLM for unified access to multiple providers:

```
┌──────────────┐
│ LLMManager   │
└──────┬───────┘
       │
       ▼
┌──────────────┐
│  LiteLLM     │
└──────┬───────┘
       │
       ├─▶ OpenAI (GPT-4, GPT-4o-mini)
       ├─▶ Anthropic (Claude-3.5-Sonnet)
       └─▶ Ollama (Local models)
```

### Fallback Strategy

```python
1. Try default_model
2. If fails → Try fallback_models[0]
3. If fails → Try fallback_models[1]
4. ...
5. If all fail → Return error
```

### Prompt Engineering

**System Prompt Structure:**
```
You are a penetration testing expert specializing in CVE exploitation.

Your task: [TASK_DESCRIPTION]

Context:
- Target: [TARGET_IP]:[PORT]
- Service: [SERVICE]
- CVE: [CVE_ID]
- Description: [CVE_DESCRIPTION]

[RAG_CONTEXT if available]

Instructions:
[TASK_SPECIFIC_INSTRUCTIONS]

Output format:
[EXPECTED_FORMAT]
```

**Key Prompts:**

1. **Exploitation Planning**
   - Input: CVE details, target info
   - Output: Step-by-step plan, tools to use

2. **Result Evaluation**
   - Input: Tool outputs
   - Output: Vulnerability status, confidence, reasoning

3. **Risk Assessment**
   - Input: Verification results
   - Output: Impact analysis, exploitability rating

## RAG System Design

### Vector Database

Uses ChromaDB for vector storage:

```
Collection: "cve_verifications"
├─ Documents: Past verification attempts
├─ Embeddings: Vector representations
└─ Metadata: CVE ID, target, success, timestamp
```

### Embedding Strategy

```python
Document = {
    "cve_id": "CVE-2021-34527",
    "target": "192.168.1.100:445",
    "service": "microsoft-ds",
    "verification_result": "VULNERABLE",
    "tools_used": ["nmap", "metasploit"],
    "exploitation_details": "...",
    "tool_outputs": "...",
    "success": True,
    "timestamp": "2025-01-22T15:30:45Z"
}

Embedding ← embed(f"{cve_id} {service} {verification_result} {exploitation_details}")
```

### Retrieval Process

```python
def get_context(cve: CVECandidate) -> List[Document]:
    query = f"{cve.cve_id} {cve.service} exploitation"
    results = vector_store.search(query, k=3)
    return results
```

### Learning Loop

```
Verification → Store result → Update vectors →
Available for future verifications → Improved planning
```

## Safety Mechanisms

### Multi-Layer Defense

```
Layer 1: Target Authorization
└─▶ Check IP against whitelist

Layer 2: Rate Limiting
└─▶ Check exploits per hour

Layer 3: Business Hours (optional)
└─▶ Check time of day

Layer 4: Approval Gates
└─▶ Require manual approval for CRITICAL

Layer 5: Audit Logging
└─▶ Log everything to audit trail
```

### Target Authorization

```python
def authorize_target(ip: str) -> bool:
    targets = load_authorized_targets()
    
    # Exact match
    if ip in [t["ip"] for t in targets]:
        return check_expiration(ip)
    
    # Subnet match
    for target in targets:
        if is_in_subnet(ip, target["ip"]):
            return check_expiration(target)
    
    return False
```

### Rate Limiting

```python
class RateLimiter:
    def __init__(self):
        self.hourly_limit = config["max_exploits_per_hour"]
        self.attempts = deque()
    
    def check_limit(self) -> bool:
        now = time.time()
        one_hour_ago = now - 3600
        
        # Remove old attempts
        while self.attempts and self.attempts[0] < one_hour_ago:
            self.attempts.popleft()
        
        return len(self.attempts) < self.hourly_limit
```

### Audit Logging

All actions logged in JSONL format:

```json
{
  "timestamp": "2025-01-22T15:30:45Z",
  "action": "EXPLOIT_ATTEMPT",
  "cve_id": "CVE-2021-34527",
  "target": "192.168.1.100:445",
  "user": "security-team",
  "tools": ["metasploit"],
  "result": "VULNERABLE",
  "authorized": true
}
```

## Tool Execution Flow

### Sequential Execution

```
CVE → LLM Plan → Tool 1 → Tool 2 → ... → LLM Evaluation
```

### Tool Selection

LLM selects tools based on:
- CVE type (RCE, SQLi, XSS, etc.)
- Target service
- Available tools
- RAG context (what worked before)

### Execution Engine

```python
class ToolExecutor:
    def execute_plan(self, plan: ExploitationPlan) -> List[ToolResult]:
        results = []
        
        for step in plan.steps:
            tool = self.get_tool(step.tool_name)
            
            try:
                result = tool.execute(step.parameters)
                results.append(result)
                
                if result.success and step.stop_on_success:
                    break
                    
            except TimeoutError:
                results.append(ToolResult(error="Timeout"))
                
            except Exception as e:
                results.append(ToolResult(error=str(e)))
        
        return results
```

### Error Handling

- **Timeouts**: Configurable per tool
- **Failures**: Continue to next tool unless critical
- **Crashes**: Log error, mark verification as INCONCLUSIVE

## Extension Points

### Adding New LLM Providers

```python
# 1. Add to config/llm_config.json
{
  "models": {
    "gemini/gemini-pro": {
      "provider": "gemini",
      "api_key": "...",
      ...
    }
  }
}

# 2. LiteLLM handles the rest automatically
```

### Adding New Tools

```python
# 1. Create new tool class
from src.tools.base import BaseTool

class MyTool(BaseTool):
    def execute(self, params: dict) -> ToolResult:
        # Implementation
        pass
    
    def parse_output(self, output: str) -> dict:
        # Parse logic
        pass

# 2. Register in tool_executor.py
AVAILABLE_TOOLS = {
    "nmap": NmapTool,
    "metasploit": MetasploitTool,
    "mytool": MyTool,  # Add here
}
```

### Adding New Parsers

```python
# 1. Create parser class
from src.parsers.base import BaseParser

class MyScanner Parser(BaseParser):
    def parse(self, file_path: str) -> List[CVECandidate]:
        # Parse custom format
        pass

# 2. Add to parse_scan_file()
def parse_scan_file(path: Path) -> List[CVECandidate]:
    if path.suffix == ".custom":
        return MyScannerParser().parse(str(path))
    ...
```

### Adding New Report Formats

```python
# 1. Create reporter class
from src.reporting.base import BaseReporter

class HTMLReporter(BaseReporter):
    def generate(self, results: List[VerificationResult]) -> str:
        # Generate HTML
        pass

# 2. Register in report_generator.py
REPORTERS = {
    "json": JSONReporter,
    "markdown": MarkdownReporter,
    "html": HTMLReporter,  # Add here
}
```

## Performance Considerations

### Bottlenecks

1. **LLM API Calls**: 5-10 seconds per call
2. **Tool Execution**: 30-300 seconds per CVE
3. **NVD API**: 6 seconds per request (rate limited)

### Optimization Strategies

1. **Parallel Processing**: Use `--parallel N` for concurrent CVE verification
2. **Caching**: NVD results cached locally, RAG stores past verifications
3. **Stateless Mode**: Disable conversation history for faster responses
4. **Local LLMs**: Use Ollama for no API latency (but requires more RAM)

### Resource Usage

- **Memory**: 
  - Base: 200-500 MB
  - With RAG: +500 MB
  - With local LLM: +8-16 GB
  
- **CPU**: Varies by tool execution and LLM inference
- **Network**: ~1-5 MB per CVE (NVD, LLM APIs)

## Security Architecture

### Threat Model

**Threats:**
1. Unauthorized target testing
2. Accidental production exploitation
3. API key exposure
4. Privilege escalation via tools
5. Information disclosure in logs

**Mitigations:**
1. Target whitelist with expiration
2. Rate limiting and approval gates
3. Encrypted config storage (user responsibility)
4. Run as unprivileged user
5. Sanitize logs, audit trail

### Secure Deployment

```
┌─────────────────────────────────────────────┐
│  Dedicated User (cvepentest)                 │
│  ├─ Limited sudo for metasploit              │
│  ├─ No shell access                          │
│  └─ Restricted network access                │
└─────────────────────────────────────────────┘

┌─────────────────────────────────────────────┐
│  Configuration Files                         │
│  ├─ Permissions: 600 (owner read/write only) │
│  ├─ Encrypted at rest (optional)             │
│  └─ Never in version control                 │
└─────────────────────────────────────────────┘

┌─────────────────────────────────────────────┐
│  Network Segmentation                        │
│  ├─ Firewall rules: Only authorized targets  │
│  ├─ No internet access for tool processes    │
│  └─ Isolated test network (ideal)            │
└─────────────────────────────────────────────┘

┌─────────────────────────────────────────────┐
│  Audit Trail                                 │
│  ├─ Tamper-evident logging                   │
│  ├─ Forward to SIEM                          │
│  └─ Regular review process                   │
└─────────────────────────────────────────────┘
```

### Principle of Least Privilege

- **File System**: Only write to logs/, reports/, config/rag_db/
- **Network**: Only connect to authorized targets and LLM APIs
- **Processes**: Drop privileges after tool execution
- **APIs**: Use read-only API keys where possible

---

**Related Documentation:**
- [User Guide](USER_GUIDE.md)
- [Deployment Guide](DEPLOYMENT.md)
- [Contributing Guidelines](CONTRIBUTING.md)
