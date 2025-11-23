# AUVAP LLM - Automated Vulnerability Verification Pipeline

**AI-powered CVE verification and penetration testing automation**

## Overview

AUVAP LLM is an advanced vulnerability verification system that combines artificial intelligence with traditional security tools to automate the penetration testing workflow. The system intelligently:

1. **Parses** Nessus and Nmap scan files to extract vulnerability candidates
2. **Enriches** findings with comprehensive NVD vulnerability data
3. **Plans** exploitation strategies using Large Language Models (OpenAI, Claude, Ollama)
4. **Executes** security tools through a unified tool executor (Nmap, Metasploit)
5. **Evaluates** results with AI-powered analysis and RAG memory system
6. **Generates** professional reports in JSON and Markdown formats

This tool bridges the gap between automated scanning and manual verification, dramatically reducing the time security professionals spend on routine validation tasks while maintaining high accuracy through intelligent decision-making.

## Key Features

- **Multi-LLM Support**: OpenAI GPT-4, Anthropic Claude, local models via Ollama
- **RAG Memory System**: Learns from past verifications and applies historical knowledge
- **Comprehensive Safety**: Target whitelisting, rate limiting, audit logging
- **Professional Reports**: Structured JSON and human-readable Markdown formats
- **Interactive Selection**: CLI prompts and full-screen TUI for CVE selection
- **Tool Integration**: Seamless integration with Nmap, Metasploit, and remote access tools
- **Intelligent Filtering**: Filter by severity, confidence, target, service, or custom criteria
- **Parallel Processing**: Process multiple CVEs concurrently for faster results

## Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/auvap-llm.git
cd auvap-llm

# Run the automated installation script
./scripts/install.sh

# Activate the virtual environment
source venv/bin/activate
```

The installation script automatically:
- Checks system requirements (Ubuntu/Debian, Python 3.11+)
- Installs system dependencies (nmap, postgresql, metasploit-framework)
- Creates Python virtual environment
- Installs Python dependencies from requirements.txt
- Sets up Metasploit database and RPC daemon
- Creates necessary directories (logs/, reports/, config/rag_db/)
- Copies configuration file templates

### Configuration

```bash
# Edit configuration files (created during installation)
nano config/llm_config.json          # Add your LLM API keys
nano config/authorized_targets.json  # Add authorized test targets
nano config/task_config.json         # Configure tool settings
```

Required API keys (choose one or more):
- OpenAI API key for GPT models
- Anthropic API key for Claude models
- Local Ollama installation for self-hosted models

### Basic Usage

```bash
# Direct pipeline execution (recommended)
python run_pipeline.py

# Manual pipeline execution with custom scan file
python -c "
from pathlib import Path
from src.config.config_manager import ConfigManager
from src.parsers.nessus_parser import NessusParser
from src.parsers.cve_mapper import CVEMapper
from src.pipeline.pentest_pipeline import PentestPipeline
from src.reporting.report_generator import ReportGenerator

# Initialize components
config_manager = ConfigManager()
cve_mapper = CVEMapper()
parser = NessusParser(cve_mapper)

# Parse your scan file
cves = parser.parse_file(Path('input/scans/your_scan.nessus'))

# Execute pipeline
pipeline = PentestPipeline(config_manager, dry_run=True, use_rag=True)
results = pipeline.execute(cves, max_cves=5)

# Generate report
report_gen = ReportGenerator()
report_paths = report_gen.generate_report(results, {}, format='both')
print(f'Reports saved to: {report_paths}')
"
```

## Testing

The project is configured for comprehensive testing with pytest. Test directories are structured but tests need to be created.

### Test Structure
```bash
tests/
├── unit/           # Unit tests for individual components
├── integration/    # Integration tests for component interaction
└── performance/    # Performance benchmarks
```

### Running Tests

#### Development Testing
```bash
# Run all tests for development (coverage reported but not enforced)
./scripts/run_tests.sh

# Run pytest directly with coverage
pytest -v --cov=src --cov-report=html --cov-report=term-missing

# Run specific test categories (when tests exist)
pytest tests/unit/ -v                    # Unit tests only
pytest tests/integration/ -v             # Integration tests only
pytest tests/performance/ -v --benchmark-only  # Performance benchmarks
```

#### CI/Coverage Enforcement
```bash
# Run tests with strict coverage requirements (for CI/CD)
./scripts/run_tests_with_coverage.sh

# Or manually enforce coverage
pytest -v --cov=src --cov-fail-under=80
```

#### Single Test Development
```bash
# Run individual tests without coverage failures
pytest tests/unit/test_config.py::TestConfigManager::test_singleton_pattern -v

# Run with coverage (won't fail build, just reports)
pytest tests/unit/test_config.py -v --cov=src --cov-report=term-missing
```

### Coverage Reports
- HTML coverage report: `htmlcov/index.html`
- Terminal coverage: Use `--cov-report=term-missing` flag
- CI requirement: 80% minimum coverage

### Test Configuration
- Test configuration in `pytest.ini`
- Coverage settings and markers defined
- Development mode doesn't enforce coverage to prevent debugging loops
- Use `scripts/run_tests_with_coverage.sh` for CI environments

**Note**: Test files need to be created. The framework is ready but tests are not yet implemented.

## Project Structure

```
auvap-llm/
├── src/                          # Main source code
│   ├── config/                   # Configuration management
│   │   └── config_manager.py     # Singleton configuration handler
│   ├── enrichers/                # Data enrichment modules
│   │   └── nvd_enricher.py      # NVD vulnerability data fetcher
│   ├── llm/                      # LLM integration
│   │   ├── llm_manager.py        # LLM API management
│   │   ├── session_manager.py    # LLM session handling
│   │   └── prompts.py            # Prompt templates
│   ├── models/                    # Data models
│   │   └── cve_candidate.py       # CVE data structure
│   ├── parsers/                   # Scan file parsers
│   │   ├── nessus_parser.py      # Nessus XML parser
│   │   ├── nmap_parser.py        # Nmap XML parser
│   │   └── cve_mapper.py         # CVE extraction logic
│   ├── pipeline/                  # Core pipeline logic
│   │   ├── pentest_pipeline.py   # Main orchestrator
│   │   └── cve_verifier.py       # Individual CVE verification
│   ├── rag/                       # RAG memory system
│   │   ├── rag_manager.py        # RAG session management
│   │   └── vector_store.py       # Vector database operations
│   ├── reporting/                 # Report generation
│   │   ├── report_generator.py   # Main report coordinator
│   │   ├── json_reporter.py      # JSON format reports
│   │   └── markdown_reporter.py   # Markdown format reports
│   ├── safety/                    # Safety and governance
│   │   ├── safety_governor.py    # Safety checks and approvals
│   │   └── rate_limiter.py       # Rate limiting
│   ├── tools/                     # Security tool integration
│   │   ├── base.py               # Base tool interface
│   │   ├── tool_executor.py      # Tool execution manager
│   │   ├── nmap_tool.py          # Nmap integration
│   │   ├── metasploit_tool.py    # Metasploit integration
│   │   └── patch_checker.py      # Patch verification
│   ├── utils/                     # Utilities
│   │   ├── logger.py             # Logging configuration
│   │   └── display.py            # Display utilities
│   └── tasks/                     # Task management
├── config/                        # Configuration files
│   ├── llm_config.json.example   # LLM configuration template
│   ├── task_config.json.example   # Task configuration template
│   └── authorized_targets.json.example # Target authorization template
├── input/                         # Input data directory
│   ├── samples/                   # Sample scan files
│   └── scans/                     # Production scan files
├── scripts/                       # Utility scripts
│   ├── install.sh                 # Installation automation
│   ├── run_tests.sh               # Development test runner
│   └── run_tests_with_coverage.sh # CI test runner
├── tests/                         # Test suite (when created)
├── logs/                          # Log files (created during runtime)
├── reports/                       # Generated reports (created during runtime)
├── results/                       # Pipeline results (created during runtime)
├── run_pipeline.py                # Main entry point
├── requirements.txt               # Python dependencies
├── setup.py                       # Package setup
├── pytest.ini                     # Test configuration
└── README.md                      # This file
```

## System Architecture

```
┌─────────────────┐
│   Scan Files    │
│ (Nessus/Nmap)   │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│    Parsers      │
│  CVE Mapping    │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  NVD Enricher   │
│  (CVE Details)  │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Pentest Pipeline│
│  Orchestrator   │
└────────┬────────┘
         │
         ▼
┌─────────────────┐      ┌──────────────┐
│  LLM Manager    │◄────►│  RAG Memory  │
│ (Planning/Eval) │      │ Vector Store │
└────────┬────────┘      └──────────────┘
         │
         ▼
┌─────────────────┐
│ Safety Governor │
│ Target Checks   │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Tool Executors  │
│ Nmap/Metasploit │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Report Generator│
│  JSON/Markdown  │
└─────────────────┘
```

## Requirements

### System Requirements

- **OS**: Ubuntu 22.04+, Debian 11+, or compatible Linux distribution
- **Python**: 3.11 or higher (3.9+ supported in setup.py)
- **RAM**: 8GB minimum (16GB recommended for local LLMs)
- **Disk**: 10GB free space

### Software Dependencies

- **Nmap**: Network scanning and service detection
- **Metasploit Framework**: Exploitation framework (optional)
- **PostgreSQL**: Required by Metasploit (installed automatically)
- **Python packages**: See `requirements.txt`

### Python Dependencies

Core dependencies from `requirements.txt`:
- **litellm>=1.30.0**: Unified LLM API access
- **tenacity>=8.2.0**: Retry logic for resilient operations
- **chromadb>=0.4.22**: Vector database for RAG memory system
- **python-dotenv>=1.0.0**: Environment variable management
- **click>=8.1.7**: CLI framework
- **rich>=13.7.0**: Rich terminal output
- **pydantic>=2.5.0**: Data validation and settings
- **textual>=0.41.0**: Terminal user interface components
- **requests>=2.31.0**: HTTP client library
- **aiohttp>=3.9.0**: Async HTTP client
- **nvdlib>=0.7.5**: NVD vulnerability database API
- **pymetasploit3>=1.0.0**: Metasploit integration (optional)

Development dependencies:
- **pytest>=7.4.3**: Testing framework
- **pytest-asyncio>=0.21.1**: Async testing support
- **pytest-cov>=4.1.0**: Coverage reporting
- **black>=23.12.0**: Code formatting
- **flake8>=6.1.0**: Linting
- **mypy>=1.7.1**: Type checking
- **isort>=5.13.0**: Import sorting

### API Keys (Choose One or More)

- OpenAI API key (for GPT-4 models)
- Anthropic API key (for Claude models)
- Local Ollama installation (for self-hosted models)

## Documentation

Documentation is currently being developed. For now, refer to:
- This README file for basic usage and installation
- Configuration file examples in `config/*.example`
- Source code documentation and docstrings
- AGENTS.md for development guidelines and code style

## Example Workflows

### Quick Vulnerability Check

```bash
# Run the default pipeline with sample scan file
python run_pipeline.py

# Custom execution with specific scan file
python -c "
from pathlib import Path
from src.config.config_manager import ConfigManager
from src.parsers.nessus_parser import NessusParser
from src.parsers.cve_mapper import CVEMapper
from src.pipeline.pentest_pipeline import PentestPipeline

# Setup
config_manager = ConfigManager()
cve_mapper = CVEMapper()
parser = NessusParser(cve_mapper)

# Parse and process
cves = parser.parse_file(Path('input/scans/your_scan.nessus'))
pipeline = PentestPipeline(config_manager, dry_run=False, use_rag=True)
results = pipeline.execute(cves, max_cves=10)
print(f'Processed {len(results)} CVE candidates')
"
```

### Custom Pipeline Configuration

```bash
# Pipeline with specific LLM model and safety settings
python -c "
from src.config.config_manager import ConfigManager
from src.pipeline.pentest_pipeline import PentestPipeline

config_manager = ConfigManager()
pipeline = PentestPipeline(
    config_manager=config_manager,
    model_name='gpt-4o-mini',
    dry_run=True,  # Safe mode for testing
    use_rag=True   # Enable memory system
)

# Your CVE processing logic here
"
```

### Batch Processing with Filtering

```bash
# Process multiple CVEs with custom filtering
python -c "
from pathlib import Path
from src.parsers.nessus_parser import NessusParser
from src.parsers.cve_mapper import CVEMapper
from src.pipeline.pentest_pipeline import PentestPipeline

# Parse scan
cve_mapper = CVEMapper()
parser = NessusParser(cve_mapper)
cves = parser.parse_file(Path('input/scans/large_scan.nessus'))

# Filter for critical/high severity
critical_cves = [cve for cve in cves if cve.severity in ['CRITICAL', 'HIGH']]

# Execute pipeline
config_manager = ConfigManager()
pipeline = PentestPipeline(config_manager, dry_run=False, use_rag=True)
results = pipeline.execute(critical_cves, max_cves=20)
print(f'Verified {len(results)} critical vulnerabilities')
"
```

### Report Generation

```bash
# Generate custom reports from pipeline results
python -c "
from src.reporting.report_generator import ReportGenerator
from datetime import datetime

# Assuming you have results from pipeline execution
results = [...]  # Your pipeline results
summary = {
    'total_cves': len(results),
    'timestamp': datetime.now().isoformat()
}

report_gen = ReportGenerator()
report_paths = report_gen.generate_report(
    results=results,
    summary=summary,
    format='both',
    output_path=Path('custom_report')
)
print(f'Reports generated: {report_paths}')
"
```

## Safety Features

This tool includes multiple safety mechanisms:

1. **Target Whitelisting**: Only authorized targets can be tested
2. **Rate Limiting**: Prevents overwhelming targets or APIs
3. **Audit Logging**: All actions logged to `logs/exploit_audit.log`
4. **Approval Gates**: Critical exploits require confirmation
5. **Dry-Run Mode**: Plan without execution
6. **Business Hours Control**: Optional time-based restrictions

**WARNING**: This tool executes real exploitation attempts. Only use on systems you have explicit permission to test.

## Performance

Typical performance metrics:

- **Parse 1000 CVEs**: ~5 seconds
- **NVD enrichment**: ~2 seconds per CVE (cached after first lookup)
- **LLM planning**: ~5-10 seconds per CVE
- **Tool execution**: 30-300 seconds depending on tests
- **Report generation**: ~1 second

With parallel processing (`--parallel 3`), you can verify 10-20 CVEs in under 10 minutes.

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Security Disclosure

Found a security issue? Please report it privately to security@example.com instead of opening a public issue.

## Support

- **Issues**: [GitHub Issues](https://github.com/yourusername/auvap-llm/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/auvap-llm/discussions)
- **Development Guidelines**: See [AGENTS.md](AGENTS.md) for coding standards

## Acknowledgments

Built with:
- [LiteLLM](https://github.com/BerriAI/litellm) for unified LLM access
- [ChromaDB](https://github.com/chroma-core/chroma) for vector storage
- [Textual](https://github.com/Textualize/textual) for terminal user interfaces
- [Rich](https://github.com/Textualize/rich) for beautiful terminal output
- [Metasploit Framework](https://www.metasploit.com/) for exploitation capabilities
- [Nmap](https://nmap.org/) for network scanning and service detection
- [Pydantic](https://pydantic-docs.helpmanual.io/) for data validation
- [Click](https://click.palletsprojects.com/) for CLI framework

---

**Made with care by the AUVAP Development Team**
