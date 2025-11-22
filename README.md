# CVE Pentest Automation CLI

**Automated CVE verification using LLMs and exploitation tools**

## Overview

`cve-pentest-cli` automates the verification of vulnerability scan findings by combining AI-powered exploitation planning with industry-standard security tools. The system intelligently:

1. **Parses** Nessus and Nmap scan files
2. **Enriches** findings with NVD vulnerability data
3. **Plans** exploitation strategies using Large Language Models
4. **Executes** security tools (Nmap, Metasploit, SSH/WinRM)
5. **Evaluates** results with AI-powered analysis
6. **Generates** professional reports in JSON and Markdown

This tool bridges the gap between automated scanning and manual verification, dramatically reducing the time security professionals spend on routine validation tasks.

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
git clone https://github.com/yourusername/cve-pentest-cli.git
cd cve-pentest-cli

# Run the installation script
./scripts/install.sh

# Activate the virtual environment
source venv/bin/activate
```

### Configuration

```bash
# Copy and edit configuration files
cp config/llm_config.json.example config/llm_config.json
cp config/authorized_targets.json.example config/authorized_targets.json

# Edit with your API keys and target whitelist
nano config/llm_config.json
nano config/authorized_targets.json
```

### Basic Usage

```bash
# Mode-based interfaces (simplified)
python src/cli.py --mode simple        # File discovery mode
python src/cli.py --mode folder        # Browse scan files
python src/cli.py --mode menu          # Interactive menu

# Standard workflow
python src/cli.py --scan scan.xml --preview

# Interactive selection
python src/cli.py --scan scan.xml --interactive

# Full-screen TUI
python src/cli.py --scan scan.xml --tui

# Automatic execution with filtering
python src/cli.py --scan scan.xml --start --severity CRITICAL --output report.json

# Generate report from existing results
python src/cli.py --report results.json --format markdown
```

## Testing

The project includes multiple test scripts for different scenarios:

### Development Testing
```bash
# Run all tests for development (coverage reported but not enforced)
./scripts/run_tests.sh

# Run specific test categories
pytest tests/unit/ -v                    # Unit tests only
pytest tests/integration/ -v             # Integration tests only
pytest tests/performance/ -v --benchmark-only  # Performance benchmarks
```

### CI/Coverage Enforcement
```bash
# Run tests with strict coverage requirements (for CI/CD)
./scripts/run_tests_with_coverage.sh
```

### Single Test Development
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

**Note**: The default pytest configuration doesn't enforce coverage to prevent debugging loops when running individual tests. Use `scripts/run_tests_with_coverage.sh` for CI environments where coverage enforcement is required.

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
│    Filters      │
│   Selection     │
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
- **Python**: 3.11 or higher
- **RAM**: 8GB minimum (16GB recommended for local LLMs)
- **Disk**: 10GB free space

### Software Dependencies

- **Nmap**: Network scanning and service detection
- **Metasploit Framework**: Exploitation framework
- **PostgreSQL**: Required by Metasploit (installed automatically)
- **Python packages**: See `requirements.txt`

### API Keys (Choose One or More)

- OpenAI API key (for GPT-4 models)
- Anthropic API key (for Claude models)
- Local Ollama installation (for self-hosted models)

## Documentation

- **[User Guide](docs/USER_GUIDE.md)**: Complete usage instructions and examples
- **[Architecture](docs/ARCHITECTURE.md)**: System design and component details
- **[Deployment](docs/DEPLOYMENT.md)**: Production deployment guide
- **[Troubleshooting](docs/TROUBLESHOOTING.md)**: Common issues and solutions
- **[Contributing](docs/CONTRIBUTING.md)**: Development guidelines

## Example Workflows

### Quick Vulnerability Check

```bash
# Check critical CVEs on a specific target
python src/cli.py \
  --scan nessus_scan.xml \
  --target 192.168.1.100 \
  --severity CRITICAL \
  --start \
  --output critical_findings.json
```

### Interactive Investigation

```bash
# Launch TUI to manually select interesting CVEs
python src/cli.py --scan nmap_results.xml --tui
```

### Batch Processing

```bash
# Process all high/critical CVEs with dry-run first
python src/cli.py \
  --scan full_scan.xml \
  --severity HIGH \
  --min-confidence 70 \
  --dry-run

# Then execute for real
python src/cli.py \
  --scan full_scan.xml \
  --severity HIGH \
  --min-confidence 70 \
  --start \
  --parallel 3 \
  --output batch_results.json
```

### Service-Specific Testing

```bash
# Focus on SSH vulnerabilities
python src/cli.py \
  --scan scan.xml \
  --service ssh \
  --interactive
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

- **Issues**: [GitHub Issues](https://github.com/yourusername/cve-pentest-cli/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/cve-pentest-cli/discussions)
- **Documentation**: [docs/](docs/)

## Acknowledgments

Built with:
- [LiteLLM](https://github.com/BerriAI/litellm) for unified LLM access
- [ChromaDB](https://github.com/chroma-core/chroma) for vector storage
- [Textual](https://github.com/Textualize/textual) for TUI
- [Rich](https://github.com/Textualize/rich) for beautiful terminal output
- [Metasploit Framework](https://www.metasploit.com/) for exploitation
- [Nmap](https://nmap.org/) for network scanning

---

**Made with care by the Security Automation Community**
