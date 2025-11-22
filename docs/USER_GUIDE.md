# User Guide

Complete guide to using the CVE Pentest Automation CLI.

## Table of Contents

1. [Installation](#installation)
2. [Configuration](#configuration)
3. [Basic Usage](#basic-usage)
4. [CLI Reference](#cli-reference)
5. [Interactive Modes](#interactive-modes)
6. [Filtering and Selection](#filtering-and-selection)
7. [Understanding Reports](#understanding-reports)
8. [Best Practices](#best-practices)
9. [Common Workflows](#common-workflows)
10. [Troubleshooting](#troubleshooting)

## Installation

### Prerequisites

Before installing, ensure you have:

- **Operating System**: Ubuntu 22.04+, Debian 11+, or compatible Linux distribution
- **Python**: Version 3.11 or higher
- **RAM**: At least 8GB (16GB recommended for local LLMs)
- **Disk Space**: 10GB free space
- **Permissions**: Sudo access for system package installation

### Automated Installation

The easiest way to install is using the provided installation script:

```bash
# Clone the repository
git clone https://github.com/yourusername/cve-pentest-cli.git
cd cve-pentest-cli

# Run the installation script
./scripts/install.sh

# The script will:
# - Install system dependencies (Nmap, Metasploit, PostgreSQL)
# - Create a Python virtual environment
# - Install Python dependencies
# - Initialize the Metasploit database
# - Start the Metasploit RPC daemon
# - Create necessary directories
# - Set up example configuration files
```

### Manual Installation

If you prefer manual installation:

```bash
# 1. Install system dependencies
sudo apt update
sudo apt install -y \
  python3.11 \
  python3-pip \
  python3.11-venv \
  nmap \
  metasploit-framework \
  postgresql \
  postgresql-contrib

# 2. Clone repository
git clone https://github.com/yourusername/cve-pentest-cli.git
cd cve-pentest-cli

# 3. Create virtual environment
python3.11 -m venv venv
source venv/bin/activate

# 4. Install Python dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 5. Initialize Metasploit
sudo msfdb init
msfrpcd -P msf -S -f -a 127.0.0.1 &

# 6. Create directories
mkdir -p logs reports config/rag_db

# 7. Set up configuration
cp config/llm_config.json.example config/llm_config.json
cp config/authorized_targets.json.example config/authorized_targets.json
chmod 600 config/*.json
```

### Verification

Verify your installation:

```bash
# Activate virtual environment
source venv/bin/activate

# Check CLI
python src/cli.py --help

# Verify Nmap
nmap --version

# Verify Metasploit RPC
curl http://127.0.0.1:55553/api/ 2>/dev/null && echo "Metasploit RPC running"
```

## Configuration

The tool uses three main configuration files in the `config/` directory:

### 1. LLM Configuration (`llm_config.json`)

This file configures Large Language Model providers and settings.

```json
{
  "default_model": "gpt-4o-mini",
  "stateless_mode": false,
  "use_rag": true,
  "fallback_models": [
    "gpt-4o-mini",
    "gpt-4o",
    "claude-3-5-sonnet-20241022",
    "ollama/llama3.1:70b"
  ],
  "models": {
    "gpt-4o-mini": {
      "provider": "openai",
      "api_key": "sk-your-openai-api-key-here",
      "temperature": 0.1,
      "max_tokens": 2000,
      "priority": 1
    },
    "gpt-4o": {
      "provider": "openai",
      "api_key": "sk-your-openai-api-key-here",
      "temperature": 0.1,
      "max_tokens": 2000,
      "priority": 2
    },
    "claude-3-5-sonnet-20241022": {
      "provider": "anthropic",
      "api_key": "sk-ant-your-anthropic-key-here",
      "temperature": 0.1,
      "max_tokens": 2000,
      "priority": 3
    },
    "ollama/llama3.1:70b": {
      "provider": "ollama",
      "api_base": "http://localhost:11434",
      "temperature": 0.1,
      "max_tokens": 4000,
      "priority": 4
    }
  },
  "safety": {
    "max_exploits_per_hour": 10,
    "business_hours_only": false,
    "require_approval_for": ["CRITICAL"]
  }
}
```

**Configuration Options:**

- `default_model`: Primary model to use for all LLM operations
- `stateless_mode`: If `true`, doesn't maintain conversation history
- `use_rag`: Enable/disable RAG memory system
- `fallback_models`: Models to try if the default fails (in order)
- `models`: Configuration for each available model
  - `provider`: `openai`, `anthropic`, or `ollama`
  - `api_key`: API key (not needed for Ollama)
  - `api_base`: API endpoint (mainly for Ollama)
  - `temperature`: Lower = more deterministic (0.0-1.0)
  - `max_tokens`: Maximum response length
  - `priority`: Lower numbers are tried first on fallback
- `safety`: Global safety settings
  - `max_exploits_per_hour`: Rate limit for exploitation attempts
  - `business_hours_only`: Restrict to business hours (9 AM - 5 PM)
  - `require_approval_for`: Severity levels requiring manual confirmation

### 2. Target Authorization (`authorized_targets.json`)

Defines which systems can be tested:

```json
{
  "authorized_targets": [
    {
      "ip": "192.168.1.100",
      "hostname": "test-server-1",
      "description": "Development test environment",
      "owner": "security-team",
      "authorized_until": "2025-12-31"
    },
    {
      "ip": "10.0.0.0/24",
      "hostname": "dev-network",
      "description": "Development network subnet",
      "owner": "dev-team",
      "authorized_until": "2025-12-31"
    }
  ],
  "validation": {
    "require_authorization": true,
    "block_public_ips": true,
    "block_private_ranges": false
  }
}
```

**Important**: The tool will **refuse to test** any target not listed here.

### 3. Task Configuration (`task_config.json`)

Advanced workflow configuration:

```json
{
  "tasks": {
    "recon": {
      "enabled": true,
      "timeout": 300,
      "tools": ["nmap", "ssh"]
    },
    "exploit": {
      "enabled": true,
      "timeout": 600,
      "tools": ["metasploit", "nmap"],
      "require_approval": false
    },
    "verify": {
      "enabled": true,
      "timeout": 300,
      "methods": ["command_execution", "service_check"]
    },
    "report": {
      "enabled": true,
      "default_format": "both"
    }
  }
}
```

## Basic Usage

### Preview Mode

Display CVEs from a scan without taking any action:

```bash
python src/cli.py --scan scan.xml --preview
```

This shows a table of all CVEs found:

```
┌─────────────────┬────────────┬──────────┬──────────────┬────────────┐
│ CVE ID          │ Target     │ Port     │ Severity     │ Confidence │
├─────────────────┼────────────┼──────────┼──────────────┼────────────┤
│ CVE-2021-34527  │ 192.168.1.100 │ 445   │ CRITICAL     │ 95         │
│ CVE-2020-0601   │ 192.168.1.100 │ 443   │ HIGH         │ 80         │
│ CVE-2019-11510  │ 192.168.1.101 │ 443   │ CRITICAL     │ 85         │
└─────────────────┴────────────┴──────────┴──────────────┴────────────┘
```

### Interactive Mode

Select CVEs interactively using CLI prompts:

```bash
python src/cli.py --scan scan.xml --interactive
```

You'll be prompted to select CVEs:

```
Found 15 CVEs. Select CVEs to test (comma-separated, ranges like 1-5, or 'all'):
> 1,3,5

Selected 3 CVEs. Proceed? [y/N]: y
```

### TUI Mode

Launch a full-screen terminal user interface:

```bash
python src/cli.py --scan scan.xml --tui
```

Navigate with arrow keys, space to select, Enter to proceed.

### Automatic Execution

Run verification immediately without interaction:

```bash
python src/cli.py --scan scan.xml --start
```

Add filtering to target specific CVEs:

```bash
python src/cli.py --scan scan.xml --start --severity CRITICAL --target 192.168.1.100
```

### Report Generation

Generate a report from previous results:

```bash
# JSON only
python src/cli.py --report results.json --format json --output final_report.json

# Markdown only
python src/cli.py --report results.json --format markdown --output report.md

# Both formats
python src/cli.py --report results.json --format both --output report
# Creates: report.json and report.md
```

## CLI Reference

### Required Arguments

- `--scan PATH`: Path to Nessus (.nessus) or Nmap (.xml) scan file

### Action Arguments (Mutually Exclusive)

Choose one action:

- `--preview`: Display CVE table and exit
- `--interactive`: CLI prompt-based selection
- `--tui`: Launch full-screen TUI
- `--start`: Execute verification immediately
- `--report PATH`: Generate report from results file

### Filtering Options

Narrow down which CVEs to process:

- `--target IP`: Filter by target IP address
  ```bash
  --target 192.168.1.100
  ```

- `--port PORT`: Filter by port (single or range)
  ```bash
  --port 445
  --port 80-443
  ```

- `--service NAME`: Filter by service name
  ```bash
  --service ssh
  --service microsoft-ds
  ```

- `--severity LEVEL`: Filter by severity level
  ```bash
  --severity CRITICAL
  --severity HIGH
  ```
  Choices: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`

- `--cve CVE_IDS`: Comma-separated CVE IDs
  ```bash
  --cve CVE-2021-34527
  --cve CVE-2021-34527,CVE-2020-0601
  ```

- `--min-confidence N`: Minimum confidence score (0-100)
  ```bash
  --min-confidence 80
  ```

### Execution Options

Control how verification runs:

- `--model NAME`: Override default LLM model
  ```bash
  --model gpt-4o
  --model claude-3-5-sonnet-20241022
  ```

- `--max-cves N`: Maximum CVEs to process (default: 50)
  ```bash
  --max-cves 10
  ```

- `--dry-run`: Plan exploitation without execution
  ```bash
  --dry-run
  ```
  Shows what would be done without actually doing it.

- `--force`: Skip safety checks (dangerous!)
  ```bash
  --force
  ```
  **Warning**: Bypasses target authorization and rate limiting.

- `--parallel N`: Process N CVEs concurrently (default: 1)
  ```bash
  --parallel 3
  ```
  Speeds up processing but increases resource usage.

### Output Options

Control output format and verbosity:

- `--output PATH`: Report output path
  ```bash
  --output report.json
  --output /tmp/report
  ```

- `--format FORMAT`: Report format
  ```bash
  --format json
  --format markdown
  --format both
  ```

- `--verbose` or `-v`: Enable verbose logging
  ```bash
  -v
  ```

- `--quiet` or `-q`: Minimal output
  ```bash
  -q
  ```

## Interactive Modes

### CLI Interactive Mode

The CLI interactive mode presents a simple text interface:

```bash
python src/cli.py --scan scan.xml --interactive
```

**Workflow:**

1. Displays CVE table
2. Prompts for selection:
   - Enter numbers: `1,3,5`
   - Enter ranges: `1-5,10-15`
   - Enter `all` for all CVEs
3. Confirms selection
4. Begins verification
5. Shows progress
6. Generates report

**Example Session:**

```
Found 20 CVEs matching criteria.

┌─────┬─────────────────┬────────────┬──────────┬──────────┐
│ No. │ CVE ID          │ Target     │ Severity │ Port     │
├─────┼─────────────────┼────────────┼──────────┼──────────┤
│  1  │ CVE-2021-34527  │ 192.168... │ CRITICAL │ 445      │
│  2  │ CVE-2020-0601   │ 192.168... │ HIGH     │ 443      │
│  3  │ CVE-2019-11510  │ 192.168... │ CRITICAL │ 443      │
...

Select CVEs to test (comma-separated, ranges, or 'all'): 1,3

Selected CVEs:
  1. CVE-2021-34527 (192.168.1.100:445)
  3. CVE-2019-11510 (192.168.1.101:443)

Proceed with verification? [y/N]: y

Starting verification...
[1/2] Testing CVE-2021-34527... ✓ VULNERABLE
[2/2] Testing CVE-2019-11510... ✗ NOT VULNERABLE

Report saved to: reports/report_20250122_143022.json
```

### TUI Mode

The TUI (Terminal User Interface) provides a full-screen experience:

```bash
python src/cli.py --scan scan.xml --tui
```

**Features:**

- **Scrollable list** of CVEs
- **Multi-select** with spacebar
- **Filtering** with `/` key
- **Sorting** by severity, confidence, or target
- **Detail view** showing CVE description and CVSS scores
- **Real-time updates** during verification

**Keyboard Shortcuts:**

- `↑/↓` or `j/k`: Navigate
- `Space`: Toggle selection
- `a`: Select all
- `n`: Select none
- `/`: Filter
- `s`: Sort
- `Enter`: Start verification
- `q`: Quit

## Filtering and Selection

### Combining Filters

Filters can be combined for precise targeting:

```bash
# Critical SSH vulnerabilities on a specific target
python src/cli.py \
  --scan scan.xml \
  --target 192.168.1.100 \
  --service ssh \
  --severity CRITICAL \
  --min-confidence 75 \
  --start
```

### Filter Examples

**By Severity:**
```bash
# Only critical vulnerabilities
python src/cli.py --scan scan.xml --severity CRITICAL --preview

# High and critical (not directly supported, use interactive mode)
python src/cli.py --scan scan.xml --min-confidence 80 --preview
```

**By Target:**
```bash
# Specific IP
python src/cli.py --scan scan.xml --target 192.168.1.100 --preview

# Note: Subnet filtering requires editing the scan file or using interactive mode
```

**By Service:**
```bash
# SSH vulnerabilities
python src/cli.py --scan scan.xml --service ssh --start

# Web services
python src/cli.py --scan scan.xml --port 80-443 --start

# Windows services
python src/cli.py --scan scan.xml --service microsoft-ds --start
```

**By Confidence:**
```bash
# High confidence only (≥80%)
python src/cli.py --scan scan.xml --min-confidence 80 --start

# Very high confidence (≥90%)
python src/cli.py --scan scan.xml --min-confidence 90 --start
```

**By Specific CVEs:**
```bash
# Test specific CVE IDs
python src/cli.py --scan scan.xml --cve CVE-2021-34527,CVE-2020-0601 --start
```

## Understanding Reports

### JSON Report Format

The JSON report contains structured data for programmatic access:

```json
{
  "metadata": {
    "scan_file": "scan.xml",
    "scan_date": "2025-01-22T14:30:22Z",
    "report_date": "2025-01-22T15:45:10Z",
    "total_cves": 15,
    "tested_cves": 5,
    "vulnerable_count": 2,
    "llm_model": "gpt-4o-mini",
    "execution_time": "1245.67"
  },
  "results": [
    {
      "cve_id": "CVE-2021-34527",
      "target": {
        "ip": "192.168.1.100",
        "hostname": "test-server-1",
        "port": 445,
        "service": "microsoft-ds"
      },
      "vulnerability": {
        "title": "Windows Print Spooler Remote Code Execution (PrintNightmare)",
        "severity": "CRITICAL",
        "cvss_score": 9.8,
        "confidence": 95,
        "description": "..."
      },
      "verification": {
        "status": "VULNERABLE",
        "confidence": "HIGH",
        "timestamp": "2025-01-22T15:30:45Z",
        "execution_time": 127.3,
        "llm_analysis": {
          "exploitation_plan": "...",
          "risk_assessment": "...",
          "recommendations": "..."
        },
        "tools_used": [
          {
            "name": "nmap",
            "command": "nmap -p 445 --script smb-vuln-printnight mare 192.168.1.100",
            "output": "...",
            "success": true
          },
          {
            "name": "metasploit",
            "module": "exploit/windows/smb/printnightmare",
            "result": "SUCCESS",
            "evidence": "..."
          }
        ]
      },
      "remediation": {
        "patch_available": true,
        "patch_details": "KB5004945",
        "workarounds": ["Disable Print Spooler service"],
        "priority": "URGENT"
      }
    }
  ],
  "summary": {
    "critical_vulnerable": 2,
    "high_vulnerable": 0,
    "medium_vulnerable": 0,
    "low_vulnerable": 0,
    "not_vulnerable": 3,
    "inconclusive": 0
  }
}
```

### Markdown Report Format

The Markdown report is human-readable and suitable for documentation:

```markdown
# CVE Verification Report

**Generated**: 2025-01-22 15:45:10  
**Scan File**: scan.xml  
**Total CVEs**: 15  
**Tested**: 5  
**Vulnerable**: 2  

## Executive Summary

Found 2 confirmed vulnerabilities:
- 2 CRITICAL severity
- 0 HIGH severity

## Verified Vulnerabilities

### CVE-2021-34527 - CRITICAL

**Target**: 192.168.1.100:445 (microsoft-ds)  
**Status**: ✗ VULNERABLE  
**Confidence**: HIGH  

#### Description
Windows Print Spooler Remote Code Execution Vulnerability (PrintNightmare)...

#### Verification Details
- **Tested**: 2025-01-22 15:30:45
- **Duration**: 127.3 seconds
- **Tools Used**: nmap, metasploit

#### Evidence
```
Nmap scan report:
445/tcp open  microsoft-ds
|_smb-vuln-printnightmare: VULNERABLE
```

#### Remediation
- **Priority**: URGENT
- **Patch**: KB5004945
- **Workaround**: Disable Print Spooler service

---

[Additional CVEs...]

## Not Vulnerable

- CVE-2020-0601 (192.168.1.100:443)
- CVE-2019-11510 (192.168.1.101:443)

## Recommendations

1. Immediately patch CVE-2021-34527 (PrintNightmare)
2. Review and apply security updates
3. Implement network segmentation
```

### Report Locations

Reports are saved to:

- **Specified path**: If you use `--output report.json`
- **Default location**: `reports/report_YYYYMMDD_HHMMSS.{json,md}`

## Best Practices

### 1. Always Start with Preview

```bash
# First, see what you're dealing with
python src/cli.py --scan scan.xml --preview

# Then filter and test
python src/cli.py --scan scan.xml --severity CRITICAL --start
```

### 2. Use Dry-Run for Critical Systems

```bash
# See the exploitation plan without executing
python src/cli.py --scan scan.xml --cve CVE-2021-34527 --dry-run
```

### 3. Filter Aggressively

Don't process all CVEs at once. Filter by:
- Severity (Critical/High first)
- High confidence scores
- Specific targets or services

### 4. Leverage RAG Memory

Enable RAG (`use_rag: true` in config) so the system learns from past verifications and provides better plans over time.

### 5. Review Logs

Check logs regularly:
```bash
# Application logs
tail -f logs/cve_pentest.log

# Audit logs
tail -f logs/exploit_audit.log
```

### 6. Keep Configuration Secure

```bash
# Secure permissions
chmod 600 config/*.json

# Never commit API keys to version control
echo "config/*_config.json" >> .gitignore
```

### 7. Rate Limit Appropriately

Adjust `max_exploits_per_hour` based on your environment:
- **Development**: 50-100/hour
- **Staging**: 20-50/hour
- **Production**: 5-10/hour

### 8. Use Parallel Processing Carefully

```bash
# Safe for most environments
--parallel 3

# Avoid high parallelism unless you know your network can handle it
# --parallel 10  (probably too much!)
```

### 9. Always Verify Authorization

Double-check `authorized_targets.json` before running tests.

### 10. Document Your Findings

Use the generated Markdown reports as starting points for formal security reports.

## Common Workflows

### Daily Vulnerability Verification

```bash
#!/bin/bash
# daily_verification.sh

DATE=$(date +%Y%m%d)
SCAN="/scans/nessus_scan_${DATE}.xml"
REPORT="/reports/daily_report_${DATE}"

python src/cli.py \
  --scan "$SCAN" \
  --severity CRITICAL \
  --severity HIGH \
  --min-confidence 80 \
  --start \
  --output "$REPORT" \
  --format both

# Email report
mail -s "Daily Vulnerability Report" security@company.com < "${REPORT}.md"
```

### Targeted CVE Investigation

```bash
# 1. Preview all CVEs
python src/cli.py --scan scan.xml --preview

# 2. Get details on interesting CVEs
python src/cli.py --scan scan.xml --cve CVE-2021-34527 --preview

# 3. Dry-run to see plan
python src/cli.py --scan scan.xml --cve CVE-2021-34527 --dry-run

# 4. Execute if plan looks good
python src/cli.py --scan scan.xml --cve CVE-2021-34527 --start
```

### Batch Processing with Filtering

```bash
# Process by service type
for service in ssh http microsoft-ds; do
  echo "Testing $service vulnerabilities..."
  python src/cli.py \
    --scan scan.xml \
    --service "$service" \
    --severity HIGH \
    --start \
    --output "report_${service}.json"
done
```

### Progressive Verification

```bash
# Start with highest priority
python src/cli.py --scan scan.xml --severity CRITICAL --min-confidence 90 --start

# Then high confidence HIGH severity
python src/cli.py --scan scan.xml --severity HIGH --min-confidence 85 --start

# Finally, other HIGH severity
python src/cli.py --scan scan.xml --severity HIGH --min-confidence 70 --start
```

## Troubleshooting

### Command Fails with "Scan file not found"

**Cause**: File path is incorrect or file doesn't exist.

**Solution**:
```bash
# Use absolute path
python src/cli.py --scan /full/path/to/scan.xml --preview

# Or ensure you're in the right directory
ls -la scan.xml
```

### "No CVEs found in scan file"

**Causes**:
1. Scan file is empty or corrupted
2. File format not recognized
3. No vulnerabilities in scan

**Solutions**:
```bash
# Verify file format
file scan.xml
head -20 scan.xml

# Try a different scan file
python src/cli.py --scan different_scan.xml --preview
```

### "Target not authorized"

**Cause**: Target IP not in `authorized_targets.json`.

**Solution**:
```bash
# Add target to config
nano config/authorized_targets.json

# Or use --force (dangerous!)
python src/cli.py --scan scan.xml --force --start
```

### LLM API Errors

**Cause**: Invalid API key, rate limiting, or network issues.

**Solutions**:
```bash
# Check API key
grep api_key config/llm_config.json

# Try fallback model
python src/cli.py --scan scan.xml --model claude-3-5-sonnet-20241022 --start

# Check network connectivity
curl https://api.openai.com/v1/models
```

### Metasploit Connection Failed

**Cause**: Metasploit RPC daemon not running.

**Solution**:
```bash
# Start msfrpcd
msfrpcd -P msf -S -f -a 127.0.0.1 &

# Verify it's running
ps aux | grep msfrpcd
curl http://127.0.0.1:55553/api/
```

### "Memory error" or System Slowdown

**Cause**: Running too many parallel processes or using local LLMs with insufficient RAM.

**Solutions**:
```bash
# Reduce parallelism
python src/cli.py --scan scan.xml --parallel 1 --start

# Use smaller model
python src/cli.py --scan scan.xml --model gpt-4o-mini --start

# Disable RAG if needed
# Edit config/llm_config.json: "use_rag": false
```

### Reports Not Generated

**Cause**: Permission issues or invalid output path.

**Solutions**:
```bash
# Check directory exists
mkdir -p reports

# Use absolute path
python src/cli.py --scan scan.xml --start --output /tmp/report.json

# Check permissions
ls -la reports/
```

For more troubleshooting help, see [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

---

**Need more help?** Check out:
- [Architecture Documentation](ARCHITECTURE.md)
- [Deployment Guide](DEPLOYMENT.md)
- [GitHub Issues](https://github.com/yourusername/cve-pentest-cli/issues)
