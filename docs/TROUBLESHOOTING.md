# Troubleshooting Guide

Solutions to common issues with CVE Pentest Automation CLI.

## Table of Contents

1. [Installation Issues](#installation-issues)
2. [Configuration Problems](#configuration-problems)
3. [Scan Parsing Errors](#scan-parsing-errors)
4. [LLM Connection Issues](#llm-connection-issues)
5. [Tool Execution Failures](#tool-execution-failures)
6. [Performance Problems](#performance-problems)
7. [Report Generation Issues](#report-generation-issues)
8. [Service/Deployment Issues](#servicedeployment-issues)
9. [Getting Help](#getting-help)

## Installation Issues

### Python Version Not Found

**Symptom:**
```
python3.11: command not found
```

**Solution:**
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install python3.11 python3.11-venv

# Or use deadsnakes PPA for Ubuntu
sudo add-apt-repository ppa:deadsnakes/ppa
sudo apt update
sudo apt install python3.11 python3.11-venv
```

### pip install Fails with Permission Error

**Symptom:**
```
ERROR: Could not install packages due to an OSError: [Errno 13] Permission denied
```

**Solution:**
```bash
# Make sure you're using virtual environment
source venv/bin/activate

# If still fails, check venv ownership
ls -la venv/
sudo chown -R $USER:$USER venv/

# Recreate venv if needed
rm -rf venv
python3.11 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### ChromaDB Installation Fails

**Symptom:**
```
ERROR: Failed building wheel for chroma-hnswlib
```

**Solution:**
```bash
# Install build dependencies
sudo apt install build-essential python3-dev

# Upgrade pip and setuptools
pip install --upgrade pip setuptools wheel

# Retry installation
pip install chromadb
```

### Metasploit Not Found

**Symptom:**
```
msfconsole: command not found
```

**Solution:**
```bash
# Option 1: Install from package manager (if available)
sudo apt update
sudo apt install metasploit-framework

# Option 2: Install from official source
curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall
chmod 755 msfinstall
./msfinstall

# Verify installation
msfconsole --version
```

## Configuration Problems

### "Config file not found" Error

**Symptom:**
```
FileNotFoundError: config/llm_config.json not found
```

**Solution:**
```bash
# Check current directory
pwd  # Should be in project root

# Copy example configs
cp config/llm_config.json.example config/llm_config.json
cp config/authorized_targets.json.example config/authorized_targets.json

# Edit with your values
nano config/llm_config.json
```

### Invalid JSON Configuration

**Symptom:**
```
json.decoder.JSONDecodeError: Expecting ',' delimiter
```

**Solution:**
```bash
# Validate JSON syntax
python3 -m json.tool config/llm_config.json

# Common issues:
# - Trailing commas (not allowed in JSON)
# - Missing quotes around keys/values
# - Unescaped backslashes

# Example fix:
{
  "key": "value",  # Remove this trailing comma before closing brace
}

# Should be:
{
  "key": "value"
}
```

### API Key Not Recognized

**Symptom:**
```
OpenAI Error: Incorrect API key provided
```

**Solution:**
```bash
# Verify API key format
# OpenAI: sk-proj-... or sk-...
# Anthropic: sk-ant-...

# Test API key directly
curl https://api.openai.com/v1/models \
  -H "Authorization: Bearer YOUR_API_KEY"

# Check config file
cat config/llm_config.json | grep api_key

# Ensure no extra spaces or newlines
# Bad: "api_key": " sk-123 "
# Good: "api_key": "sk-123"
```

### Target Authorization Failures

**Symptom:**
```
SecurityError: Target 192.168.1.100 not authorized
```

**Solution:**
```bash
# Check authorized_targets.json
cat config/authorized_targets.json

# Add target
nano config/authorized_targets.json

# Example:
{
  "authorized_targets": [
    {
      "ip": "192.168.1.100",
      "hostname": "test-server",
      "description": "Test environment",
      "owner": "security-team",
      "authorized_until": "2025-12-31"
    }
  ]
}

# Or use --force flag (DANGEROUS - only for testing!)
python src/cli.py --scan scan.xml --force --start
```

## Scan Parsing Errors

### "No CVEs found in scan file"

**Symptom:**
```
Warning: No CVEs found in scan file
```

**Causes & Solutions:**

1. **Empty or invalid scan file:**
   ```bash
   # Check file size
   ls -lh scan.xml
   
   # View first few lines
   head -20 scan.xml
   
   # Validate XML
   xmllint --noout scan.xml
   ```

2. **Scan file has no vulnerabilities:**
   ```bash
   # Normal - target may be patched
   # Try a different scan or test scan
   python src/cli.py --scan tests/fixtures/sample_nessus.xml --preview
   ```

3. **Unsupported scan format:**
   ```bash
   # Check file extension
   file scan.xml
   
   # Supported formats: Nessus (.nessus, .xml), Nmap (.xml)
   # Convert if needed
   ```

### Nessus Parsing Fails

**Symptom:**
```
xml.etree.ElementTree.ParseError: mismatched tag
```

**Solution:**
```bash
# Validate XML structure
xmllint --noout scan.nessus

# Re-export from Nessus
# 1. Open Nessus Web UI
# 2. Select scan
# 3. Export > Nessus (v2)
# 4. Save and retry

# Check for common issues
grep -i "<!DOCTYPE" scan.nessus  # Should be NessusClientData_v2
```

### Nmap Parsing Misses CVEs

**Symptom:**
```
Expected CVEs but only found service info
```

**Solution:**
```bash
# Ensure Nmap scan includes vulnerability scripts
nmap -sV --script vulners,vulscan target.com -oX scan.xml

# Or use this comprehensive scan
nmap -sV -sC --script vuln target.com -oX scan.xml

# Check scan.xml has <script> elements
grep -c "<script" scan.xml
```

## LLM Connection Issues

### OpenAI API Errors

**Symptom:**
```
openai.error.RateLimitError: Rate limit exceeded
```

**Solution:**
```bash
# Wait and retry (rate limit resets after 1 minute)

# Or reduce parallel processing
python src/cli.py --scan scan.xml --parallel 1 --start

# Or use different model
python src/cli.py --scan scan.xml --model gpt-4o --start

# Check API usage: https://platform.openai.com/usage
```

**Symptom:**
```
openai.error.AuthenticationError: Incorrect API key
```

**Solution:**
```bash
# Verify API key
cat config/llm_config.json | jq '.models["gpt-4o-mini"].api_key'

# Test key directly
export OPENAI_API_KEY="sk-your-key"
curl https://api.openai.com/v1/models \
  -H "Authorization: Bearer $OPENAI_API_KEY"

# Update config with working key
nano config/llm_config.json
```

### Anthropic/Claude Errors

**Symptom:**
```
anthropic.APIError: Invalid API key
```

**Solution:**
```bash
# Get API key from: https://console.anthropic.com/
# Format should be: sk-ant-api03-...

# Test key
export ANTHROPIC_API_KEY="sk-ant-your-key"
curl https://api.anthropic.com/v1/messages \
  -H "x-api-key: $ANTHROPIC_API_KEY" \
  -H "anthropic-version: 2023-06-01" \
  -H "content-type: application/json" \
  -d '{"model":"claude-3-5-sonnet-20241022","max_tokens":1024,"messages":[{"role":"user","content":"test"}]}'
```

### Ollama Connection Failed

**Symptom:**
```
requests.exceptions.ConnectionError: Failed to connect to http://localhost:11434
```

**Solution:**
```bash
# Check if Ollama is running
ps aux | grep ollama

# Start Ollama
ollama serve &

# Pull model if not present
ollama list
ollama pull llama3.1:70b

# Test Ollama
curl http://localhost:11434/api/generate -d '{
  "model": "llama3.1:70b",
  "prompt": "test"
}'

# Update config with correct endpoint
nano config/llm_config.json
# "api_base": "http://localhost:11434"
```

### LLM Response Timeout

**Symptom:**
```
TimeoutError: LLM request timed out after 120 seconds
```

**Solution:**
```bash
# Increase timeout in code or config
# For now, use faster model
python src/cli.py --scan scan.xml --model gpt-4o-mini --start

# Or reduce context (disable RAG temporarily)
# Edit config/llm_config.json: "use_rag": false

# For local models, ensure enough RAM
free -h
# Need 16GB+ for llama3.1:70b
# Use smaller model if limited
ollama pull llama3.1:8b
```

## Tool Execution Failures

### Nmap Permission Denied

**Symptom:**
```
nmap: Permission denied
```

**Solution:**
```bash
# For raw packet scans, need root/sudo
# Option 1: Run as sudo (not recommended for automation)
sudo python src/cli.py --scan scan.xml --start

# Option 2: Use non-privileged Nmap features only
# Modify tool commands to avoid -sS, -sU, etc.

# Option 3: Give nmap capabilities (preferred)
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)
```

### Metasploit RPC Connection Failed

**Symptom:**
```
ConnectionError: Failed to connect to Metasploit RPC
```

**Solution:**
```bash
# Check if msfrpcd is running
ps aux | grep msfrpcd

# If not, start it
msfrpcd -P msf -S -f -a 127.0.0.1 &

# Wait for startup
sleep 5

# Test connection
curl http://127.0.0.1:55553/api/

# Check for errors
journalctl -u msfrpcd -n 50

# If still fails, check firewall
sudo ufw status
sudo ufw allow 55553/tcp
```

### SSH/WinRM Authentication Fails

**Symptom:**
```
paramiko.ssh_exception.AuthenticationException: Authentication failed
```

**Solution:**
```bash
# Verify credentials in target config
# LLM should prompt for credentials or use key-based auth

# Test SSH manually
ssh user@192.168.1.100

# Check SSH keys
ls -la ~/.ssh/
ssh-add -l

# For key-based auth, ensure proper permissions
chmod 600 ~/.ssh/id_rsa
chmod 644 ~/.ssh/id_rsa.pub
```

### Tool Timeout

**Symptom:**
```
ToolExecutionError: Tool execution timed out after 300 seconds
```

**Solution:**
```bash
# Increase timeout in config/task_config.json
{
  "tasks": {
    "exploit": {
      "timeout": 900  # Increase from 300 to 900 seconds
    }
  }
}

# Or skip slow CVEs
python src/cli.py --scan scan.xml --max-cves 5 --start
```

## Performance Problems

### High Memory Usage

**Symptom:**
```
System slows down, swap usage increases
```

**Solution:**
```bash
# Check memory usage
free -h
top -o %MEM

# Solutions:
# 1. Reduce parallel processing
python src/cli.py --scan scan.xml --parallel 1 --start

# 2. Use smaller LLM model
python src/cli.py --scan scan.xml --model gpt-4o-mini --start

# 3. Disable RAG
# Edit config/llm_config.json: "use_rag": false

# 4. Close other applications

# 5. Add swap space (if RAM < 8GB)
sudo fallocate -l 8G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
```

### Slow LLM Responses

**Symptom:**
```
Each CVE takes 30+ seconds to process
```

**Solution:**
```bash
# Use faster model
python src/cli.py --scan scan.xml --model gpt-4o-mini --start

# Enable stateless mode (less context = faster)
# Edit config/llm_config.json: "stateless_mode": true

# Use local LLM if network is slow
python src/cli.py --scan scan.xml --model ollama/llama3.1:8b --start

# Process fewer CVEs at once
python src/cli.py --scan scan.xml --max-cves 10 --start
```

### NVD API Rate Limiting

**Symptom:**
```
NVD API rate limit exceeded (5 requests per 30 seconds)
```

**Solution:**
```bash
# Check NVD cache
ls -lh config/nvd_cache.json

# Cache is used automatically
# Just wait 30 seconds and retry

# Or get NVD API key (increases limit to 50/30s)
# Register at: https://nvd.nist.gov/developers/request-an-api-key
# Add to config/llm_config.json or environment:
export NVD_API_KEY="your-key-here"
```

## Report Generation Issues

### Report File Not Created

**Symptom:**
```
Report file not found at specified path
```

**Solution:**
```bash
# Check output directory exists
mkdir -p reports/

# Use absolute path
python src/cli.py --scan scan.xml --start --output /tmp/report.json

# Check permissions
ls -la reports/
chmod 755 reports/

# View error messages
python src/cli.py --scan scan.xml --start --output report.json --verbose
```

### Markdown Formatting Issues

**Symptom:**
```
Markdown report displays incorrectly
```

**Solution:**
```bash
# Regenerate report
python src/cli.py --report results.json --format markdown --output new_report.md

# View with proper markdown viewer
# GitHub, GitLab, or:
pip install grip
grip new_report.md
```

### JSON Parse Error in Reports

**Symptom:**
```
json.decoder.JSONDecodeError: Unexpected UTF-8 BOM
```

**Solution:**
```bash
# Strip BOM
sed -i '1s/^\xEF\xBB\xBF//' report.json

# Or regenerate
python src/cli.py --report results.json --format json --output clean_report.json
```

## Service/Deployment Issues

### Systemd Service Won't Start

**Symptom:**
```
Failed to start cve-pentest.service: Job failed
```

**Solution:**
```bash
# Check service status
sudo systemctl status cve-pentest

# View detailed logs
sudo journalctl -u cve-pentest -n 100 --no-pager

# Common fixes:

# 1. Fix paths in service file
sudo nano /etc/systemd/system/cve-pentest.service
# Verify WorkingDirectory and ExecStart paths

# 2. Reload systemd
sudo systemctl daemon-reload

# 3. Check file permissions
sudo ls -la /opt/cve-pentest-cli/

# 4. Test command manually as service user
sudo -u cvepentest /opt/cve-pentest-cli/venv/bin/python /opt/cve-pentest-cli/src/cli.py --help
```

### Permission Denied in Service

**Symptom:**
```
PermissionError: [Errno 13] Permission denied: '/opt/cve-pentest-cli/logs/...'
```

**Solution:**
```bash
# Fix ownership
sudo chown -R cvepentest:cvepentest /opt/cve-pentest-cli

# Fix permissions
sudo chmod 755 /opt/cve-pentest-cli
sudo chmod 755 /opt/cve-pentest-cli/logs
sudo chmod 755 /opt/cve-pentest-cli/reports

# For config files (sensitive)
sudo chmod 600 /opt/cve-pentest-cli/config/*.json
sudo chown cvepentest:cvepentest /opt/cve-pentest-cli/config/*.json
```

### Service Crashes Repeatedly

**Symptom:**
```
Service keeps restarting
```

**Solution:**
```bash
# Check crash logs
sudo journalctl -u cve-pentest -f

# Check for resource exhaustion
sudo systemctl show cve-pentest | grep -i memory
sudo systemctl show cve-pentest | grep -i cpu

# Increase limits in service file
sudo nano /etc/systemd/system/cve-pentest.service
# MemoryLimit=16G
# CPUQuota=400%

# Reload and restart
sudo systemctl daemon-reload
sudo systemctl restart cve-pentest
```

## Getting Help

### Collect Diagnostic Information

Before reporting issues, collect:

```bash
# System info
uname -a
cat /etc/os-release

# Python version
python --version
pip list

# Application logs
tail -100 logs/cve_pentest.log

# Audit logs (if relevant)
tail -50 logs/exploit_audit.log

# Configuration (sanitize API keys!)
cat config/llm_config.json | grep -v api_key
```

### Enable Debug Logging

```bash
# Run with verbose flag
python src/cli.py --scan scan.xml --preview --verbose

# Or set log level in code/config
export LOG_LEVEL=DEBUG
python src/cli.py --scan scan.xml --preview
```

### Report Bugs

File issues at: https://github.com/yourusername/cve-pentest-cli/issues

Include:
- Description of problem
- Steps to reproduce
- Expected vs actual behavior
- System info (OS, Python version)
- Relevant logs (sanitize sensitive data!)
- Configuration (sanitize API keys!)

### Community Support

- **GitHub Discussions**: https://github.com/yourusername/cve-pentest-cli/discussions
- **Documentation**: [docs/](https://github.com/yourusername/cve-pentest-cli/tree/main/docs)

---

**Still stuck?** Check:
- [User Guide](USER_GUIDE.md)
- [Deployment Guide](DEPLOYMENT.md)
- [Architecture Docs](ARCHITECTURE.md)
