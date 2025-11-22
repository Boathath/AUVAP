# Deployment Guide

Complete guide for deploying CVE Pentest Automation CLI in production environments.

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Installation](#installation)
3. [Configuration](#configuration)
4. [Service Deployment](#service-deployment)
5. [Security Hardening](#security-hardening)
6. [Monitoring and Logging](#monitoring-and-logging)
7. [Backup and Recovery](#backup-and-recovery)
8. [Upgrading](#upgrading)
9. [Troubleshooting](#troubleshooting)

## Prerequisites

### System Requirements

- **Operating System**: Ubuntu 22.04 LTS or Debian 11+ (tested and recommended)
- **Architecture**: x86_64 (amd64)
- **RAM**: Minimum 8GB, recommended 16GB for local LLMs
- **CPU**: 4+ cores recommended for parallel processing
- **Disk**: 20GB free space (10GB for system, 10GB for logs/data)
- **Network**: Access to target VMs and LLM API endpoints

### User Permissions

You'll need:
- **Sudo access** for installing system packages
- **Network access** to target test environments
- **Firewall permissions** for Metasploit and tool execution

### External Services

Prepare one or more of:
- OpenAI API key ([https://platform.openai.com/](https://platform.openai.com/))
- Anthropic API key ([https://console.anthropic.com/](https://console.anthropic.com/))
- Ollama installation for local LLMs ([https://ollama.ai/](https://ollama.ai/))

## Installation

### Quick Install

For most users, the automated installation script is recommended:

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/cve-pentest-cli.git
cd cve-pentest-cli

# 2. Run installation script
chmod +x scripts/install.sh
./scripts/install.sh

# 3. Activate virtual environment
source venv/bin/activate

# 4. Verify installation
python src/cli.py --help
```

The script handles:
- System package installation
- Python virtual environment setup
- Dependency installation
- Metasploit initialization
- Directory creation
- Configuration file setup

### Manual Installation

For custom environments or if the script fails:

#### Step 1: Install System Packages

```bash
# Update package list
sudo apt update

# Install Python 3.11+
sudo apt install -y python3.11 python3.11-venv python3-pip

# Install security tools
sudo apt install -y nmap metasploit-framework

# Install PostgreSQL (required by Metasploit)
sudo apt install -y postgresql postgresql-contrib

# Install additional utilities
sudo apt install -y curl wget git
```

#### Step 2: Clone Repository

```bash
git clone https://github.com/yourusername/cve-pentest-cli.git
cd cve-pentest-cli
```

#### Step 3: Create Python Environment

```bash
# Create virtual environment
python3.11 -m venv venv

# Activate it
source venv/bin/activate

# Upgrade pip
pip install --upgrade pip

# Install dependencies
pip install -r requirements.txt
```

#### Step 4: Initialize Metasploit

```bash
# Initialize Metasploit database
sudo msfdb init

# Start Metasploit RPC daemon
msfrpcd -P msf -S -f -a 127.0.0.1 &

# Verify it's running
sleep 5
ps aux | grep msfrpcd
```

If `msfrpcd` isn't available, install it:

```bash
sudo apt install metasploit-framework
# or
sudo gem install metasploit-framework
```

#### Step 5: Create Directories

```bash
mkdir -p logs reports config/rag_db
```

#### Step 6: Set Up Configuration Files

```bash
# Copy example configurations
cp config/llm_config.json.example config/llm_config.json
cp config/authorized_targets.json.example config/authorized_targets.json

# Secure permissions
chmod 600 config/*.json

# Edit configurations (see Configuration section)
nano config/llm_config.json
nano config/authorized_targets.json
```

### Optional: Local LLM Setup (Ollama)

If you want to use local LLMs:

```bash
# Install Ollama
curl -fsSL https://ollama.ai/install.sh | sh

# Pull a model
ollama pull llama3.1:70b

# Verify it's running
ollama list
```

## Configuration

### LLM Configuration

Edit `config/llm_config.json`:

```json
{
  "default_model": "gpt-4o-mini",
  "stateless_mode": false,
  "use_rag": true,
  "fallback_models": [
    "gpt-4o-mini",
    "claude-3-5-sonnet-20241022"
  ],
  "models": {
    "gpt-4o-mini": {
      "provider": "openai",
      "api_key": "sk-proj-YOUR-ACTUAL-OPENAI-KEY-HERE",
      "temperature": 0.1,
      "max_tokens": 2000,
      "priority": 1
    },
    "claude-3-5-sonnet-20241022": {
      "provider": "anthropic",
      "api_key": "sk-ant-YOUR-ACTUAL-ANTHROPIC-KEY-HERE",
      "temperature": 0.1,
      "max_tokens": 2000,
      "priority": 2
    }
  },
  "safety": {
    "max_exploits_per_hour": 10,
    "business_hours_only": false,
    "require_approval_for": ["CRITICAL"]
  }
}
```

**Replace placeholders:**
- `YOUR-ACTUAL-OPENAI-KEY-HERE` with your OpenAI API key
- `YOUR-ACTUAL-ANTHROPIC-KEY-HERE` with your Anthropic API key

### Target Authorization

Edit `config/authorized_targets.json`:

```json
{
  "authorized_targets": [
    {
      "ip": "192.168.79.128",
      "hostname": "test-server-1",
      "description": "Development test environment",
      "owner": "security-team",
      "authorized_until": "2025-12-31"
    },
    {
      "ip": "192.168.79.129",
      "hostname": "test-server-2",
      "description": "Staging environment",
      "owner": "security-team",
      "authorized_until": "2025-12-31"
    },
    {
      "ip": "10.0.0.0/24",
      "hostname": "test-network",
      "description": "Test network subnet",
      "owner": "security-team",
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

**Important:**
- Only add IPs you own or have written permission to test
- Set realistic expiration dates
- Review and update regularly

### Verification

Test your configuration:

```bash
# Activate environment
source venv/bin/activate

# Test CLI
python src/cli.py --help

# Test with a sample scan (if available)
python src/cli.py --scan tests/fixtures/sample_nessus.xml --preview
```

## Service Deployment

For production use, deploy as a systemd service for automated operation.

### Create Service User

Create a dedicated user for running the service:

```bash
# Create user without shell
sudo useradd -r -s /bin/false cvepentest

# Create home directory
sudo mkdir -p /opt/cve-pentest-cli

# Copy application
sudo cp -r . /opt/cve-pentest-cli/

# Set ownership
sudo chown -R cvepentest:cvepentest /opt/cve-pentest-cli

# Secure config files
sudo chmod 600 /opt/cve-pentest-cli/config/*.json
```

### Install Systemd Service

Copy the service file:

```bash
sudo cp systemd/cve-pentest.service /etc/systemd/system/
```

Edit the service file to match your installation:

```bash
sudo nano /etc/systemd/system/cve-pentest.service
```

Update these paths:
- `WorkingDirectory=/opt/cve-pentest-cli`
- `ExecStart=/opt/cve-pentest-cli/venv/bin/python ...`

**Service file content:**

```ini
[Unit]
Description=CVE Pentest Automation Service
After=network.target postgresql.service

[Service]
Type=simple
User=cvepentest
Group=cvepentest
WorkingDirectory=/opt/cve-pentest-cli
Environment="PATH=/opt/cve-pentest-cli/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Run daily scan at 2 AM (customize as needed)
ExecStart=/opt/cve-pentest-cli/venv/bin/python src/cli.py \
    --scan /opt/scans/daily.xml \
    --start \
    --severity HIGH \
    --output /opt/reports/daily.json

# Restart on failure
Restart=on-failure
RestartSec=300

# Security settings
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/cve-pentest-cli/logs /opt/cve-pentest-cli/reports /opt/cve-pentest-cli/config/rag_db

# Resource limits
MemoryLimit=8G
CPUQuota=200%

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=cve-pentest

[Install]
WantedBy=multi-user.target
```

### Enable and Start Service

```bash
# Reload systemd
sudo systemctl daemon-reload

# Enable service to start on boot
sudo systemctl enable cve-pentest

# Start service
sudo systemctl start cve-pentest

# Check status
sudo systemctl status cve-pentest
```

### View Service Logs

```bash
# View recent logs
sudo journalctl -u cve-pentest -n 100

# Follow logs in real-time
sudo journalctl -u cve-pentest -f

# View logs for specific date
sudo journalctl -u cve-pentest --since "2025-01-22" --until "2025-01-23"
```

### Alternative: Cron Job

For scheduled runs instead of a persistent service:

```bash
# Edit crontab
crontab -e

# Add daily run at 2 AM
0 2 * * * /opt/cve-pentest-cli/venv/bin/python /opt/cve-pentest-cli/src/cli.py --scan /opt/scans/daily.xml --start --output /opt/reports/daily_$(date +\%Y\%m\%d).json >> /opt/cve-pentest-cli/logs/cron.log 2>&1
```

## Security Hardening

### File Permissions

```bash
# Application directory
sudo chown -R cvepentest:cvepentest /opt/cve-pentest-cli
sudo chmod 750 /opt/cve-pentest-cli

# Configuration files (sensitive)
sudo chmod 600 /opt/cve-pentest-cli/config/*.json

# Log directory
sudo chmod 750 /opt/cve-pentest-cli/logs
sudo chown cvepentest:adm /opt/cve-pentest-cli/logs

# Report directory
sudo chmod 750 /opt/cve-pentest-cli/reports
```

### Encrypt Configuration Files (Optional)

Use `ansible-vault` or similar:

```bash
# Install ansible
pip install ansible

# Encrypt config files
ansible-vault encrypt config/llm_config.json
ansible-vault encrypt config/authorized_targets.json

# Decrypt when needed
ansible-vault decrypt config/llm_config.json
```

### Network Restrictions

Configure firewall to only allow necessary connections:

```bash
# Install UFW if not present
sudo apt install ufw

# Default deny
sudo ufw default deny outgoing
sudo ufw default deny incoming

# Allow SSH (for management)
sudo ufw allow 22/tcp

# Allow connections to LLM APIs
sudo ufw allow out to api.openai.com port 443
sudo ufw allow out to api.anthropic.com port 443

# Allow connections to authorized targets
sudo ufw allow out to 192.168.79.0/24

# Allow DNS
sudo ufw allow out 53

# Enable firewall
sudo ufw enable
```

### SELinux/AppArmor (Advanced)

For additional security, configure SELinux or AppArmor profiles:

```bash
# AppArmor profile example
sudo nano /etc/apparmor.d/opt.cve-pentest-cli

# Add profile content (example)
#include <tunables/global>

/opt/cve-pentest-cli/venv/bin/python {
  #include <abstractions/base>
  #include <abstractions/python>
  
  /opt/cve-pentest-cli/** r,
  /opt/cve-pentest-cli/logs/** rw,
  /opt/cve-pentest-cli/reports/** rw,
  /opt/cve-pentest-cli/config/rag_db/** rw,
  
  /usr/bin/nmap ix,
  /usr/bin/msfrpcd ix,
}

# Load profile
sudo apparmor_parser -r /etc/apparmor.d/opt.cve-pentest-cli
```

### Audit Logging

Configure audit log forwarding to SIEM:

```bash
# Install filebeat (example for Elastic Stack)
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo apt-key add -
echo "deb https://artifacts.elastic.co/packages/8.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-8.x.list
sudo apt update && sudo apt install filebeat

# Configure filebeat
sudo nano /etc/filebeat/filebeat.yml

# Add input for audit logs
filebeat.inputs:
- type: log
  enabled: true
  paths:
    - /opt/cve-pentest-cli/logs/exploit_audit.log
  json.keys_under_root: true
  tags: ["cve-pentest", "audit"]

# Start filebeat
sudo systemctl enable filebeat
sudo systemctl start filebeat
```

## Monitoring and Logging

### Log Files

The application generates three types of logs:

1. **Application Log**: `logs/cve_pentest.log`
   - General application events
   - Errors and warnings
   - Debug information (with `-v` flag)

2. **Audit Log**: `logs/exploit_audit.log`
   - All exploitation attempts (JSONL format)
   - Security-relevant events
   - Compliance trail

3. **System Logs**: `journalctl -u cve-pentest`
   - Service status
   - Startup/shutdown events

### Log Rotation

Configure logrotate:

```bash
sudo nano /etc/logrotate.d/cve-pentest
```

Add configuration:

```
/opt/cve-pentest-cli/logs/*.log {
    daily
    rotate 30
    compress
    delaycompress
    notifempty
    create 0640 cvepentest adm
    sharedscripts
    postrotate
        systemctl reload cve-pentest > /dev/null 2>&1 || true
    endscript
}
```

### Monitoring Scripts

Create health check script:

```bash
#!/bin/bash
# /opt/cve-pentest-cli/scripts/health_check.sh

# Check service status
if ! systemctl is-active --quiet cve-pentest; then
    echo "CRITICAL: Service is not running"
    exit 2
fi

# Check log file age
LOG_AGE=$(find /opt/cve-pentest-cli/logs/cve_pentest.log -mmin +60 2>/dev/null | wc -l)
if [ "$LOG_AGE" -gt 0 ]; then
    echo "WARNING: No recent log activity"
    exit 1
fi

# Check disk space
DISK_USAGE=$(df -h /opt/cve-pentest-cli | awk 'NR==2 {print $5}' | sed 's/%//')
if [ "$DISK_USAGE" -gt 90 ]; then
    echo "WARNING: Disk usage above 90%"
    exit 1
fi

echo "OK: Service is healthy"
exit 0
```

### Alerting

Set up alerting for critical events:

```bash
# Cron job to check for CRITICAL vulnerabilities in reports
0 * * * * /opt/cve-pentest-cli/scripts/alert_critical.sh
```

Alert script example:

```bash
#!/bin/bash
# /opt/cve-pentest-cli/scripts/alert_critical.sh

REPORT_DIR="/opt/cve-pentest-cli/reports"
LATEST_REPORT=$(ls -t $REPORT_DIR/*.json | head -1)

if [ -f "$LATEST_REPORT" ]; then
    CRITICAL_COUNT=$(jq '.summary.critical_vulnerable' "$LATEST_REPORT")
    
    if [ "$CRITICAL_COUNT" -gt 0 ]; then
        echo "ALERT: $CRITICAL_COUNT critical vulnerabilities found" | \
            mail -s "CRITICAL CVE Alert" security@company.com
    fi
fi
```

## Backup and Recovery

### What to Back Up

1. **Configuration files**: `config/` directory
2. **RAG database**: `config/rag_db/` directory
3. **Reports**: `reports/` directory
4. **Audit logs**: `logs/exploit_audit.log`

### Backup Script

```bash
#!/bin/bash
# /opt/cve-pentest-cli/scripts/backup.sh

BACKUP_DIR="/backup/cve-pentest"
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="$BACKUP_DIR/backup_$DATE.tar.gz"

mkdir -p "$BACKUP_DIR"

tar -czf "$BACKUP_FILE" \
    config/ \
    reports/ \
    logs/exploit_audit.log

# Keep only last 30 days
find "$BACKUP_DIR" -name "backup_*.tar.gz" -mtime +30 -delete

echo "Backup completed: $BACKUP_FILE"
```

Schedule daily backups:

```bash
# Add to crontab
0 3 * * * /opt/cve-pentest-cli/scripts/backup.sh
```

### Recovery

To restore from backup:

```bash
# Extract backup
tar -xzf /backup/cve-pentest/backup_YYYYMMDD_HHMMSS.tar.gz

# Restore configuration
cp -r config/* /opt/cve-pentest-cli/config/

# Restart service
sudo systemctl restart cve-pentest
```

## Upgrading

### Upgrade Process

```bash
# 1. Stop service
sudo systemctl stop cve-pentest

# 2. Backup current installation
sudo tar -czf /backup/cve-pentest-$(date +%Y%m%d).tar.gz /opt/cve-pentest-cli

# 3. Pull latest code
cd /opt/cve-pentest-cli
sudo -u cvepentest git pull

# 4. Update dependencies
source venv/bin/activate
pip install -r requirements.txt --upgrade

# 5. Run database migrations (if any)
# python scripts/migrate.py

# 6. Start service
sudo systemctl start cve-pentest

# 7. Verify
sudo systemctl status cve-pentest
python src/cli.py --help
```

### Version Pinning

For production stability, pin versions in `requirements.txt`:

```
litellm==1.30.0
chromadb==0.4.22
# instead of:
# litellm>=1.30.0
# chromadb>=0.4.22
```

## Troubleshooting

### Service Won't Start

**Check logs:**
```bash
sudo journalctl -u cve-pentest -n 50
```

**Common issues:**
1. Python path incorrect → Verify `ExecStart` in service file
2. Config files missing → Check `/opt/cve-pentest-cli/config/`
3. Permissions → Verify `cvepentest` user owns files

### Metasploit RPC Not Working

```bash
# Check if running
ps aux | grep msfrpcd

# Restart it
pkill msfrpcd
msfrpcd -P msf -S -f -a 127.0.0.1 &

# Check connection
curl http://127.0.0.1:55553/api/
```

### LLM API Errors

**Check API key:**
```bash
# Test OpenAI
curl https://api.openai.com/v1/models \
    -H "Authorization: Bearer YOUR_API_KEY"

# Test Anthropic
curl https://api.anthropic.com/v1/messages \
    -H "x-api-key: YOUR_API_KEY" \
    -H "anthropic-version: 2023-06-01" \
    -H "content-type: application/json" \
    -d '{"model":"claude-3-5-sonnet-20241022","max_tokens":1024,"messages":[{"role":"user","content":"Hello"}]}'
```

### High Memory Usage

- Reduce `--parallel` count
- Use smaller LLM models
- Disable RAG: Set `use_rag: false` in config
- Increase system RAM or add swap

### Disk Space Issues

```bash
# Check usage
df -h /opt/cve-pentest-cli

# Clean old logs
find logs/ -name "*.log" -mtime +30 -delete

# Clean old reports
find reports/ -name "*.json" -mtime +90 -delete

# Vacuum RAG database
python -c "from src.rag.vector_store import VectorStore; vs = VectorStore(); vs.vacuum()"
```

---

**Related Documentation:**
- [User Guide](USER_GUIDE.md)
- [Architecture](ARCHITECTURE.md)
- [Troubleshooting](TROUBLESHOOTING.md)
