# CVE Pentest Automation CLI - Documentation Index

Complete guide to all documentation for the CVE Pentest Automation CLI.

## Quick Start

**New to the project?** Start here:
1. [README.md](README.md) - Project overview and quick start
2. [docs/USER_GUIDE.md](docs/USER_GUIDE.md) - Complete usage guide
3. [scripts/install.sh](scripts/install.sh) - Automated installation

## Core Documentation

### User-Facing Documentation

| Document | Description | Audience |
|----------|-------------|----------|
| [README.md](README.md) | Project overview, features, and quick start | Everyone |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Complete usage instructions and examples | End Users |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Common issues and solutions | End Users |
| [CHANGELOG.md](CHANGELOG.md) | Version history and release notes | Everyone |
| [LICENSE](LICENSE) | MIT License and usage terms | Everyone |

### Technical Documentation

| Document | Description | Audience |
|----------|-------------|----------|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design and component details | Developers, Architects |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Production deployment guide | DevOps, SysAdmins |
| [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) | Development guidelines and standards | Contributors |

## Installation & Deployment

### Scripts

| Script | Purpose | Usage |
|--------|---------|-------|
| [scripts/install.sh](scripts/install.sh) | Automated installation | `./scripts/install.sh` |
| [scripts/run_tests.sh](scripts/run_tests.sh) | Run test suite | `./scripts/run_tests.sh` |

### Service Configuration

| File | Purpose | Usage |
|------|---------|-------|
| [systemd/cve-pentest.service](systemd/cve-pentest.service) | Systemd service file | Copy to `/etc/systemd/system/` |

## Configuration

### Example Configurations

| File | Purpose | Action Required |
|------|---------|-----------------|
| [config/llm_config.json.example](config/llm_config.json.example) | LLM provider configuration | Copy to `llm_config.json` and add API keys |
| [config/authorized_targets.json.example](config/authorized_targets.json.example) | Target whitelist | Copy to `authorized_targets.json` and add targets |
| [config/task_config.json.example](config/task_config.json.example) | Task settings | Copy to `task_config.json` (optional) |

## Documentation by Use Case

### I want to...

#### ...install the tool
1. Read [README.md](README.md#installation)
2. Run [scripts/install.sh](scripts/install.sh)
3. Follow [docs/USER_GUIDE.md](docs/USER_GUIDE.md#installation)

#### ...use the tool
1. Read [README.md](README.md#quick-start)
2. Follow [docs/USER_GUIDE.md](docs/USER_GUIDE.md#basic-usage)
3. Try [example workflows](docs/USER_GUIDE.md#common-workflows)

#### ...deploy to production
1. Read [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
2. Review [security hardening](docs/DEPLOYMENT.md#security-hardening)
3. Set up [monitoring](docs/DEPLOYMENT.md#monitoring-and-logging)

#### ...understand how it works
1. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
2. Review [component architecture](docs/ARCHITECTURE.md#component-architecture)
3. Study [data flow](docs/ARCHITECTURE.md#data-flow)

#### ...contribute code
1. Read [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)
2. Set up [development environment](docs/CONTRIBUTING.md#development-setup)
3. Follow [coding standards](docs/CONTRIBUTING.md#coding-standards)

#### ...fix a problem
1. Check [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
2. Enable [debug logging](docs/TROUBLESHOOTING.md#enable-debug-logging)
3. Report [issues on GitHub](https://github.com/yourusername/cve-pentest-cli/issues)

## Documentation Statistics

| Category | Files | Total Lines | Word Count (est.) |
|----------|-------|-------------|-------------------|
| User Documentation | 3 | 2,026 | ~15,000 |
| Technical Documentation | 3 | 2,209 | ~16,500 |
| Project Files | 2 | 209 | ~1,500 |
| Scripts | 2 | - | - |
| Config Examples | 3 | - | - |
| **Total** | **13** | **4,444** | **~33,000 words** |

## Documentation Standards

All documentation follows these standards:

- **Format**: GitHub-flavored Markdown
- **Style**: Clear, concise, professional
- **Structure**: Table of contents, sections, examples
- **Code**: Syntax highlighting, tested examples
- **Links**: Cross-referenced, verified
- **Maintenance**: Updated with each release

## Version Information

- **Documentation Version**: 1.0.0
- **Last Updated**: 2025-01-22
- **Status**: Production Ready

## Getting Help

- **Issues**: [GitHub Issues](https://github.com/yourusername/cve-pentest-cli/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/cve-pentest-cli/discussions)
- **Email**: security@example.com

## Contributing to Documentation

Documentation contributions are welcome! See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md#documentation) for:

- Documentation standards
- How to update docs
- Review process
- Style guidelines

---

**Need help finding something?** Use your browser's search (Ctrl+F) or GitHub's search feature.
