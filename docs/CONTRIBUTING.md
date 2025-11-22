# Contributing Guidelines

Thank you for considering contributing to CVE Pentest Automation CLI!

## Table of Contents

1. [Code of Conduct](#code-of-conduct)
2. [Getting Started](#getting-started)
3. [Development Setup](#development-setup)
4. [Coding Standards](#coding-standards)
5. [Testing](#testing)
6. [Pull Request Process](#pull-request-process)
7. [Adding New Features](#adding-new-features)
8. [Documentation](#documentation)

## Code of Conduct

- Be respectful and inclusive
- Focus on constructive feedback
- Help newcomers learn
- Report security issues privately
- Follow ethical hacking principles

## Getting Started

1. **Fork the repository**
   ```bash
   # Click "Fork" on GitHub
   git clone https://github.com/your-username/cve-pentest-cli.git
   cd cve-pentest-cli
   ```

2. **Create a branch**
   ```bash
   git checkout -b feature/your-feature-name
   # or
   git checkout -b fix/issue-description
   ```

3. **Make your changes**
   - Write code
   - Add tests
   - Update documentation

4. **Submit a pull request**
   - Push to your fork
   - Create PR on main repository

## Development Setup

### Prerequisites

- Python 3.11+
- Git
- Virtual environment tool

### Setup Steps

```bash
# Clone your fork
git clone https://github.com/your-username/cve-pentest-cli.git
cd cve-pentest-cli

# Add upstream remote
git remote add upstream https://github.com/yourusername/cve-pentest-cli.git

# Create virtual environment
python3.11 -m venv venv
source venv/bin/activate

# Install development dependencies
pip install -r requirements.txt
pip install -r requirements-dev.txt  # If exists

# Install pre-commit hooks
pre-commit install  # If using pre-commit

# Run tests to verify setup
pytest tests/
```

## Coding Standards

### Python Style Guide

Follow **PEP 8** with these specifics:

- **Line length**: 100 characters (not 79)
- **Indentation**: 4 spaces (no tabs)
- **Quotes**: Double quotes for strings
- **Imports**: Grouped and sorted (stdlib, third-party, local)

### Code Formatting

Use **Black** for automatic formatting:

```bash
# Install Black
pip install black

# Format code
black src/ tests/

# Check without modifying
black --check src/ tests/
```

### Import Organization

```python
# Standard library imports
import json
import logging
from pathlib import Path
from typing import List, Optional

# Third-party imports
import requests
from rich.console import Console

# Local application imports
from src.models.cve_candidate import CVECandidate
from src.utils.logger import setup_logging
```

### Type Hints

Use type hints for all function signatures:

```python
from typing import List, Optional, Dict, Any

def process_cves(
    cves: List[CVECandidate],
    severity: Optional[str] = None,
    confidence: int = 0
) -> List[CVECandidate]:
    """Process and filter CVE candidates.
    
    Args:
        cves: List of CVE candidates to process
        severity: Optional severity filter
        confidence: Minimum confidence score (0-100)
    
    Returns:
        Filtered list of CVE candidates
    """
    ...
```

### Docstrings

Use Google-style docstrings:

```python
def verify_cve(cve: CVECandidate, tools: List[str]) -> VerificationResult:
    """Verify a CVE vulnerability on the target.
    
    This function orchestrates the verification process including
    LLM planning, tool execution, and result evaluation.
    
    Args:
        cve: The CVE candidate to verify
        tools: List of tool names to use
    
    Returns:
        VerificationResult containing status and evidence
    
    Raises:
        SecurityError: If target is not authorized
        ToolExecutionError: If tool execution fails
        
    Example:
        >>> cve = CVECandidate(cve_id="CVE-2021-34527", ...)
        >>> result = verify_cve(cve, ["nmap", "metasploit"])
        >>> print(result.status)
        "VULNERABLE"
    """
    ...
```

### Error Handling

- Use specific exceptions
- Always provide error context
- Log errors appropriately

```python
# Good
try:
    result = execute_tool(tool, params)
except ToolTimeoutError as e:
    logger.error(f"Tool {tool.name} timed out after {e.timeout}s")
    raise ToolExecutionError(f"Timeout executing {tool.name}") from e

# Bad
try:
    result = execute_tool(tool, params)
except Exception:
    pass  # Silent failure!
```

### Logging

Use appropriate log levels:

```python
logger.debug(f"Processing CVE {cve.cve_id}")  # Detailed info
logger.info(f"Starting verification of {cve.cve_id}")  # Important events
logger.warning(f"Target {ip} not in whitelist")  # Potential issues
logger.error(f"Failed to execute tool: {error}")  # Errors
logger.critical(f"System failure: {error}")  # Critical failures
```

## Testing

### Running Tests

```bash
# Run all tests
pytest tests/

# Run specific test file
pytest tests/unit/test_parsers.py

# Run with coverage
pytest --cov=src tests/

# Run only unit tests
pytest tests/unit/

# Run only integration tests
pytest tests/integration/

# Run with verbose output
pytest -v tests/
```

### Writing Tests

#### Unit Tests

```python
# tests/unit/test_filters.py
import pytest
from src.cli.filters import CVEFilter
from src.models.cve_candidate import CVECandidate

def test_filter_by_severity():
    """Test filtering CVEs by severity level."""
    cves = [
        CVECandidate(cve_id="CVE-2021-1", severity="HIGH", ...),
        CVECandidate(cve_id="CVE-2021-2", severity="CRITICAL", ...),
        CVECandidate(cve_id="CVE-2021-3", severity="LOW", ...),
    ]
    
    filter = CVEFilter(severity="HIGH")
    filtered = filter.apply(cves)
    
    assert len(filtered) == 1
    assert filtered[0].cve_id == "CVE-2021-1"

def test_filter_invalid_severity():
    """Test that invalid severity raises ValueError."""
    with pytest.raises(ValueError, match="Invalid severity"):
        CVEFilter(severity="INVALID")
```

#### Integration Tests

```python
# tests/integration/test_pipeline.py
import pytest
from src.pipeline.pentest_pipeline import PentestPipeline

@pytest.mark.integration
def test_end_to_end_verification(sample_scan_file, test_config):
    """Test complete verification workflow."""
    pipeline = PentestPipeline(config=test_config)
    
    results = pipeline.run(scan_file=sample_scan_file)
    
    assert len(results) > 0
    assert all(r.status in ["VULNERABLE", "NOT_VULNERABLE", "INCONCLUSIVE"] 
               for r in results)
```

#### Test Fixtures

```python
# tests/conftest.py
import pytest
from pathlib import Path

@pytest.fixture
def sample_nessus_file():
    """Provide path to sample Nessus file."""
    return Path("tests/fixtures/sample_nessus.xml")

@pytest.fixture
def mock_llm_response():
    """Provide mock LLM response."""
    return {
        "plan": "Use nmap to verify...",
        "tools": ["nmap"],
        "confidence": "HIGH"
    }
```

### Test Coverage

Maintain **≥80% code coverage**:

```bash
# Generate coverage report
pytest --cov=src --cov-report=html tests/

# View report
open htmlcov/index.html
```

## Pull Request Process

### Before Submitting

1. **Update your branch**
   ```bash
   git fetch upstream
   git rebase upstream/main
   ```

2. **Run tests**
   ```bash
   pytest tests/
   black --check src/ tests/
   ```

3. **Update documentation**
   - Add docstrings
   - Update relevant .md files
   - Add examples if needed

4. **Write clear commit messages**
   ```
   Add support for custom tool plugins
   
   - Implement ToolPlugin base class
   - Add plugin discovery mechanism
   - Update documentation with plugin guide
   
   Fixes #123
   ```

### Submitting

1. **Push to your fork**
   ```bash
   git push origin feature/your-feature-name
   ```

2. **Create pull request**
   - Go to GitHub
   - Click "New Pull Request"
   - Fill out template

3. **PR Description Template**
   ```markdown
   ## Description
   Brief description of changes
   
   ## Type of Change
   - [ ] Bug fix
   - [ ] New feature
   - [ ] Breaking change
   - [ ] Documentation update
   
   ## Testing
   - [ ] Tests pass locally
   - [ ] New tests added
   - [ ] Coverage maintained/improved
   
   ## Checklist
   - [ ] Code follows style guidelines
   - [ ] Self-review completed
   - [ ] Documentation updated
   - [ ] No new warnings
   ```

### Review Process

- Maintainers will review within 3-5 days
- Address feedback promptly
- Keep discussions professional
- Be open to suggestions

### Merging

- PRs require at least 1 approval
- All tests must pass
- No merge conflicts
- Squash and merge for feature PRs
- Regular merge for bug fixes

## Adding New Features

### Adding a New LLM Provider

Already supported via LiteLLM - just add to config!

### Adding a New Tool

1. **Create tool class**
   ```python
   # src/tools/my_tool.py
   from src.tools.base import BaseTool, ToolResult
   
   class MyTool(BaseTool):
       def __init__(self):
           super().__init__(name="mytool")
       
       def execute(self, params: dict) -> ToolResult:
           """Execute the tool."""
           # Implementation
           ...
       
       def parse_output(self, output: str) -> dict:
           """Parse tool output."""
           # Implementation
           ...
   ```

2. **Register tool**
   ```python
   # src/tools/__init__.py
   from src.tools.my_tool import MyTool
   
   AVAILABLE_TOOLS = {
       "nmap": NmapTool,
       "metasploit": MetasploitTool,
       "mytool": MyTool,  # Add here
   }
   ```

3. **Add tests**
   ```python
   # tests/unit/test_my_tool.py
   def test_my_tool_execution():
       tool = MyTool()
       result = tool.execute({"param": "value"})
       assert result.success
   ```

4. **Update documentation**
   - Add to USER_GUIDE.md
   - Add to ARCHITECTURE.md
   - Add example usage

### Adding a New Parser

```python
# src/parsers/my_scanner_parser.py
from src.parsers.base import BaseParser
from src.models.cve_candidate import CVECandidate

class MyScannerParser(BaseParser):
    def parse(self, file_path: str) -> List[CVECandidate]:
        """Parse My Scanner format."""
        # Implementation
        ...

# Register in src/parsers/__init__.py
def parse_scan_file(path: Path) -> List[CVECandidate]:
    if path.suffix == ".myscan":
        return MyScannerParser().parse(str(path))
    ...
```

### Adding a New Report Format

```python
# src/reporting/html_reporter.py
from src.reporting.base import BaseReporter

class HTMLReporter(BaseReporter):
    def generate(self, results: List[VerificationResult]) -> str:
        """Generate HTML report."""
        # Implementation
        ...

# Register in src/reporting/__init__.py
REPORTERS = {
    "json": JSONReporter,
    "markdown": MarkdownReporter,
    "html": HTMLReporter,  # Add here
}
```

## Documentation

### Documentation Standards

- Clear and concise
- Include examples
- Keep up to date with code
- Use proper markdown formatting

### Updating Documentation

When adding features:

1. **README.md**: Update if user-facing
2. **docs/USER_GUIDE.md**: Add usage examples
3. **docs/ARCHITECTURE.md**: Explain design decisions
4. **Docstrings**: Document all public APIs

### Documentation Structure

```
docs/
├── USER_GUIDE.md       # How to use
├── ARCHITECTURE.md     # How it works
├── DEPLOYMENT.md       # How to deploy
├── TROUBLESHOOTING.md  # How to fix issues
└── CONTRIBUTING.md     # How to contribute (this file)
```

## Code Review Guidelines

### As a Reviewer

- Be constructive and kind
- Explain why, not just what
- Approve or request changes clearly
- Test the changes if possible

### As an Author

- Respond to all comments
- Don't take feedback personally
- Ask questions if unclear
- Update PR based on feedback

## Questions?

- **General**: Open a [Discussion](https://github.com/yourusername/cve-pentest-cli/discussions)
- **Bugs**: Open an [Issue](https://github.com/yourusername/cve-pentest-cli/issues)
- **Security**: Email security@example.com (private)

---

**Thank you for contributing!** 🎉
