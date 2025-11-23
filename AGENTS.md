# AGENTS.md - Development Guidelines for Agentic Coding

## Build/Test Commands

### Testing
- **All tests**: `pytest tests/` or `./scripts/run_tests.sh`
- **Single test**: `pytest tests/unit/test_config.py::TestConfigManager::test_singleton_pattern -v`
- **With coverage**: `pytest tests/unit/test_config.py -v --cov=src --cov-report=term-missing`
- **CI coverage**: `./scripts/run_tests_with_coverage.sh` (enforces 80% minimum)

### Code Quality
- **Format**: `black src/ tests/`
- **Check format**: `black --check src/ tests/`
- **Lint**: `flake8 src/ tests/`
- **Type check**: `mypy src/`
- **Import sort**: `isort src/ tests/`

## Code Style Guidelines

### Python Standards
- **Line length**: 100 characters
- **Indentation**: 4 spaces (no tabs)
- **Quotes**: Double quotes for strings
- **Imports**: Grouped (stdlib, third-party, local) and sorted

### Type Hints
Required for all function signatures and class attributes. Use `typing` module.

### Error Handling
- Use specific exceptions with context
- Log errors appropriately using `logger.error()`, `logger.exception()`
- Never silently catch exceptions

### Docstrings
Google-style docstrings for all public functions and classes.

### Naming Conventions
- Classes: `PascalCase`
- Functions/variables: `snake_case`
- Constants: `UPPER_SNAKE_CASE`
- Private: `_leading_underscore`

### Project Structure
- Models in `src/models/`
- Tools in `src/tools/` inheriting from `BaseTool`
- Parsers in `src/parsers/` inheriting from `BaseParser`
- Configuration via singleton `ConfigManager`
- Logging via global `logger` instance

### Testing
- Unit tests in `tests/unit/`
- Integration tests in `tests/integration/`
- Use fixtures for test data
- Maintain ≥80% code coverage

### Important Constraints
- **NO EMOJIS** anywhere in the codebase
- **NO UNNECESSARY DOCUMENTATION** - only create docs when explicitly requested