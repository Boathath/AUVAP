#!/bin/bash
# Run test suite with coverage

echo "Running unit tests..."
pytest tests/unit -v --cov=src --cov-report=html

echo ""
echo "Running integration tests..."
pytest tests/integration -v

echo ""
echo "Running performance benchmarks..."
pytest tests/performance -v --benchmark-only

echo ""
echo "Coverage report generated at: htmlcov/index.html"
