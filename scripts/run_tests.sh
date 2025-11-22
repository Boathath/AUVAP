#!/bin/bash
# Development Test Runner
# This script runs tests for development without strict coverage enforcement
# Use scripts/run_tests_with_coverage.sh for CI/coverage enforcement

echo "Running unit tests..."
pytest tests/unit -v --cov=src --cov-report=html --cov-report=term-missing

echo ""
echo "Running integration tests..."
pytest tests/integration -v

echo ""
echo "Running performance benchmarks..."
pytest tests/performance -v --benchmark-only

echo ""
echo "Coverage report generated at: htmlcov/index.html"
echo ""
echo "For CI/coverage enforcement, use: scripts/run_tests_with_coverage.sh"
