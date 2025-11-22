#!/bin/bash

# CI Test Runner with Coverage Enforcement
# This script runs the full test suite with coverage requirements
# Use this for CI/CD pipelines, not for local development

set -e  # Exit on any error

echo "Running full test suite with coverage enforcement..."

# Run all tests with coverage requirement
python -m pytest \
    --cov=src \
    --cov-report=html \
    --cov-report=term-missing \
    --cov-fail-under=80 \
    tests/

echo "All tests passed with sufficient coverage!"

# Optional: Generate coverage report for CI artifacts
if [ "$CI" = "true" ]; then
    echo "Generating coverage artifacts..."
    # Additional CI-specific coverage processing can go here
fi