#!/usr/bin/env python3
"""
Test script for the new intelligent module selection system.

This demonstrates how the system now:
1. Queries Metasploit for actual module options and payloads
2. Validates LLM-selected parameters against module requirements
3. Prevents "Unknown datastore option" errors
4. Selects compatible payloads automatically
"""

import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.tools.module_info_provider import ModuleInfoProvider, ModuleInfo
from src.llm.prompts import PromptTemplates
from src.models.cve_candidate import CVECandidate


def test_cve_service_requirements():
    """Test that CVE service requirements are properly defined."""
    print("\n=== Testing CVE Service Requirements ===\n")

    test_cases = [
        ("CVE-2016-6662", 3306, "mysql", True),
        ("CVE-2016-6662", 80, "http", False),  # Wrong port
        ("CVE-2019-8262", 5900, "vnc", True),
        ("CVE-2019-8262", 22, "ssh", False),  # Wrong service
        ("CVE-2017-0144", 445, "smb", True),
        ("CVE-2011-2523", 21, "ftp", True),
    ]

    for cve_id, port, service, expected_compat in test_cases:
        reqs = PromptTemplates.get_cve_requirements(cve_id)
        compat = PromptTemplates.check_service_compatibility(cve_id, port, service)

        status = "PASS" if compat["compatible"] == expected_compat else "FAIL"
        print(f"[{status}] {cve_id} on port {port} ({service})")
        print(f"       Compatible: {compat['compatible']} (expected: {expected_compat})")
        print(f"       Confidence: {compat['confidence']}%")
        if not compat["compatible"]:
            print(f"       Reason: {compat['reason']}")
        print()


def test_module_info_provider():
    """Test the module info provider (without Metasploit connection)."""
    print("\n=== Testing Module Info Provider ===\n")

    provider = ModuleInfoProvider()

    # Test with no client - should handle gracefully
    info = provider.get_module_info("exploit/unix/ftp/vsftpd_234_backdoor")
    if info:
        print(f"Module info returned (is_available={info.is_available})")
    else:
        print("Module info returned None (expected without MSF connection)")

    # Test validation without client
    is_valid, errors, corrected = provider.validate_module_options(
        "exploit/unix/ftp/vsftpd_234_backdoor",
        {"RHOSTS": "192.168.1.1", "ForceExploit": True, "InvalidOption": "test"}
    )
    print(f"\nValidation result: valid={is_valid}")
    print(f"Errors: {errors}")
    print(f"Corrected params: {corrected}")


def test_prompt_generation():
    """Test that prompts include module info."""
    print("\n=== Testing Prompt Generation ===\n")

    # Create a test CVE candidate
    cve = CVECandidate(
        cve_id="CVE-2016-6662",
        target="192.168.1.100",
        port="3306",
        service="mysql",
        severity="HIGH",
    )

    # Test with module details
    module_details = [
        {
            "full_path": "auxiliary/scanner/mysql/mysql_version",
            "description": "MySQL Server Version Enumeration",
            "rank": "normal",
            "platforms": ["unix", "windows"],
            "required_options": ["RHOSTS"],
            "compatible_payloads": [],
            "option_names": ["RHOSTS", "RPORT", "THREADS"],
            "has_force_exploit": False,
            "has_defanged_mode": False,
        },
        {
            "full_path": "auxiliary/admin/mysql/mysql_sql",
            "description": "MySQL SQL Generic Query",
            "rank": "normal",
            "platforms": ["unix", "windows"],
            "required_options": ["RHOSTS", "USERNAME", "PASSWORD", "SQL"],
            "compatible_payloads": [],
            "option_names": ["RHOSTS", "RPORT", "USERNAME", "PASSWORD", "SQL"],
            "has_force_exploit": False,
            "has_defanged_mode": False,
        },
    ]

    prompt = PromptTemplates.plan_exploitation_with_module_info(cve, module_details)

    print("Generated prompt preview (first 1500 chars):")
    print("-" * 60)
    print(prompt[:1500])
    print("-" * 60)
    print(f"\nTotal prompt length: {len(prompt)} chars")


def main():
    print("=" * 70)
    print("INTELLIGENT MODULE SELECTION SYSTEM TEST")
    print("=" * 70)

    test_cve_service_requirements()
    test_module_info_provider()
    test_prompt_generation()

    print("\n" + "=" * 70)
    print("ALL TESTS COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()
