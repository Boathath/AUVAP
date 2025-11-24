#!/usr/bin/env python3
"""
Test script to verify exploitation escalation flow
"""
import logging
import sys

# Setup logging to see the escalation steps
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

from src.config.config_manager import ConfigManager
from src.models.cve_candidate import CVECandidate
from src.llm.llm_manager import LLMManager
from src.tools.tool_executor import ToolExecutor
from src.rag.rag_manager import RAGManager
from src.pipeline.cve_verifier import CVEVerifier
from src.safety.safety_governor import SafetyGovernor

def test_escalation():
    """Test the exploitation escalation logic with CVE-2010-2075"""
    
    print("\n" + "="*60)
    print("TESTING EXPLOITATION ESCALATION FLOW")
    print("="*60)
    
    # Create a test CVE candidate (from the report)
    cve = CVECandidate(
        cve_id="CVE-2010-2075",
        target="192.168.187.129",
        port=6667,
        service="UnrealIRCd",
        version="3.2.8.1",
        severity="HIGH",
        cvss_score=9.8,
        description="UnrealIRCd backdoor command execution"
    )
    
    print(f"\nTest CVE: {cve.cve_id}")
    print(f"Target: {cve.get_target_string()}")
    print(f"Service: {cve.service} {cve.version}")
    
    # Initialize components
    print("\n[1] Initializing components...")
    config_manager = ConfigManager()
    llm_manager = LLMManager()
    safety_governor = SafetyGovernor(config_manager)
    tool_executor = ToolExecutor(config_manager, safety_governor)
    
    # Initialize RAG (optional)
    try:
        rag_manager = RAGManager()
        rag_manager.start_session(target="test")
        print("    RAG: Enabled")
    except Exception as e:
        rag_manager = None
        print(f"    RAG: Disabled ({e})")
    
    # Create verifier with escalation enabled
    verifier = CVEVerifier(
        llm_manager=llm_manager,
        tool_executor=tool_executor,
        rag_manager=rag_manager,
        dry_run=False,  # Real execution
        max_retries=1,
        enable_fallback=True  # Enable escalation
    )
    
    print("\n[2] Testing CVE-to-module mapping...")
    known_module = verifier._get_known_module_for_cve(cve)
    if known_module:
        print(f"    Found known module: {known_module.get('name')}")
        print(f"    Payload: {known_module.get('payload')}")
    else:
        print("    No known module mapping found")
    
    print("\n[3] Testing exploitation plan generation...")
    # Simulate confirmation evidence
    confirmation_evidence = [
        "Detection: Vulnerability confirmed by scan",
        "UnrealIRCd 3.2.8.1 detected on port 6667",
        "Backdoor vulnerability confirmed"
    ]
    
    exploit_plan = verifier._generate_exploitation_plan(
        cve=cve,
        available_modules=[],  # Empty to test fallback to known modules
        confirmation_evidence=confirmation_evidence,
        model_name=None
    )
    
    if exploit_plan:
        print(f"    Generated plan:")
        print(f"      Tool: {exploit_plan.get('tool')}")
        print(f"      Module: {exploit_plan.get('params', {}).get('module')}")
        print(f"      Payload: {exploit_plan.get('params', {}).get('payload')}")
        print(f"      Rationale: {exploit_plan.get('rationale', 'N/A')[:80]}...")
    else:
        print("    Failed to generate exploitation plan")
    
    print("\n[4] Running full verification (with escalation)...")
    print("    This will attempt real exploitation if Metasploit is available")
    
    # Check Metasploit availability first
    msf_tool = tool_executor.get_tool('metasploit_exploit')
    if msf_tool:
        availability = msf_tool.check_availability()
        if availability.success:
            print("    Metasploit: Available")
        else:
            print(f"    Metasploit: Unavailable ({availability.error})")
            print("    Skipping full test - Metasploit not running")
            return
    
    # Run full verification
    result = verifier.verify(cve, model_name=None, force=True)
    
    print("\n[5] Verification Result:")
    print(f"    CVE: {result.get('cve_id')}")
    print(f"    Verdict: {result.get('verdict')}")
    print(f"    Confidence: {result.get('confidence')}")
    print(f"    Pentest Attempted: {result.get('pentest_attempted')}")
    print(f"    Tool Used: {result.get('tool_used')}")
    print(f"    Evidence:")
    for ev in result.get('evidence', [])[:5]:
        print(f"      - {ev[:80]}")
    
    if result.get('pentest_failed_reasons'):
        print(f"    Failed Reasons:")
        for reason in result.get('pentest_failed_reasons', []):
            print(f"      - {reason}")
    
    print("\n" + "="*60)
    print("TEST COMPLETE")
    print("="*60)
    
    return result

if __name__ == "__main__":
    try:
        result = test_escalation()
        sys.exit(0 if result else 1)
    except KeyboardInterrupt:
        print("\nTest interrupted")
        sys.exit(1)
    except Exception as e:
        print(f"\nTest failed with error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
