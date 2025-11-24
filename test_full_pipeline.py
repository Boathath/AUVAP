#!/usr/bin/env python3
"""
Full pipeline test with multiple CVEs from the report
"""
import logging
import json
from pathlib import Path
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

from src.config.config_manager import ConfigManager
from src.models.cve_candidate import CVECandidate
from src.pipeline.pentest_pipeline import PentestPipeline

def test_pipeline():
    """Test the full pipeline with CVEs from the report"""
    
    print("\n" + "="*60)
    print("FULL PIPELINE TEST - EXPLOITATION ESCALATION")
    print("="*60)
    
    # Create test CVE candidates from the report
    cves = [
        CVECandidate(
            cve_id="CVE-2010-2075",
            target="192.168.187.129",
            port=6667,
            service="UnrealIRCd",
            version="3.2.8.1",
            severity="HIGH",
            cvss_score=9.8,
            description="UnrealIRCd backdoor command execution"
        ),
        CVECandidate(
            cve_id="CVE-2008-0166",
            target="192.168.187.129",
            port=22,
            service="OpenSSH",
            version="4.7p1",
            severity="HIGH",
            cvss_score=7.5,
            description="OpenSSL Predictable Random Number Generator (Debian)"
        ),
    ]
    
    print(f"\nTesting {len(cves)} CVEs:")
    for cve in cves:
        print(f"  - {cve.cve_id}: {cve.service} on port {cve.port}")
    
    # Initialize pipeline
    print("\n[1] Initializing pipeline...")
    config_manager = ConfigManager()
    pipeline = PentestPipeline(
        config_manager=config_manager,
        model_name=None,
        dry_run=False,
        use_rag=True,
        max_retries=1,
        enable_fallback=True
    )
    
    # Execute pipeline
    print("\n[2] Executing pipeline...")
    results = pipeline.execute(
        cves=cves,
        force=True,
        max_cves=2
    )
    
    # Summarize results
    print("\n" + "="*60)
    print("RESULTS SUMMARY")
    print("="*60)
    
    for result in results:
        print(f"\n{result.get('cve_id')}:")
        print(f"  Verdict: {result.get('verdict')}")
        print(f"  Confidence: {result.get('confidence')}")
        print(f"  Pentest Attempted: {result.get('pentest_attempted')}")
        print(f"  Tool Used: {result.get('tool_used')}")
        
        evidence = result.get('evidence', [])[:3]
        if evidence:
            print(f"  Evidence:")
            for ev in evidence:
                print(f"    - {ev[:70]}...")
    
    # Save results
    output_path = Path("reports/test_pipeline_result.json")
    output_path.parent.mkdir(exist_ok=True)
    
    with open(output_path, 'w') as f:
        json.dump({
            "timestamp": datetime.now().isoformat(),
            "results": results
        }, f, indent=2)
    
    print(f"\n\nResults saved to: {output_path}")
    
    # Count successes
    exploited = len([r for r in results if r.get('verdict') in ['EXPLOITED', 'COMPROMISED']])
    confirmed = len([r for r in results if r.get('verdict') == 'CONFIRMED'])
    pentest_attempts = len([r for r in results if r.get('pentest_attempted')])
    
    print(f"\nStats:")
    print(f"  Total: {len(results)}")
    print(f"  Exploited/Compromised: {exploited}")
    print(f"  Confirmed (detection only): {confirmed}")
    print(f"  Pentest Attempts: {pentest_attempts}")
    
    return results

if __name__ == "__main__":
    try:
        results = test_pipeline()
    except KeyboardInterrupt:
        print("\nTest interrupted")
    except Exception as e:
        print(f"\nTest failed: {e}")
        import traceback
        traceback.print_exc()
