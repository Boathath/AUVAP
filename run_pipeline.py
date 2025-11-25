#!/usr/bin/env python3
"""
Direct pipeline runner - bypass CLI completely
"""

from datetime import datetime
from pathlib import Path
from src.config.config_manager import ConfigManager
from src.parsers.nessus_parser import NessusParser
from src.parsers.cve_mapper import CVEMapper
from src.pipeline.pentest_pipeline import PentestPipeline
from src.reporting.report_generator import ReportGenerator

def main():
    """Direct pipeline execution"""
    # Configuration
    scan_file = Path("input/scans/VMScan_4efwal.nessus")
    
    print("🚀 Starting direct pipeline execution...")
    
    # Initialize components
    config_manager = ConfigManager()
    cve_mapper = CVEMapper()
    parser = NessusParser(cve_mapper)
    
    # Parse scan file
    print(f"📄 Parsing scan file: {scan_file}")
    cves = parser.parse_file(scan_file)
    print(f"✅ Found {len(cves)} CVE candidates")

    # Filter to specific test CVEs for better testing
    # Include CVEs on different services to test various code paths
    test_cve_ids = [
        "CVE-2016-6662",  # MySQL - auxiliary module (should work)
        "CVE-2011-2523",  # FTP vsftpd backdoor
        "CVE-2017-0144",  # EternalBlue SMB
        "CVE-2010-2075",  # UnrealIRCd backdoor
        "CVE-2019-9193",  # PostgreSQL
    ]
    
    # Filter CVEs to just our test set
    filtered_cves = [c for c in cves if c.cve_id in test_cve_ids]
    
    # If no matches, fall back to first 5
    if not filtered_cves:
        print("⚠️  Test CVEs not found, using first 5")
        filtered_cves = cves[:5]
    else:
        print(f"🎯 Testing {len(filtered_cves)} specific CVEs: {[c.cve_id for c in filtered_cves]}")
    
    # Initialize pipeline
    # Use local Ollama model to avoid API key issues
    pipeline = PentestPipeline(
        config_manager=config_manager,
        model_name="foundation-sec-Q6:latest",  # Use local Ollama model
        dry_run=False,  # Real exploitation mode
        use_rag=True
    )
    
    # Execute pipeline
    print("🔍 Executing verification pipeline...")
    results = pipeline.execute(
        cves=filtered_cves,
        force=True,  # Bypass safety checks for real testing
        max_cves=len(filtered_cves)  # Test all filtered CVEs
    )
    
    # Generate summary for report
    summary = {
        "total_cves": len(cves),
        "verified": len([r for r in results if r.get("verified", False)]),
        "exploitable": len([r for r in results if r.get("exploitable", False)]),
        "exploited": len([r for r in results if r.get("exploited", False)]),
        "confirmed": len([r for r in results if r.get("status") == "CONFIRMED"]),
        "false_positives": len([r for r in results if r.get("status") == "FALSE_POSITIVE"]),
        "errors": len([r for r in results if r.get("status") == "ERROR"]),
        "rag_session": getattr(pipeline, 'rag_session', None),
        "timestamp": datetime.now().isoformat()
    }
    
    # Generate report
    print("📊 Generating report...")
    report_gen = ReportGenerator()
    report_paths = report_gen.generate_report(
        results=results,
        summary=summary,
        format="both",
        output_path=Path("results/pentest_report")
    )
    
    print(f"✅ Pipeline complete! Reports saved to: {report_paths}")
    return 0

if __name__ == "__main__":
    exit(main())