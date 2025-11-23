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
    
    # Initialize pipeline
    pipeline = PentestPipeline(
        config_manager=config_manager,
        model_name=None,
        dry_run=False,  # Real exploitation mode
        use_rag=True
    )
    
    # Execute pipeline
    print("🔍 Executing verification pipeline...")
    results = pipeline.execute(
        cves=cves,
        force=True,  # Bypass safety checks for real testing
        max_cves=5  # Limit for demo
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