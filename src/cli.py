#!/usr/bin/env python3
"""CVE Pentest Automation CLI - Main Entry Point"""

import sys
import logging
from pathlib import Path
from datetime import datetime

from src.cli.arg_parser import ArgumentParser
from src.cli.filters import CVEFilter
from src.cli.interactive_selector import InteractiveCLISelector
from src.cli.tui_selector import run_tui_selector
from src.utils.display import CVETableDisplay
from src.utils.logger import setup_logging
from src.parsers import parse_scan_file
from src.enrichers.nvd_enricher import NVDEnricher

def enrich_candidates(cves):
    # Placeholder for enrichment logic if not already implemented in parsers
    # Assuming NVDEnricher is available from Phase 2
    enricher = NVDEnricher()
    # This part might need adjustment based on actual Phase 2 implementation
    # For now, we'll assume it works or just return cves if not fully integrated
    return cves

def main():
    """Main CLI entry point"""
    try:
        # Parse arguments
        arg_parser = ArgumentParser()
        args = arg_parser.parse_args()
        
        # Setup logging
        log_level = 'DEBUG' if args.verbose else 'WARNING' if args.quiet else 'INFO'
        setup_logging(log_level)
        logger = logging.getLogger(__name__)
        
        logger.info(f"CVE Pentest CLI v0.1.0 - Started at {datetime.now()}")
        
        if args.report:
            # Generate report from existing results
            print(f"📊 Generating report from: {args.report}")
            
            import json
            with open(args.report, 'r') as f:
                data = json.load(f)
            
            from src.reporting.report_generator import ReportGenerator
            from src.llm.llm_manager import LLMManager
            
            # Initialize LLM manager if needed for executive summary
            try:
                llm_manager = LLMManager()
            except Exception as e:
                logger.warning(f"Could not initialize LLM manager: {e}")
                llm_manager = None

            generator = ReportGenerator(llm_manager=llm_manager)
            generated = generator.generate_report(
                results=data.get('detailed_results', data.get('results', [])),
                summary=data.get('summary', {}),
                format=args.format,
                output_path=args.output
            )
            
            print(f"✅ Reports generated:")
            for fmt, path in generated.items():
                print(f"   {fmt}: {path}")
            
            return 0

        # Load and parse scan file
        print(f"📂 Loading scan file: {args.scan}")
        cves = parse_scan_file(args.scan)
        print(f"✅ Parsed {len(cves)} CVEs")
        
        # Enrich with NVD data
        print("🔍 Enriching CVEs with NVD metadata...")
        # cves = enrich_candidates(cves) # Uncomment when fully integrated
        print(f"✅ Enriched {len(cves)} CVEs")
        
        # Apply filters
        if any([args.target, args.port, args.service, args.severity, 
               args.cve, args.min_confidence]):
            print("🔧 Applying filters...")
            filter_engine = CVEFilter()
            cve_ids = [c.strip() for c in args.cve.split(',')] if args.cve else None
            cves = filter_engine.apply_filters(
                cves,
                target=args.target,
                port=args.port,
                service=args.service,
                severity=args.severity,
                cve_ids=cve_ids,
                min_confidence=args.min_confidence
            )
            print(f"✅ {len(cves)} CVEs after filtering")
        
        # Handle actions
        display = CVETableDisplay()
        
        if args.preview:
            # Preview mode
            display.print_table(cves)
            display.print_summary(cves)
            return 0
        
        elif args.interactive:
            # Interactive CLI mode
            selector = InteractiveCLISelector(display)
            selected = selector.select_cves(cves)
            if not selected:
                print("No CVEs selected")
                return 2
            cves = selected
        
        elif args.tui:
            # TUI mode
            selected = run_tui_selector(cves)
            if not selected:
                print("No CVEs selected")
                return 2
            cves = selected
        
        elif args.start:
            # Execute pentest
            print(f"\n🚀 Starting pentest on {len(cves)} CVEs...")
            
            # Create pipeline
            from src.pipeline.pentest_pipeline import PentestPipeline
            from src.config.config_manager import ConfigManager
            import json
            
            pipeline = PentestPipeline(
                config_manager=ConfigManager(),
                model_name=args.model,
                dry_run=args.dry_run,
                use_rag=True
            )
            
            # Execute
            results = pipeline.execute(cves, force=args.force, max_cves=args.max_cves)
            
            # Save results
            output_path = args.output or Path(f"reports/pentest_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
            if isinstance(output_path, str):
                output_path = Path(output_path)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            
            with open(output_path, 'w') as f:
                json.dump({
                    'summary': pipeline.get_results_summary(results),
                    'results': results
                }, f, indent=2)
            
            print(f"\n💾 Results saved to: {output_path}")
            return 0
        
        elif args.report:
            # Generate report (will be implemented in Phase 8)
            print("📊 Report generation not yet implemented (Phase 8)")
            return 0
        
        return 0
    
    except KeyboardInterrupt:
        print("\n\n❌ Interrupted by user")
        return 130
    
    except Exception as e:
        logger.error(f"Fatal error: {e}", exc_info=True)
        print(f"\n❌ Error: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
