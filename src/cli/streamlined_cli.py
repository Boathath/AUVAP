#!/usr/bin/env python3
"""
Streamlined AUVAP LLM CLI - Single guided flow with LLM configuration
"""

import sys
import os
from pathlib import Path
from typing import List, Optional, Dict, Any
import logging
from datetime import datetime

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm, IntPrompt, FloatPrompt
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeRemainingColumn

# Import AUVAP components
from src.config.config_manager import ConfigManager
from src.parsers.nessus_parser import NessusParser
from src.parsers.cve_mapper import CVEMapper
from src.enrichers.nvd_enricher import NVDEnricher
from src.pipeline.pentest_pipeline import PentestPipeline
from src.reporting.report_generator import ReportGenerator
from src.models.cve_candidate import CVECandidate
from src.utils.display import CVETableDisplay

console = Console()
logger = logging.getLogger(__name__)

class StreamlinedCLI:
    """Streamlined CLI with single guided flow"""
    
    def __init__(self):
        self.config_manager = None
        self.cve_candidates = []
        self.selected_cves = []
        self.pipeline_results = []
        self.current_file = None
        self.llm_config = {}
        
    def start(self):
        """Start the streamlined flow"""
        console.print(Panel.fit(
            "[bold blue]🛡️  AUVAP LLM - Automated Vulnerability Verification[/bold blue]\n"
            "Single guided workflow from scan file to penetration testing report",
            border_style="blue"
        ))
        
        try:
            # Step 1: Initialize and show LLM configuration
            self._initialize_and_show_llm_config()
            
            # Step 2: Load scan file
            self._load_scan_file()
            
            # Step 3: Enrich CVEs with NVD data
            self._enrich_cves()
            
            # Step 4: Filter and select CVEs
            self._filter_and_select_cves()
            
            # Step 5: Run pentesting pipeline
            self._run_pentesting()
            
            # Step 6: Generate reports
            self._generate_reports()
            
            # Step 7: Show final results
            self._show_final_results()
            
        except KeyboardInterrupt:
            console.print("\n[yellow]⚠️  Operation cancelled by user[/yellow]")
            sys.exit(0)
        except Exception as e:
            console.print(f"[red]❌ Error: {e}[/red]")
            logger.exception("Fatal error in streamlined CLI")
            sys.exit(1)
    
    def _initialize_and_show_llm_config(self):
        """Initialize components and show LLM configuration"""
        console.print("\n[bold]🤖 Step 1: Initialize System[/bold]")
        
        with console.status("[bold green]Initializing components..."):
            self.config_manager = ConfigManager()
            self.cve_mapper = CVEMapper()
            self.parser = NessusParser(self.cve_mapper)
            self.display = CVETableDisplay()
            
        console.print("[green]✅ Components initialized successfully[/green]")
        
        # Show current LLM configuration
        try:
            llm_config = self.config_manager.get_llm_config()
            default_model = self.config_manager.get_default_model()
            fallback_models = self.config_manager.get_fallback_models()
            
            console.print("\n[bold]Current LLM Configuration:[/bold]")
            console.print(f"  • Default Model: {default_model}")
            console.print(f"  • Fallback Models: {', '.join(fallback_models)}")
            
            models = llm_config.get('models', {})
            enabled_models = [name for name, config in models.items() if config.get('enabled', False)]
            console.print(f"  • Available Models: {len(enabled_models)} configured")
            
            # Set primary LLM for pipeline
            self.llm_config = {
                'provider': default_model.split('/')[0] if '/' in default_model else 'unknown',
                'model': default_model
            }
            
        except Exception as e:
            console.print(f"[yellow]⚠️  Could not load LLM config: {e}[/yellow]")
            console.print("[yellow]Using default configuration[/yellow]")
            self.llm_config = {'provider': 'openai', 'model': 'gpt-4'}
    
    def _load_scan_file(self):
        """Load and parse scan file"""
        console.print("\n[bold]📁 Step 2: Load Scan File[/bold]")
        
        # Get available scan files
        scan_dir = Path("input/scans")
        sample_dir = Path("input/samples")
        
        available_files = []
        
        # Get files from scans directory
        if scan_dir.exists():
            available_files.extend(list(scan_dir.glob("*.nessus")))
            available_files.extend(list(scan_dir.glob("*.xml")))
        
        # Get files from samples directory  
        if sample_dir.exists():
            available_files.extend(list(sample_dir.glob("*.nessus")))
            available_files.extend(list(sample_dir.glob("*.xml")))
        
        if not available_files:
            console.print("[yellow]⚠️  No scan files found in input/ directories[/yellow]")
            custom_path = Prompt.ask("Enter path to your Nessus/XML file")
            file_path = Path(custom_path)
        else:
            # Display available files
            console.print("\n[bold]Available scan files:[/bold]")
            for i, file_path in enumerate(available_files, 1):
                size_mb = file_path.stat().st_size / (1024 * 1024)
                console.print(f"  {i}) {file_path.name} ({size_mb:.1f} MB)")
            
            choice = IntPrompt.ask(
                "Select file to load",
                choices=[str(i) for i in range(1, len(available_files) + 1)],
                default=1
            )
            file_path = available_files[int(choice) - 1]
        
        # Parse the selected file
        with console.status(f"[bold green]Parsing {file_path.name}..."):
            self.cve_candidates = self.parser.parse_file(file_path)
            self.current_file = file_path
            
        console.print(f"[green]✅ Successfully parsed {len(self.cve_candidates)} CVE candidates[/green]")
        
        # Show summary
        self.display.print_summary(self.cve_candidates)
    
    def _enrich_cves(self):
        """Enrich CVEs with NVD data"""
        console.print("\n[bold]🔍 Step 3: Enriching CVEs with NVD Data[/bold]")
        
        if not Confirm.ask("Enrich CVEs with NVD vulnerability data? (Recommended)", default=True):
            console.print("[yellow]⚠️  Skipping NVD enrichment[/yellow]")
            return
        
        with console.status("[bold green]Fetching NVD data..."):
            self.nvd_enricher = NVDEnricher(cache_file=Path("config/nvd_cache.json"))
            self.cve_candidates = self.nvd_enricher.enrich_batch(self.cve_candidates)
        
        console.print(f"[green]✅ Enriched {len(self.cve_candidates)} CVEs with NVD data[/green]")
        
        # Show enriched summary
        enriched_count = len([cve for cve in self.cve_candidates if cve.cvss_score is not None])
        console.print(f"[blue]📊 {enriched_count} CVEs have CVSS scores[/blue]")
    
    def _filter_and_select_cves(self):
        """Filter and select CVEs for testing"""
        console.print("\n[bold]🎯 Step 4: Filter and Select CVEs for Testing[/bold]")
        
        # Show current CVEs
        console.print(f"\n[bold]Current CVEs ({len(self.cve_candidates)} total):[/bold]")
        self.display.print_table(self.cve_candidates, max_rows=10)
        
        # Ask for filtering
        if Confirm.ask("Apply filters to reduce CVE list?", default=True):
            self._apply_filters()
        
        # Select CVEs for testing
        console.print(f"\n[bold]Select CVEs for Testing ({len(self.cve_candidates)} available):[/bold]")
        
        max_cves = IntPrompt.ask(
            "How many CVEs would you like to test?",
            default=min(10, len(self.cve_candidates))
        )
        
        # Sort by severity and CVSS score for smart selection
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_cves = sorted(
            self.cve_candidates,
            key=lambda cve: (
                severity_order.get(cve.severity or 'UNKNOWN', 4),
                -(cve.cvss_score or 0)
            )
        )
        
        self.selected_cves = sorted_cves[:max_cves]
        
        console.print(f"[green]✅ Selected {len(self.selected_cves)} highest-priority CVEs[/green]")
        self.display.print_table(self.selected_cves, max_rows=5)
    
    def _apply_filters(self):
        """Apply filters to CVE list"""
        console.print("\n[bold]Filter Options:[/bold]")
        
        # Filter by severity
        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        if Confirm.ask("Filter by severity?"):
            severity = Prompt.ask("Select minimum severity", choices=severities, default="MEDIUM")
            min_severity_idx = severities.index(severity)
            allowed_severities = severities[min_severity_idx:]
            self.cve_candidates = [cve for cve in self.cve_candidates if cve.severity in allowed_severities]
            console.print(f"[green]✅ Filtered to {len(self.cve_candidates)} {severity}+ severity CVEs[/green]")
        
        # Filter by CVSS score
        if Confirm.ask("Filter by CVSS score?"):
            min_score = FloatPrompt.ask("Minimum CVSS score", default=5.0)
            self.cve_candidates = [
                cve for cve in self.cve_candidates 
                if cve.cvss_score and cve.cvss_score >= min_score
            ]
            console.print(f"[green]✅ Filtered to {len(self.cve_candidates)} CVEs with CVSS ≥ {min_score}[/green]")
        
        # Filter by service
        if Confirm.ask("Filter by service type?"):
            services = list(set(cve.service for cve in self.cve_candidates))
            service = Prompt.ask("Select service", choices=services)
            self.cve_candidates = [cve for cve in self.cve_candidates if cve.service == service]
            console.print(f"[green]✅ Filtered to {len(self.cve_candidates)} {service} service CVEs[/green]")
    
    def _run_pentesting(self):
        """Run pentesting pipeline"""
        console.print("\n[bold]🚀 Step 5: Run Pentesting Pipeline[/bold]")
        
        # Configuration
        dry_run = Confirm.ask("Use dry-run mode (safe, no actual exploitation)?", default=True)
        use_rag = Confirm.ask("Enable RAG memory system?", default=True)
        
        console.print(f"\n[bold]Pipeline Configuration:[/bold]")
        console.print(f"  • CVEs to test: {len(self.selected_cves)}")
        console.print(f"  • LLM: {self.llm_config['provider']} - {self.llm_config['model']}")
        console.print(f"  • Dry-run: {'Yes' if dry_run else 'No'}")
        console.print(f"  • RAG: {'Enabled' if use_rag else 'Disabled'}")
        
        if not Confirm.ask("\nProceed with pentesting?"):
            return
        
        # Initialize and run pipeline
        with console.status("[bold green]Initializing pipeline..."):
            if self.config_manager is None:
                console.print("[red]❌ Config manager not initialized[/red]")
                return
            pipeline = PentestPipeline(
                config_manager=self.config_manager,
                model_name=self.llm_config.get('model'),
                dry_run=dry_run,
                use_rag=use_rag
            )
        
        # Execute with progress
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeRemainingColumn(),
            console=console
        ) as progress:
            
            task = progress.add_task("[green]Testing CVEs...", total=len(self.selected_cves))
            
            self.pipeline_results = pipeline.execute(
                cves=self.selected_cves,
                force=False,
                max_cves=len(self.selected_cves)
            )
            
            progress.update(task, completed=len(self.selected_cves))
        
        console.print(f"[green]✅ Pipeline completed! Processed {len(self.pipeline_results)} CVEs[/green]")
        self._show_pipeline_summary()
    
    def _show_pipeline_summary(self):
        """Show pipeline results summary"""
        if not self.pipeline_results:
            return
        
        # Create results table
        table = Table(title="Pipeline Results Summary")
        table.add_column("Verdict", style="bold")
        table.add_column("Count", justify="right")
        table.add_column("Percentage", justify="right")
        
        verdict_counts = {}
        for result in self.pipeline_results:
            verdict = result.get('verdict', 'UNKNOWN')
            verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        
        total = len(self.pipeline_results)
        verdict_emojis = {
            'EXPLOITED': '💥',
            'CONFIRMED': '✅', 
            'FALSE_POSITIVE': '❌',
            'ERROR': '⚠️',
            'UNKNOWN': '❓'
        }
        
        for verdict, count in sorted(verdict_counts.items()):
            emoji = verdict_emojis.get(verdict, '')
            percentage = (count / total) * 100
            table.add_row(f"{emoji} {verdict}", str(count), f"{percentage:.1f}%")
        
        console.print(table)
        
        # Show successful exploitations
        exploited = [r for r in self.pipeline_results if r.get('verdict') == 'EXPLOITED']
        if exploited:
            console.print("\n[bold red]💥 Successfully Exploited CVEs:[/bold red]")
            for result in exploited:
                cve_id = result.get('cve_id', 'Unknown')
                target = result.get('target', 'Unknown')
                console.print(f"  • {cve_id} on {target}")
    
    def _generate_reports(self):
        """Generate reports"""
        console.print("\n[bold]📊 Step 6: Generate Reports[/bold]")
        
        # Auto-generate both formats
        format_choice = "both"
        output_path = f"reports/streamlined_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        with console.status("[bold green]Generating reports..."):
            report_gen = ReportGenerator()
            
            # Create summary
            summary = {
                "total_cves": len(self.selected_cves),
                "processed": len(self.pipeline_results),
                "source_file": str(self.current_file) if self.current_file else "streamlined",
                "llm_provider": self.llm_config.get('provider'),
                "llm_model": self.llm_config.get('model'),
                "timestamp": datetime.now().isoformat(),
                "dry_run": True
            }
            
            # Add verdict counts
            verdict_counts = {}
            for result in self.pipeline_results:
                verdict = result.get('verdict', 'UNKNOWN')
                verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
            summary.update(verdict_counts)
            
            # Generate reports
            report_paths = report_gen.generate_report(
                results=self.pipeline_results,
                summary=summary,
                format=format_choice,
                output_path=Path(output_path)
            )
        
        console.print(f"[green]✅ Reports generated successfully![/green]")
        console.print(f"[blue]📁 Location: {report_paths}[/blue]")
        
        self.report_paths = report_paths
    
    def _show_final_results(self):
        """Show final results and exit"""
        console.print("\n" + "="*60)
        console.print(Panel.fit(
            "[bold green]🎉 Pipeline Complete![/bold green]\n"
            f"📁 Reports saved to: {self.report_paths}\n"
            f"🔍 CVEs processed: {len(self.selected_cves)}\n"
            f"🤖 LLM used: {self.llm_config['provider']} - {self.llm_config['model']}",
            border_style="green"
        ))
        
        # Show key findings
        if self.pipeline_results:
            exploited = len([r for r in self.pipeline_results if r.get('verdict') == 'EXPLOITED'])
            confirmed = len([r for r in self.pipeline_results if r.get('verdict') == 'CONFIRMED'])
            
            if exploited > 0:
                console.print(f"[bold red]💥 {exploited} CVE(s) successfully exploited![/bold red]")
            if confirmed > 0:
                console.print(f"[bold yellow]✅ {confirmed} CVE(s) confirmed vulnerable[/bold yellow]")
            
            if exploited == 0 and confirmed == 0:
                console.print("[bold green]🛡️  No exploitable vulnerabilities found[/bold green]")
        
        console.print("\n[bold]Thank you for using AUVAP LLM![/bold]")

def main():
    """Main entry point"""
    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Start streamlined CLI
    cli = StreamlinedCLI()
    cli.start()

if __name__ == "__main__":
    main()