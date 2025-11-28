#!/usr/bin/env python3
"""
Streamlined AUVAP LLM CLI - Single guided flow with LLM configuration

Usage:
    python -m src.cli.streamlined_cli [OPTIONS]

Options:
    --no-cot    Disable Chain of Thought reasoning
"""

import sys
import os
import argparse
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
    
    def __init__(self, use_cot: bool = True):
        self.config_manager = None
        self.cve_candidates = []
        self.selected_cves = []
        self.pipeline_results = []
        self.current_file = None
        self.llm_config = {}
        self.use_cot = use_cot
        
    def start(self):
        """Start the streamlined flow"""
        cot_status = "enabled" if self.use_cot else "disabled"
        console.print(Panel.fit(
            "[bold blue]AUVAP LLM - Automated Vulnerability Verification[/bold blue]\n"
            f"Single guided workflow from scan file to penetration testing report\n"
            f"Chain of Thought reasoning: {cot_status}",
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
            console.print("\n[yellow]Operation cancelled by user[/yellow]")
            sys.exit(0)
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            logger.exception("Fatal error in streamlined CLI")
            sys.exit(1)
    
    def _initialize_and_show_llm_config(self):
        """Initialize components and show LLM configuration"""
        console.print("\n[bold]Step 1: Initialize System[/bold]")
        
        with console.status("[bold green]Initializing components..."):
            self.config_manager = ConfigManager()
            self.cve_mapper = CVEMapper()
            self.parser = NessusParser(self.cve_mapper)
            self.display = CVETableDisplay()
            
        console.print("[green]Components initialized successfully[/green]")
        
        # Show current LLM configuration and allow model selection
        try:
            if not self.config_manager:
                raise RuntimeError("Config manager not initialized")
                
            llm_config = self.config_manager.get_llm_config()
            default_model = self.config_manager.get_default_model()
            fallback_models = self.config_manager.get_fallback_models()
            
            console.print("\n[bold]Current LLM Configuration:[/bold]")
            console.print(f"  - Default Model: {default_model}")
            console.print(f"  - Fallback Models: {', '.join(fallback_models)}")
            
            models = llm_config.get("models", {})
            available_models = list(models.keys())
            console.print(f"  - Available Models: {len(available_models)} configured")
            
            # Ask if user wants to change the model
            if Confirm.ask("\nChange the LLM model?", default=False):
                selected_model = self._select_model(available_models, default_model)
            else:
                selected_model = default_model
            
            # Set primary LLM for pipeline
            self.llm_config = {
                "provider": selected_model.split("/")[0] if "/" in selected_model else "unknown",
                "model": selected_model
            }
            
            console.print(f"[green]Using model: {selected_model}[/green]")
            
        except Exception as e:
            console.print(f"[yellow]Could not load LLM config: {e}[/yellow]")
            console.print("[yellow]Using default configuration[/yellow]")
            self.llm_config = {"provider": "openai", "model": "gpt-4"}
    
    def _select_model(self, available_models: List[str], current_model: str) -> str:
        """Let user select from available models"""
        console.print("\n[bold]Available LLM Models:[/bold]")
        
        # Create a table showing model details
        table = Table(title="Select LLM Model")
        table.add_column("No.", style="cyan", width=4)
        table.add_column("Model Name", style="green")
        table.add_column("Provider", style="blue")
        table.add_column("Current", style="yellow")
        
        if not self.config_manager:
            console.print("[red]Config manager not initialized[/red]")
            return current_model
            
        llm_config = self.config_manager.get_llm_config()
        models = llm_config.get("models", {})
        
        for i, model_name in enumerate(available_models, 1):
            model_config = models.get(model_name, {})
            provider = model_config.get("provider", "unknown")
            current_marker = "*" if model_name == current_model else ""
            
            table.add_row(str(i), model_name, provider, current_marker)
        
        console.print(table)
        
        # Get user choice
        choice = Prompt.ask(
            f"Select model (1-{len(available_models)})",
            choices=[str(i) for i in range(1, len(available_models) + 1)],
            default=str(available_models.index(current_model) + 1) if current_model in available_models else "1"
        )
        
        selected_model = available_models[int(choice) - 1]
        
        # Show selected model details
        model_config = models.get(selected_model, {})
        console.print(f"\n[green]Selected Model Details:[/green]")
        console.print(f"  - Model: {selected_model}")
        console.print(f"  - Provider: {model_config.get('provider', 'unknown')}")
        console.print(f"  - Temperature: {model_config.get('temperature', 'N/A')}")
        console.print(f"  - Max Tokens: {model_config.get('max_tokens', 'N/A')}")
        console.print(f"  - Priority: {model_config.get('priority', 'N/A')}")
        
        return selected_model
    
    def _load_scan_file(self):
        """Load and parse scan file"""
        console.print("\n[bold]Step 2: Load Scan File[/bold]")
        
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
            console.print("[yellow]No scan files found in input/ directories[/yellow]")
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
            
        console.print(f"[green]Successfully parsed {len(self.cve_candidates)} CVE candidates[/green]")
        
        # Show summary
        self.display.print_summary(self.cve_candidates)
    
    def _enrich_cves(self):
        """Enrich CVEs with NVD data"""
        console.print("\n[bold]Step 3: Enriching CVEs with NVD Data[/bold]")
        
        if not Confirm.ask("Enrich CVEs with NVD vulnerability data? (Recommended)", default=True):
            console.print("[yellow]Skipping NVD enrichment[/yellow]")
            return
        
        with console.status("[bold green]Fetching NVD data..."):
            self.nvd_enricher = NVDEnricher(cache_file=Path("config/nvd_cache.json"))
            self.cve_candidates = self.nvd_enricher.enrich_batch(self.cve_candidates)
        
        console.print(f"[green]Enriched {len(self.cve_candidates)} CVEs with NVD data[/green]")
        
        # Show enriched summary
        enriched_count = len([cve for cve in self.cve_candidates if cve.cvss_score is not None])
        console.print(f"[blue]{enriched_count} CVEs have CVSS scores[/blue]")
    
    def _filter_and_select_cves(self):
        """Filter and select CVEs for testing"""
        console.print("\n[bold]Step 4: Filter and Select CVEs for Testing[/bold]")
        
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
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_cves = sorted(
            self.cve_candidates,
            key=lambda cve: (
                severity_order.get(cve.severity or "UNKNOWN", 4),
                -(cve.cvss_score or 0)
            )
        )
        
        self.selected_cves = sorted_cves[:max_cves]
        
        console.print(f"[green]Selected {len(self.selected_cves)} highest-priority CVEs[/green]")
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
            console.print(f"[green]Filtered to {len(self.cve_candidates)} {severity}+ severity CVEs[/green]")
        
        # Filter by CVSS score
        if Confirm.ask("Filter by CVSS score?"):
            min_score = FloatPrompt.ask("Minimum CVSS score", default=5.0)
            self.cve_candidates = [
                cve for cve in self.cve_candidates 
                if cve.cvss_score and cve.cvss_score >= min_score
            ]
            console.print(f"[green]Filtered to {len(self.cve_candidates)} CVEs with CVSS >= {min_score}[/green]")
        
        # Filter by service
        if Confirm.ask("Filter by service type?"):
            services = list(set(cve.service for cve in self.cve_candidates))
            service = Prompt.ask("Select service", choices=services)
            self.cve_candidates = [cve for cve in self.cve_candidates if cve.service == service]
            console.print(f"[green]Filtered to {len(self.cve_candidates)} {service} service CVEs[/green]")
    
    def _run_pentesting(self):
        """Run pentesting pipeline"""
        console.print("\n[bold]Step 5: Run Pentesting Pipeline[/bold]")
        
        # Configuration
        dry_run = False  # Force real exploitation mode
        use_rag = Confirm.ask("Enable RAG memory system?", default=True)
        
        console.print(f"\n[bold]Pipeline Configuration:[/bold]")
        console.print(f"  - CVEs to test: {len(self.selected_cves)}")
        console.print(f"  - LLM: {self.llm_config['provider']} - {self.llm_config['model']}")
        console.print(f"  - Dry-run: {'Yes' if dry_run else 'No'}")
        console.print(f"  - RAG: {'Enabled' if use_rag else 'Disabled'}")
        console.print(f"  - Chain of Thought: {'Enabled' if self.use_cot else 'Disabled'}")
        
        if not Confirm.ask("\nProceed with pentesting?"):
            return
        
        # Initialize pipeline
        with console.status("[bold green]Initializing pipeline..."):
            if self.config_manager is None:
                console.print("[red]Config manager not initialized[/red]")
                return
            pipeline = PentestPipeline(
                config_manager=self.config_manager,
                model_name=self.llm_config.get("model"),
                dry_run=dry_run,
                use_rag=use_rag,
                use_cot=self.use_cot,
            )
        
        # Execute pipeline (progress tracking happens inside pipeline.execute)
        self.pipeline_results = pipeline.execute(
            cves=self.selected_cves,
            force=False,
            max_cves=len(self.selected_cves)
        )
        
        console.print(f"[green]Pipeline completed! Processed {len(self.pipeline_results)} CVEs[/green]")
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
            verdict = result.get("verdict", "UNKNOWN")
            verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        
        total = len(self.pipeline_results)
        verdict_markers = {
            "EXPLOITED": "[!]",
            "CONFIRMED": "[+]", 
            "FALSE_POSITIVE": "[-]",
            "ERROR": "[?]",
            "UNKNOWN": "[?]"
        }
        
        for verdict, count in sorted(verdict_counts.items()):
            marker = verdict_markers.get(verdict, "")
            percentage = (count / total) * 100
            table.add_row(f"{marker} {verdict}", str(count), f"{percentage:.1f}%")
        
        console.print(table)
        
        # Show successful exploitations
        exploited = [r for r in self.pipeline_results if r.get("verdict") == "EXPLOITED"]
        if exploited:
            console.print("\n[bold red]Successfully Exploited CVEs:[/bold red]")
            for result in exploited:
                cve_id = result.get("cve_id", "Unknown")
                target = result.get("target", "Unknown")
                console.print(f"  - {cve_id} on {target}")
    
    def _generate_reports(self):
        """Generate reports"""
        console.print("\n[bold]Step 6: Generate Reports[/bold]")
        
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
                "llm_provider": self.llm_config.get("provider"),
                "llm_model": self.llm_config.get("model"),
                "model": self.llm_config.get("model"),  # For reporter compatibility
                "timestamp": datetime.now().isoformat(),
                "dry_run": False
            }
            
            # Add verdict counts with proper keys for reporters
            verdict_counts = {}
            for result in self.pipeline_results:
                verdict = result.get("verdict", "UNKNOWN")
                verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
            
            # Map verdict counts to expected report keys
            summary["exploited"] = verdict_counts.get("EXPLOITED", 0)
            summary["confirmed"] = verdict_counts.get("CONFIRMED", 0)
            summary["false_positives"] = verdict_counts.get("FALSE_POSITIVE", 0)
            summary["errors"] = verdict_counts.get("ERROR", 0)
            
            # Generate reports
            report_paths = report_gen.generate_report(
                results=self.pipeline_results,
                summary=summary,
                format=format_choice,
                output_path=Path(output_path)
            )
        
        console.print(f"[green]Reports generated successfully![/green]")
        console.print(f"[blue]Location: {report_paths}[/blue]")
        
        self.report_paths = report_paths
    
    def _show_final_results(self):
        """Show final results and exit"""
        console.print("\n" + "=" * 60)
        console.print(Panel.fit(
            "[bold green]Pipeline Complete![/bold green]\n"
            f"Reports saved to: {self.report_paths}\n"
            f"CVEs processed: {len(self.selected_cves)}\n"
            f"LLM used: {self.llm_config['provider']} - {self.llm_config['model']}",
            border_style="green"
        ))
        
        # Show key findings
        if self.pipeline_results:
            exploited = len([r for r in self.pipeline_results if r.get("verdict") == "EXPLOITED"])
            confirmed = len([r for r in self.pipeline_results if r.get("verdict") == "CONFIRMED"])
            
            if exploited > 0:
                console.print(f"[bold red]{exploited} CVE(s) successfully exploited![/bold red]")
            if confirmed > 0:
                console.print(f"[bold yellow]{confirmed} CVE(s) confirmed vulnerable[/bold yellow]")
            
            if exploited == 0 and confirmed == 0:
                console.print("[bold green]No exploitable vulnerabilities found[/bold green]")
        
        console.print("\n[bold]Thank you for using AUVAP LLM![/bold]")

def main():
    """Main entry point"""
    # Parse arguments
    parser = argparse.ArgumentParser(
        description="AUVAP LLM - Streamlined CLI for CVE verification"
    )
    parser.add_argument(
        "--no-cot",
        action="store_true",
        help="Disable Chain of Thought reasoning (faster but potentially less accurate)"
    )
    args = parser.parse_args()
    
    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    
    # Start streamlined CLI with CoT setting
    use_cot = not args.no_cot
    cli = StreamlinedCLI(use_cot=use_cot)
    cli.start()

if __name__ == "__main__":
    main()