#!/usr/bin/env python3
"""
Interactive CLI Menu for AUVAP LLM Pipeline
Provides user-friendly interface for vulnerability verification workflow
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
import click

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

class InteractiveMenu:
    """Main interactive menu class"""
    
    def __init__(self):
        self.config_manager = None
        self.cve_candidates = []
        self.selected_cves = []
        self.pipeline_results = []
        self.current_file = None
        
    def start(self):
        """Start the interactive menu"""
        console.print(Panel.fit(
            "[bold blue]🛡️  AUVAP LLM - Interactive Vulnerability Verification[/bold blue]\n"
            "AI-powered CVE verification and penetration testing automation",
            border_style="blue"
        ))
        
        try:
            self._initialize_components()
            self._main_menu()
        except KeyboardInterrupt:
            console.print("\n[yellow]⚠️  Operation cancelled by user[/yellow]")
            sys.exit(0)
        except Exception as e:
            console.print(f"[red]❌ Error: {e}[/red]")
            logger.exception("Fatal error in interactive menu")
            sys.exit(1)
    
    def _initialize_components(self):
        """Initialize pipeline components"""
        with console.status("[bold green]Initializing components..."):
            self.config_manager = ConfigManager()
            self.cve_mapper = CVEMapper()
            self.nvd_enricher = NVDEnricher()
            self.parser = NessusParser(self.cve_mapper)
            self.display = CVETableDisplay()
            
        console.print("[green]✅ Components initialized successfully[/green]")
    
    def _main_menu(self):
        """Display main menu options"""
        while True:
            console.print("\n[bold]📋 Main Menu[/bold]")
            
            choice = Prompt.ask(
                "Select an option",
                choices=[
                    "1) Load and parse scan file",
                    "2) View and filter CVEs", 
                    "3) Select CVEs for testing",
                    "4) Run pentesting pipeline",
                    "5) Generate reports",
                    "6) Exit"
                ],
                default="1"
            )
            
            if choice == "1":
                self._load_scan_file()
            elif choice == "2":
                self._view_and_filter_cves()
            elif choice == "3":
                self._select_cves()
            elif choice == "4":
                self._run_pentesting()
            elif choice == "5":
                self._generate_reports()
            elif choice == "6":
                if Confirm.ask("Are you sure you want to exit?"):
                    console.print("[green]👋 Goodbye![/green]")
                    break
    
    def _load_scan_file(self):
        """Load and parse scan file"""
        console.print("\n[bold]📁 Load Scan File[/bold]")
        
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
            if Confirm.ask("Would you like to specify a custom file path?"):
                custom_path = Prompt.ask("Enter file path")
                file_path = Path(custom_path)
            else:
                return
        else:
            # Display available files
            console.print("\n[bold]Available scan files:[/bold]")
            for i, file_path in enumerate(available_files, 1):
                size_mb = file_path.stat().st_size / (1024 * 1024)
                console.print(f"  {i}) {file_path} ({size_mb:.1f} MB)")
            
            choice = IntPrompt.ask(
                "Select file to load",
                choices=[str(i) for i in range(1, len(available_files) + 1)],
                default=1
            )
            file_path = available_files[int(choice) - 1]
        
        # Parse the selected file
        try:
            with console.status(f"[bold green]Parsing {file_path.name}..."):
                self.cve_candidates = self.parser.parse_file(file_path)
                self.current_file = file_path
                
            console.print(f"[green]✅ Successfully parsed {len(self.cve_candidates)} CVE candidates[/green]")
            
            # Show summary
            self.display.print_summary(self.cve_candidates)
            
        except Exception as e:
            console.print(f"[red]❌ Error parsing file: {e}[/red]")
            logger.exception("Error parsing scan file")
    
    def _view_and_filter_cves(self):
        """View and filter CVE candidates"""
        if not self.cve_candidates:
            console.print("[yellow]⚠️  No CVEs loaded. Please load a scan file first.[/yellow]")
            return
        
        console.print("\n[bold]🔍 View and Filter CVEs[/bold]")
        
        while True:
            choice = Prompt.ask(
                "Select action",
                choices=[
                    "1) Show all CVEs",
                    "2) Filter by severity",
                    "3) Filter by service", 
                    "4) Filter by target",
                    "5) Filter by CVSS score",
                    "6) Search by CVE ID",
                    "7) Back to main menu"
                ],
                default="1"
            )
            
            if choice == "1":
                self._show_cves(self.cve_candidates)
            elif choice == "2":
                self._filter_by_severity()
            elif choice == "3":
                self._filter_by_service()
            elif choice == "4":
                self._filter_by_target()
            elif choice == "5":
                self._filter_by_cvss()
            elif choice == "6":
                self._search_by_cve_id()
            elif choice == "7":
                break
    
    def _show_cves(self, cves: List[CVECandidate], max_rows: int = 20):
        """Display CVEs in table format"""
        if not cves:
            console.print("[yellow]No CVEs to display[/yellow]")
            return
            
        console.print(f"\n[bold]Found {len(cves)} CVEs[/bold]")
        self.display.print_table(cves, max_rows=max_rows, include_index=True)
        
        if len(cves) > max_rows:
            show_all = Confirm.ask(f"Show all {len(cves)} CVEs?")
            if show_all:
                self.display.print_table(cves, max_rows=None, include_index=True)
    
    def _filter_by_severity(self):
        """Filter CVEs by severity level"""
        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        severity = Prompt.ask("Select severity", choices=severities)
        
        filtered = [cve for cve in self.cve_candidates if cve.severity == severity]
        console.print(f"\n[green]Found {len(filtered)} {severity} severity CVEs[/green]")
        self._show_cves(filtered)
        
        if Confirm.ask("Use these CVEs for testing?"):
            self.selected_cves = filtered
    
    def _filter_by_service(self):
        """Filter CVEs by service type"""
        services = list(set(cve.service for cve in self.cve_candidates))
        service = Prompt.ask("Select service", choices=services)
        
        filtered = [cve for cve in self.cve_candidates if cve.service == service]
        console.print(f"\n[green]Found {len(filtered)} {service} service CVEs[/green]")
        self._show_cves(filtered)
        
        if Confirm.ask("Use these CVEs for testing?"):
            self.selected_cves = filtered
    
    def _filter_by_target(self):
        """Filter CVEs by target IP"""
        targets = list(set(cve.target for cve in self.cve_candidates))
        target = Prompt.ask("Select target", choices=targets)
        
        filtered = [cve for cve in self.cve_candidates if cve.target == target]
        console.print(f"\n[green]Found {len(filtered)} CVEs for target {target}[/green]")
        self._show_cves(filtered)
        
        if Confirm.ask("Use these CVEs for testing?"):
            self.selected_cves = filtered
    
    def _filter_by_cvss(self):
        """Filter CVEs by CVSS score range"""
        min_score = FloatPrompt.ask("Enter minimum CVSS score", default=0.0)
        max_score = FloatPrompt.ask("Enter maximum CVSS score", default=10.0)
        
        filtered = [
            cve for cve in self.cve_candidates 
            if cve.cvss_score and min_score <= cve.cvss_score <= max_score
        ]
        console.print(f"\n[green]Found {len(filtered)} CVEs with CVSS {min_score}-{max_score}[/green]")
        self._show_cves(filtered)
        
        if Confirm.ask("Use these CVEs for testing?"):
            self.selected_cves = filtered
    
    def _search_by_cve_id(self):
        """Search CVEs by ID pattern"""
        pattern = Prompt.ask("Enter CVE ID or pattern (e.g., CVE-2021-*)")
        
        if "*" in pattern:
            import fnmatch
            filtered = [cve for cve in self.cve_candidates if fnmatch.fnmatch(cve.cve_id, pattern)]
        else:
            filtered = [cve for cve in self.cve_candidates if pattern.lower() in cve.cve_id.lower()]
        
        console.print(f"\n[green]Found {len(filtered)} CVEs matching '{pattern}'[/green]")
        self._show_cves(filtered)
        
        if Confirm.ask("Use these CVEs for testing?"):
            self.selected_cves = filtered
    
    def _select_cves(self):
        """Interactive CVE selection"""
        if not self.cve_candidates:
            console.print("[yellow]⚠️  No CVEs loaded. Please load a scan file first.[/yellow]")
            return
        
        console.print("\n[bold]✅ Select CVEs for Testing[/bold]")
        
        # Show current selection
        if self.selected_cves:
            console.print(f"[green]Currently selected: {len(self.selected_cves)} CVEs[/green]")
            if Confirm.ask("Clear current selection?"):
                self.selected_cves = []
        
        # Selection method
        method = Prompt.ask(
            "Select method",
            choices=[
                "1) Select individual CVEs",
                "2) Select by range",
                "3) Select all",
                "4) Random sample"
            ],
            default="1"
        )
        
        if method == "1":
            self._select_individual_cves()
        elif method == "2":
            self._select_range_cves()
        elif method == "3":
            self.selected_cves = self.cve_candidates.copy()
            console.print(f"[green]✅ Selected all {len(self.selected_cves)} CVEs[/green]")
        elif method == "4":
            count = IntPrompt.ask("How many CVEs to sample?", default=10)
            import random
            self.selected_cves = random.sample(self.cve_candidates, min(count, len(self.cve_candidates)))
            console.print(f"[green]✅ Randomly selected {len(self.selected_cves)} CVEs[/green]")
    
    def _select_individual_cves(self):
        """Select individual CVEs by index"""
        self._show_cves(self.cve_candidates, max_rows=50)
        
        console.print("\nEnter CVE numbers to select (comma-separated, e.g., 1,3,5-8)")
        selection = Prompt.ask("CVE numbers")
        
        selected_indices = self._parse_selection(selection, len(self.cve_candidates))
        self.selected_cves = [self.cve_candidates[i-1] for i in selected_indices]
        console.print(f"[green]✅ Selected {len(self.selected_cves)} CVEs[/green]")
    
    def _select_range_cves(self):
        """Select CVEs by range"""
        total = len(self.cve_candidates)
        start = IntPrompt.ask(f"Start number (1-{total})", default=1)
        end = IntPrompt.ask(f"End number (1-{total})", default=min(10, total))
        
        start = max(1, min(start, total))
        end = max(start, min(end, total))
        
        self.selected_cves = self.cve_candidates[start-1:end]
        console.print(f"[green]✅ Selected CVEs {start}-{end} ({len(self.selected_cves)} total)[/green]")
    
    def _parse_selection(self, selection: str, max_items: int) -> List[int]:
        """Parse selection string like '1,3,5-8' into list of indices"""
        indices = set()
        parts = selection.split(',')
        
        for part in parts:
            part = part.strip()
            if '-' in part:
                start, end = map(int, part.split('-'))
                indices.update(range(start, end + 1))
            else:
                try:
                    indices.add(int(part))
                except ValueError:
                    continue
        
        # Validate indices
        return sorted(set(i for i in indices if 1 <= i <= max_items))
    
    def _run_pentesting(self):
        """Run pentesting pipeline on selected CVEs"""
        if not self.selected_cves:
            console.print("[yellow]⚠️  No CVEs selected. Please select CVEs first.[/yellow]")
            return
        
        console.print(f"\n[bold]🚀 Run Pentesting Pipeline[/bold]")
        console.print(f"Ready to test {len(self.selected_cves)} CVEs")
        
        # Configuration options
        dry_run = Confirm.ask("Use dry-run mode (safe, no actual exploitation)?", default=True)
        use_rag = Confirm.ask("Enable RAG memory system?", default=True)
        max_cves = IntPrompt.ask(f"Maximum CVEs to process (0 = all)", default=len(self.selected_cves))
        
        if max_cves == 0:
            max_cves = len(self.selected_cves)
        
        # Show selected CVEs summary
        console.print("\n[bold]CVEs to be tested:[/bold]")
        self.display.print_table(self.selected_cves[:max_cves], max_rows=10)
        
        if not Confirm.ask(f"\nProceed with testing {min(max_cves, len(self.selected_cves))} CVEs?"):
            return
        
        try:
            # Initialize pipeline
            pipeline = PentestPipeline(
                config_manager=self.config_manager,
                model_name=None,  # Use default from config
                dry_run=dry_run,
                use_rag=use_rag
            )
            
            # Execute pipeline with progress
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeRemainingColumn(),
                console=console
            ) as progress:
                
                task = progress.add_task("[green]Processing CVEs...", total=len(self.selected_cves[:max_cves]))
                
                # Execute pipeline
                self.pipeline_results = pipeline.execute(
                    cves=self.selected_cves[:max_cves],
                    force=False,
                    max_cves=max_cves
                )
                
                progress.update(task, completed=len(self.selected_cves[:max_cves]))
            
            console.print(f"[green]✅ Pipeline completed! Processed {len(self.pipeline_results)} CVEs[/green]")
            
            # Show results summary
            self._show_pipeline_results()
            
        except Exception as e:
            console.print(f"[red]❌ Pipeline error: {e}[/red]")
            logger.exception("Error running pentesting pipeline")
    
    def _show_pipeline_results(self):
        """Display pipeline results summary"""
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
        
        # Show detailed results for successful exploitations
        exploited = [r for r in self.pipeline_results if r.get('verdict') == 'EXPLOITED']
        if exploited:
            console.print("\n[bold red]💥 Successfully Exploited CVEs:[/bold red]")
            for result in exploited:
                cve_id = result.get('cve_id', 'Unknown')
                target = result.get('target', 'Unknown')
                console.print(f"  • {cve_id} on {target}")
    
    def _generate_reports(self):
        """Generate reports from pipeline results"""
        if not self.pipeline_results:
            console.print("[yellow]⚠️  No pipeline results available. Please run pentesting first.[/yellow]")
            return
        
        console.print("\n[bold]📊 Generate Reports[/bold]")
        
        # Report format selection
        format_choice = Prompt.ask(
            "Select report format",
            choices=["json", "markdown", "both"],
            default="both"
        )
        
        # Output path
        default_path = f"reports/interactive_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        output_path = Prompt.ask("Output path (without extension)", default=default_path)
        
        try:
            with console.status("[bold green]Generating reports..."):
                report_gen = ReportGenerator()
                
                # Create summary
                summary = {
                    "total_cves": len(self.selected_cves),
                    "processed": len(self.pipeline_results),
                    "source_file": str(self.current_file) if self.current_file else "interactive",
                    "timestamp": datetime.now().isoformat(),
                    "dry_run": True  # Assume dry-run for safety
                }
                
                # Add verdict counts to summary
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
            
            # Ask if user wants to view the report
            if format_choice in ["markdown", "both"] and Confirm.ask("View markdown report now?"):
                markdown_file = f"{output_path}.md"
                if Path(markdown_file).exists():
                    console.print(f"\n--- {markdown_file} ---")
                    with open(markdown_file, 'r') as f:
                        console.print(f.read())
        
        except Exception as e:
            console.print(f"[red]❌ Error generating reports: {e}[/red]")
            logger.exception("Error generating reports")

def main():
    """Main entry point"""
    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Start interactive menu
    menu = InteractiveMenu()
    menu.start()

if __name__ == "__main__":
    main()
