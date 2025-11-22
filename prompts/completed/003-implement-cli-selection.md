# Phase 3: CLI & Interactive Selection

<objective>
Implement the command-line interface with comprehensive argument parsing, filtering, and interactive CVE selection modes. This phase provides the user-facing layer for scan processing, CVE filtering, and selection workflows.

This is Phase 3 of 10, building on the parsing/enrichment from Phase 2 and core infrastructure from Phase 1.
</objective>

<context>
Users need a flexible CLI to:
- Load and parse vulnerability scans
- Filter CVEs by target, port, service, severity
- Preview CVE lists in table format
- Interactively select specific CVEs to test
- Choose between CLI prompts and full TUI mode

The project is located at `/home/jay/Auvap/AUVAP_LLM/`.

Phase 1 provided: Core infrastructure, configuration
Phase 2 provided: Scan parsing, CVE enrichment
Phase 3 provides: CLI interface, filtering, interactive selection
</context>

<requirements>
## 1. Directory Structure Additions

```
src/
├── cli.py                       # Main CLI entry point (expand from stub)
├── cli/
│   ├── __init__.py
│   ├── arg_parser.py           # Argument parser
│   ├── filters.py              # CVE filtering logic
│   ├── interactive_selector.py # CLI prompt-based selection
│   └── tui_selector.py         # Textual TUI selector
└── utils/
    └── display.py              # Table formatting utilities
```

## 2. Command-Line Interface Design

### Full CLI Specification

```bash
cve-pentest-cli --scan <file> [options] [action]

Required:
  --scan FILE               Path to Nessus/Nmap scan file

Actions (choose one):
  --preview                 Display CVE table and exit (default if no action)
  --interactive             Show CLI prompts for CVE selection
  --tui                     Launch full-screen TUI selector
  --start                   Execute pentest on filtered/selected CVEs
  --report FILE             Generate report from previous results

Filtering Options:
  --target IP               Filter by target IP (exact match)
  --port PORT               Filter by port (80 or 8080-8090 range)
  --service NAME            Filter by service name (ssh, http, smb, etc.)
  --severity LEVEL          Filter by severity (LOW, MEDIUM, HIGH, CRITICAL)
  --cve ID[,ID,...]         Filter by specific CVE IDs (comma-separated)
  --min-confidence N        Filter by minimum confidence score (0-100)

Execution Options:
  --model MODEL             LLM model name (default from config)
  --max-cves N              Maximum CVEs to process (default: 50)
  --dry-run                 Plan only, no actual exploitation
  --force                   Skip safety checks (requires confirmation)
  --parallel N              Number of CVEs to process in parallel (default: 1)

Output Options:
  --output PATH             Report output path (default: reports/pentest_YYYYMMDD_HHMMSS.json)
  --format FORMAT           Report format: json, markdown, both (default: both)
  --verbose, -v             Verbose logging
  --quiet, -q               Minimal output

Examples:
  # Preview all CVEs from scan
  cve-pentest-cli --scan scan.xml --preview

  # Filter and select interactively
  cve-pentest-cli --scan scan.xml --target 192.168.79.128 --severity HIGH --interactive

  # Execute pentest on filtered CVEs
  cve-pentest-cli --scan scan.xml --service http --start

  # Full TUI mode
  cve-pentest-cli --scan scan.xml --tui
```

## 3. Argument Parser Implementation

### arg_parser.py

```python
class ArgumentParser:
    """Parse and validate CLI arguments"""
    
    def __init__(self):
        self.parser = argparse.ArgumentParser(
            prog='cve-pentest-cli',
            description='Automated CVE verification using LLMs and exploitation tools',
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=self._get_examples_text()
        )
        self._setup_arguments()
    
    def parse_args(self, args=None) -> argparse.Namespace:
        """Parse command-line arguments"""
        parsed = self.parser.parse_args(args)
        self._validate_args(parsed)
        return parsed
    
    def _setup_arguments(self):
        """Define all CLI arguments"""
        # Required arguments
        required = self.parser.add_argument_group('required arguments')
        required.add_argument('--scan', required=True, type=Path,
                            help='Path to Nessus/Nmap scan file')
        
        # Actions (mutually exclusive)
        actions = self.parser.add_argument_group('actions')
        action_group = actions.add_mutually_exclusive_group()
        action_group.add_argument('--preview', action='store_true',
                                 help='Display CVE table and exit')
        action_group.add_argument('--interactive', action='store_true',
                                 help='CLI prompt-based selection')
        action_group.add_argument('--tui', action='store_true',
                                 help='Launch full-screen TUI')
        action_group.add_argument('--start', action='store_true',
                                 help='Execute pentest immediately')
        action_group.add_argument('--report', type=Path,
                                 help='Generate report from results file')
        
        # Filtering options
        filters = self.parser.add_argument_group('filtering options')
        filters.add_argument('--target', type=str, help='Filter by target IP')
        filters.add_argument('--port', type=str, help='Filter by port')
        filters.add_argument('--service', type=str, help='Filter by service name')
        filters.add_argument('--severity', type=str, 
                           choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
                           help='Filter by severity')
        filters.add_argument('--cve', type=str, help='Comma-separated CVE IDs')
        filters.add_argument('--min-confidence', type=int, default=0,
                           help='Minimum confidence score (0-100)')
        
        # Execution options
        execution = self.parser.add_argument_group('execution options')
        execution.add_argument('--model', type=str, help='LLM model name')
        execution.add_argument('--max-cves', type=int, default=50,
                             help='Maximum CVEs to process')
        execution.add_argument('--dry-run', action='store_true',
                             help='Plan only, no exploitation')
        execution.add_argument('--force', action='store_true',
                             help='Skip safety checks')
        execution.add_argument('--parallel', type=int, default=1,
                             help='Parallel processing count')
        
        # Output options
        output = self.parser.add_argument_group('output options')
        output.add_argument('--output', type=Path, 
                          help='Report output path')
        output.add_argument('--format', type=str, default='both',
                          choices=['json', 'markdown', 'both'],
                          help='Report format')
        output.add_argument('--verbose', '-v', action='store_true',
                          help='Verbose logging')
        output.add_argument('--quiet', '-q', action='store_true',
                          help='Minimal output')
    
    def _validate_args(self, args):
        """Validate argument combinations and values"""
        # Check scan file exists
        if not args.scan.exists():
            raise FileNotFoundError(f"Scan file not found: {args.scan}")
        
        # Validate port format (single or range)
        if args.port:
            if not self._is_valid_port_spec(args.port):
                raise ValueError(f"Invalid port specification: {args.port}")
        
        # Validate CVE format
        if args.cve:
            cve_ids = [c.strip() for c in args.cve.split(',')]
            for cve_id in cve_ids:
                if not re.match(r'CVE-\d{4}-\d{4,}', cve_id):
                    raise ValueError(f"Invalid CVE format: {cve_id}")
        
        # Validate confidence range
        if not 0 <= args.min_confidence <= 100:
            raise ValueError("Confidence must be between 0 and 100")
        
        # Validate parallel count
        if args.parallel < 1 or args.parallel > 10:
            raise ValueError("Parallel count must be between 1 and 10")
        
        # Force requires confirmation if not in quiet mode
        if args.force and not args.quiet:
            confirm = input("⚠️  --force bypasses safety checks. Continue? [y/N]: ")
            if confirm.lower() != 'y':
                raise KeyboardInterrupt("Aborted by user")
        
        # Set default action to preview if none specified
        if not any([args.preview, args.interactive, args.tui, 
                   args.start, args.report]):
            args.preview = True
    
    def _is_valid_port_spec(self, port_spec: str) -> bool:
        """Validate port specification (80 or 8080-8090)"""
        if '-' in port_spec:
            try:
                start, end = port_spec.split('-')
                return 1 <= int(start) <= int(end) <= 65535
            except ValueError:
                return False
        else:
            try:
                return 1 <= int(port_spec) <= 65535
            except ValueError:
                return False
    
    def _get_examples_text(self) -> str:
        """Return formatted examples text"""
        return """
Examples:
  # Preview all CVEs
  cve-pentest-cli --scan scan.xml --preview
  
  # Interactive selection with filtering
  cve-pentest-cli --scan scan.xml --target 192.168.79.128 --severity HIGH --interactive
  
  # Execute pentest immediately
  cve-pentest-cli --scan scan.xml --service http --start
  
  # Full TUI mode
  cve-pentest-cli --scan scan.xml --tui
        """
```

## 4. CVE Filtering System

### filters.py

```python
class CVEFilter:
    """Filter CVE candidates based on criteria"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    def apply_filters(self, 
                     cves: List[CVECandidate],
                     target: Optional[str] = None,
                     port: Optional[str] = None,
                     service: Optional[str] = None,
                     severity: Optional[str] = None,
                     cve_ids: Optional[List[str]] = None,
                     min_confidence: int = 0) -> List[CVECandidate]:
        """
        Apply multiple filters to CVE list
        
        Returns:
            Filtered list of CVE candidates
        """
        filtered = cves
        
        if target:
            filtered = self.filter_by_target(filtered, target)
            self.logger.info(f"After target filter: {len(filtered)} CVEs")
        
        if port:
            filtered = self.filter_by_port(filtered, port)
            self.logger.info(f"After port filter: {len(filtered)} CVEs")
        
        if service:
            filtered = self.filter_by_service(filtered, service)
            self.logger.info(f"After service filter: {len(filtered)} CVEs")
        
        if severity:
            filtered = self.filter_by_severity(filtered, severity)
            self.logger.info(f"After severity filter: {len(filtered)} CVEs")
        
        if cve_ids:
            filtered = self.filter_by_cve_ids(filtered, cve_ids)
            self.logger.info(f"After CVE ID filter: {len(filtered)} CVEs")
        
        if min_confidence > 0:
            filtered = self.filter_by_confidence(filtered, min_confidence)
            self.logger.info(f"After confidence filter: {len(filtered)} CVEs")
        
        return filtered
    
    def filter_by_target(self, cves: List[CVECandidate], target: str) -> List[CVECandidate]:
        """Filter by exact target IP match"""
        return [cve for cve in cves if cve.target == target]
    
    def filter_by_port(self, cves: List[CVECandidate], port_spec: str) -> List[CVECandidate]:
        """Filter by port (single or range)"""
        if '-' in port_spec:
            start, end = map(int, port_spec.split('-'))
            return [cve for cve in cves if start <= int(cve.port) <= end]
        else:
            return [cve for cve in cves if cve.port == port_spec]
    
    def filter_by_service(self, cves: List[CVECandidate], service: str) -> List[CVECandidate]:
        """Filter by service name (case-insensitive)"""
        service_lower = service.lower()
        return [cve for cve in cves if cve.service.lower() == service_lower]
    
    def filter_by_severity(self, cves: List[CVECandidate], severity: str) -> List[CVECandidate]:
        """Filter by severity level (includes higher severities)"""
        severity_order = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
        min_level = severity_order.index(severity)
        return [cve for cve in cves 
                if cve.severity and severity_order.index(cve.severity) >= min_level]
    
    def filter_by_cve_ids(self, cves: List[CVECandidate], cve_ids: List[str]) -> List[CVECandidate]:
        """Filter by specific CVE IDs"""
        cve_id_set = set(cve_ids)
        return [cve for cve in cves if cve.cve_id in cve_id_set]
    
    def filter_by_confidence(self, cves: List[CVECandidate], min_confidence: int) -> List[CVECandidate]:
        """Filter by minimum confidence score"""
        return [cve for cve in cves if cve.confidence >= min_confidence]
```

## 5. Display Utilities

### display.py

```python
class CVETableDisplay:
    """Format CVE candidates for display"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    def print_table(self, cves: List[CVECandidate], 
                   max_rows: Optional[int] = None,
                   include_index: bool = True):
        """
        Print CVEs in table format using tabulate
        
        Args:
            cves: List of CVE candidates
            max_rows: Limit displayed rows (None = all)
            include_index: Include selection index column
        """
        if not cves:
            print("No CVEs to display")
            return
        
        # Prepare table data
        headers = ["#", "CVE ID", "Target:Port", "Service", "Severity", 
                  "CVSS", "Confidence", "Description"]
        
        rows = []
        for idx, cve in enumerate(cves[:max_rows] if max_rows else cves):
            row = [
                idx + 1 if include_index else "",
                cve.cve_id,
                cve.get_target_string(),
                cve.service,
                self._colorize_severity(cve.severity or "UNKNOWN"),
                f"{cve.cvss_score:.1f}" if cve.cvss_score else "N/A",
                f"{cve.confidence}%",
                self._truncate_description(cve.description or "No description")
            ]
            rows.append(row)
        
        # Print table
        print(tabulate(rows, headers=headers, tablefmt="grid"))
        
        if max_rows and len(cves) > max_rows:
            print(f"\n... and {len(cves) - max_rows} more CVEs")
    
    def print_summary(self, cves: List[CVECandidate]):
        """Print summary statistics"""
        total = len(cves)
        by_severity = self._count_by_severity(cves)
        by_service = self._count_by_service(cves)
        
        print(f"\n📊 Summary: {total} CVEs found")
        print(f"\nBy Severity:")
        for severity, count in by_severity.items():
            print(f"  {self._colorize_severity(severity)}: {count}")
        
        print(f"\nTop Services:")
        for service, count in sorted(by_service.items(), 
                                     key=lambda x: x[1], reverse=True)[:5]:
            print(f"  {service}: {count}")
    
    def _colorize_severity(self, severity: str) -> str:
        """Colorize severity string"""
        colors = {
            'CRITICAL': '\033[91m',  # Red
            'HIGH': '\033[93m',       # Yellow
            'MEDIUM': '\033[94m',     # Blue
            'LOW': '\033[92m',        # Green
            'UNKNOWN': '\033[90m'     # Gray
        }
        reset = '\033[0m'
        color = colors.get(severity, '')
        return f"{color}{severity}{reset}"
    
    def _truncate_description(self, desc: str, max_len: int = 60) -> str:
        """Truncate description to max length"""
        return desc[:max_len] + "..." if len(desc) > max_len else desc
    
    def _count_by_severity(self, cves: List[CVECandidate]) -> dict:
        """Count CVEs by severity"""
        counts = {}
        for cve in cves:
            severity = cve.severity or 'UNKNOWN'
            counts[severity] = counts.get(severity, 0) + 1
        return counts
    
    def _count_by_service(self, cves: List[CVECandidate]) -> dict:
        """Count CVEs by service"""
        counts = {}
        for cve in cves:
            counts[cve.service] = counts.get(cve.service, 0) + 1
        return counts
```

## 6. Interactive CLI Selector

### interactive_selector.py

```python
class InteractiveCLISelector:
    """CLI prompt-based CVE selection"""
    
    def __init__(self, display: CVETableDisplay):
        self.display = display
        self.logger = logging.getLogger(__name__)
    
    def select_cves(self, cves: List[CVECandidate]) -> List[CVECandidate]:
        """
        Interactive CLI selection workflow
        
        Returns:
            Selected CVE candidates
        """
        print("\n" + "="*80)
        print("🎯 Interactive CVE Selection Mode")
        print("="*80)
        
        # Display initial list
        self.display.print_table(cves, max_rows=20)
        self.display.print_summary(cves)
        
        print("\nOptions:")
        print("  1. Select by indices (e.g., 1,3,5-8)")
        print("  2. Select all")
        print("  3. Apply additional filters")
        print("  4. Show details for specific CVE")
        print("  0. Exit without selection")
        
        while True:
            choice = input("\nEnter option [1-4, 0 to exit]: ").strip()
            
            if choice == '0':
                print("❌ Exited without selection")
                return []
            
            elif choice == '1':
                return self._select_by_indices(cves)
            
            elif choice == '2':
                confirm = input(f"Select all {len(cves)} CVEs? [y/N]: ")
                if confirm.lower() == 'y':
                    print(f"✅ Selected all {len(cves)} CVEs")
                    return cves
            
            elif choice == '3':
                cves = self._apply_additional_filters(cves)
                self.display.print_table(cves, max_rows=20)
                self.display.print_summary(cves)
            
            elif choice == '4':
                self._show_cve_details(cves)
            
            else:
                print("Invalid option")
    
    def _select_by_indices(self, cves: List[CVECandidate]) -> List[CVECandidate]:
        """Select CVEs by comma-separated indices or ranges"""
        indices_str = input("\nEnter indices (e.g., 1,3,5-8): ").strip()
        
        try:
            indices = self._parse_indices(indices_str)
            selected = [cves[i-1] for i in indices if 1 <= i <= len(cves)]
            print(f"✅ Selected {len(selected)} CVEs")
            
            # Show selection summary
            self.display.print_table(selected, max_rows=10)
            
            confirm = input("\nProceed with this selection? [y/N]: ")
            if confirm.lower() == 'y':
                return selected
            else:
                return self.select_cves(cves)  # Restart selection
        
        except ValueError as e:
            print(f"❌ Error parsing indices: {e}")
            return self.select_cves(cves)  # Restart selection
    
    def _parse_indices(self, indices_str: str) -> List[int]:
        """Parse comma-separated indices and ranges"""
        indices = []
        for part in indices_str.split(','):
            part = part.strip()
            if '-' in part:
                start, end = map(int, part.split('-'))
                indices.extend(range(start, end + 1))
            else:
                indices.append(int(part))
        return sorted(set(indices))
    
    def _apply_additional_filters(self, cves: List[CVECandidate]) -> List[CVECandidate]:
        """Apply additional filters interactively"""
        print("\nApply additional filters:")
        print("  1. Filter by severity")
        print("  2. Filter by service")
        print("  3. Filter by target")
        print("  0. Back")
        
        choice = input("\nEnter filter option: ").strip()
        
        filter_engine = CVEFilter()
        
        if choice == '1':
            severity = input("Enter severity (LOW/MEDIUM/HIGH/CRITICAL): ").strip().upper()
            if severity in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
                cves = filter_engine.filter_by_severity(cves, severity)
                print(f"✅ Filtered to {len(cves)} CVEs")
        
        elif choice == '2':
            service = input("Enter service name: ").strip()
            cves = filter_engine.filter_by_service(cves, service)
            print(f"✅ Filtered to {len(cves)} CVEs")
        
        elif choice == '3':
            target = input("Enter target IP: ").strip()
            cves = filter_engine.filter_by_target(cves, target)
            print(f"✅ Filtered to {len(cves)} CVEs")
        
        return cves
    
    def _show_cve_details(self, cves: List[CVECandidate]):
        """Show detailed information for a specific CVE"""
        try:
            idx = int(input("\nEnter CVE index to view details: "))
            if 1 <= idx <= len(cves):
                cve = cves[idx - 1]
                print("\n" + "="*80)
                print(f"CVE Details: {cve.cve_id}")
                print("="*80)
                print(f"Target:          {cve.get_target_string()}")
                print(f"Service:         {cve.service} {cve.version or ''}")
                print(f"Severity:        {cve.severity or 'UNKNOWN'}")
                print(f"CVSS Score:      {cve.cvss_score or 'N/A'}")
                print(f"CVSS Vector:     {cve.cvss_vector or 'N/A'}")
                print(f"Confidence:      {cve.confidence}%")
                print(f"Published:       {cve.published_date or 'Unknown'}")
                print(f"Patch Available: {'Yes' if cve.patch_available else 'No' if cve.patch_available is not None else 'Unknown'}")
                print(f"\nDescription:\n{cve.description or 'No description available'}")
                if cve.references:
                    print(f"\nReferences:")
                    for ref in cve.references[:5]:
                        print(f"  - {ref}")
                print("="*80)
                input("\nPress Enter to continue...")
        except (ValueError, IndexError):
            print("Invalid index")
```

## 7. TUI Selector (Textual)

### tui_selector.py

```python
from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, DataTable, Button
from textual.containers import Container
from textual.binding import Binding

class CVETUISelector(App):
    """Full-screen TUI for CVE selection using Textual"""
    
    CSS = """
    Screen {
        background: $surface;
    }
    
    DataTable {
        height: 1fr;
    }
    
    #button-container {
        height: auto;
        padding: 1;
    }
    """
    
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("space", "toggle", "Toggle"),
        Binding("enter", "confirm", "Confirm"),
        Binding("a", "select_all", "Select All"),
    ]
    
    def __init__(self, cves: List[CVECandidate]):
        super().__init__()
        self.cves = cves
        self.selected_indices = set()
        self.selected_cves = []
    
    def compose(self) -> ComposeResult:
        """Create child widgets"""
        yield Header()
        yield DataTable(id="cve-table")
        yield Container(
            Button("Confirm Selection", id="confirm", variant="primary"),
            Button("Cancel", id="cancel", variant="error"),
            id="button-container"
        )
        yield Footer()
    
    def on_mount(self) -> None:
        """Setup table on mount"""
        table = self.query_one(DataTable)
        table.cursor_type = "row"
        table.zebra_stripes = True
        
        # Add columns
        table.add_columns("✓", "CVE ID", "Target:Port", "Service", 
                         "Severity", "CVSS", "Conf%", "Description")
        
        # Add rows
        for idx, cve in enumerate(self.cves):
            table.add_row(
                "",
                cve.cve_id,
                cve.get_target_string(),
                cve.service,
                cve.severity or "UNKNOWN",
                f"{cve.cvss_score:.1f}" if cve.cvss_score else "N/A",
                f"{cve.confidence}%",
                (cve.description or "No description")[:50] + "..."
            )
    
    def action_toggle(self) -> None:
        """Toggle selection for current row"""
        table = self.query_one(DataTable)
        row_index = table.cursor_row
        
        if row_index in self.selected_indices:
            self.selected_indices.remove(row_index)
            table.update_cell_at((row_index, 0), "")
        else:
            self.selected_indices.add(row_index)
            table.update_cell_at((row_index, 0), "✓")
    
    def action_select_all(self) -> None:
        """Select all CVEs"""
        table = self.query_one(DataTable)
        for i in range(len(self.cves)):
            self.selected_indices.add(i)
            table.update_cell_at((i, 0), "✓")
    
    def action_confirm(self) -> None:
        """Confirm selection and exit"""
        self.selected_cves = [self.cves[i] for i in sorted(self.selected_indices)]
        self.exit(self.selected_cves)
    
    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses"""
        if event.button.id == "confirm":
            self.action_confirm()
        elif event.button.id == "cancel":
            self.exit([])

def run_tui_selector(cves: List[CVECandidate]) -> List[CVECandidate]:
    """Run TUI selector and return selected CVEs"""
    app = CVETUISelector(cves)
    selected = app.run()
    return selected if selected else []
```

## 8. Main CLI Orchestration

Update `src/cli.py` to orchestrate all components:

```python
#!/usr/bin/env python3
"""CVE Pentest Automation CLI - Main Entry Point"""

import sys
from pathlib import Path
from datetime import datetime

from src.cli.arg_parser import ArgumentParser
from src.cli.filters import CVEFilter
from src.cli.interactive_selector import InteractiveCLISelector
from src.cli.tui_selector import run_tui_selector
from src.utils.display import CVETableDisplay
from src.utils.logger import setup_logging
from src.parsers import parse_scan_file, enrich_candidates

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
        
        # Load and parse scan file
        print(f"📂 Loading scan file: {args.scan}")
        cves = parse_scan_file(args.scan)
        print(f"✅ Parsed {len(cves)} CVEs")
        
        # Enrich with NVD data
        print("🔍 Enriching CVEs with NVD metadata...")
        cves = enrich_candidates(cves)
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
            # Execute pentest (will be implemented in Phase 7)
            print(f"\n🚀 Starting pentest on {len(cves)} CVEs...")
            print("⚠️  Pentest execution not yet implemented (Phase 7)")
            print(f"Would test: {', '.join([cve.cve_id for cve in cves[:5]])}...")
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
```

</requirements>

<implementation>
## Implementation Order

1. **Argument parser** - Complete CLI specification
2. **Filter engine** - CVE filtering logic
3. **Display utilities** - Table formatting
4. **Interactive CLI selector** - Prompt-based selection
5. **TUI selector** - Textual full-screen interface
6. **Main CLI orchestration** - Wire everything together
7. **Testing** - Test all CLI workflows

## User Experience Considerations

- Use emoji indicators for visual clarity: ✅ ❌ 🔍 📊 🚀 ⚠️
- Color-code severity levels in terminal output
- Show progress at each step (parsing, enriching, filtering)
- Provide clear error messages with actionable suggestions
- Support both quick workflows (--start) and careful workflows (--tui)
- Allow easy restart/retry in interactive mode
</implementation>

<output>
Create the following files in `/home/jay/Auvap/AUVAP_LLM/`:

- `./src/cli/arg_parser.py` - Complete argument parser
- `./src/cli/filters.py` - CVE filtering engine
- `./src/cli/interactive_selector.py` - CLI prompt selector
- `./src/cli/tui_selector.py` - Textual TUI selector
- `./src/utils/display.py` - Table display utilities
- Update `./src/cli.py` - Main CLI orchestration
- `./tests/test_cli_args.py` - Argument parser tests
- `./tests/test_filters.py` - Filter engine tests
</output>

<verification>
After implementation, verify:

1. **Argument parsing works**: `python src/cli.py --help` shows full help
2. **Scan loading works**: `python src/cli.py --scan tests/fixtures/sample_nessus.xml --preview`
3. **Filtering works**: `python src/cli.py --scan tests/fixtures/sample_nessus.xml --severity HIGH --preview`
4. **Interactive mode works**: `python src/cli.py --scan tests/fixtures/sample_nessus.xml --interactive` (test selection workflow)
5. **TUI mode works**: `python src/cli.py --scan tests/fixtures/sample_nessus.xml --tui` (test if textual is installed)
6. **Error handling works**: `python src/cli.py --scan nonexistent.xml` shows clear error
7. **Tests pass**: `pytest tests/test_cli_args.py tests/test_filters.py -v`

If all verifications pass, Phase 3 is complete.
</verification>

<success_criteria>
- [ ] Complete argument parser with all options
- [ ] Argument validation (file existence, port format, CVE format)
- [ ] Filter engine with 6 filter types
- [ ] Table display with colorized severity
- [ ] Summary statistics (by severity, by service)
- [ ] Interactive CLI selector with indices/ranges
- [ ] TUI selector with Textual (full-screen, keyboard nav)
- [ ] Main CLI orchestration connects all components
- [ ] Error handling for missing files, invalid input
- [ ] Help text and examples
- [ ] At least 10 test cases for args and filters
- [ ] User-friendly output with emojis and colors
</success_criteria>

<notes>
## For AI Agent

This phase is UI-focused. Prioritize:
1. **Clear error messages**: Users should never be confused about what went wrong
2. **Progressive disclosure**: Show basic info by default, details on demand
3. **Forgiving input**: Accept "1,2,3" or "1, 2, 3" or "1-3" for indices
4. **Graceful degradation**: If TUI fails to load, fall back to CLI mode

The TUI is optional but highly recommended for better UX. If Textual installation fails, ensure the CLI mode works perfectly as a fallback.

Test the interactive workflows thoroughly - users will spend most time here selecting CVEs.
</notes>
