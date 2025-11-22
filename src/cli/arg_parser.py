import argparse
from pathlib import Path
import re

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
        required.add_argument('--scan', required=False, type=Path,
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
        # Check scan file exists if not generating report
        if not args.report:
            if not args.scan:
                self.parser.error("the following arguments are required: --scan")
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
