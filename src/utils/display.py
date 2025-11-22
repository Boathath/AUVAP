import logging
from typing import List, Optional
from tabulate import tabulate
from src.models.cve_candidate import CVECandidate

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
