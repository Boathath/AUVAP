import logging
from typing import List
from src.models.cve_candidate import CVECandidate
from src.utils.display import CVETableDisplay
from src.cli.filters import CVEFilter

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
