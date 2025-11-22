import logging
from typing import List, Optional
from src.models.cve_candidate import CVECandidate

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
