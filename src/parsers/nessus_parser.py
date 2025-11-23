"""Nessus XML Parser"""

import re
import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Dict
from xml.etree.ElementTree import Element

from src.models.cve_candidate import CVECandidate
from src.parsers.cve_mapper import CVEMapper


class NessusParser:
    """Parse Nessus XML scan results"""
    
    # Severity mapping from Nessus risk factors
    SEVERITY_MAP = {
        'None': 'LOW',
        'Info': 'LOW',
        'Low': 'LOW',
        'Medium': 'MEDIUM',
        'High': 'HIGH',
        'Critical': 'CRITICAL',
    }
    
    def __init__(self, cve_mapper: CVEMapper):
        self.cve_mapper = cve_mapper
        self.logger = logging.getLogger(__name__)
    
    def parse_file(self, file_path: Path) -> List[CVECandidate]:
        """
        Parse Nessus XML file and extract CVE candidates
        
        Args:
            file_path: Path to Nessus .nessus file
            
        Returns:
            List of CVECandidate objects
        """
        if not file_path.exists():
            raise FileNotFoundError(f"Nessus file not found: {file_path}")
        
        try:
            self.logger.info(f"Parsing Nessus file: {file_path}")
            tree = ET.parse(file_path)
            root = tree.getroot()
            
            cve_candidates = []
            
            # Iterate through report hosts
            for report_host in root.findall('.//ReportHost'):
                target = report_host.get('name', 'unknown')
                self.logger.debug(f"Processing host: {target}")
                
                # Extract OS info
                os_info = "unknown"
                host_properties = report_host.find('HostProperties')
                if host_properties is not None:
                    for tag in host_properties.findall('tag'):
                        if tag.get('name') == 'operating-system':
                            os_info = tag.text
                            break
                
                # Process each report item (vulnerability/port)
                for report_item in report_host.findall('ReportItem'):
                    candidates = self._process_report_item(report_item, target, os_info)
                    cve_candidates.extend(candidates)
            
            # Deduplicate by (cve_id, target, port)
            cve_candidates = self._deduplicate_candidates(cve_candidates)
            
            self.logger.info(f"Parsed {len(cve_candidates)} CVE candidates from Nessus scan")
            return cve_candidates
            
        except ET.ParseError as e:
            self.logger.error(f"Failed to parse Nessus XML: {e}")
            return []
        except Exception as e:
            self.logger.error(f"Error parsing Nessus file: {e}", exc_info=True)
            return []
    
    def _process_report_item(self, report_item: Element, target: str, os_info: str = "unknown") -> List[CVECandidate]:
        """Process a single ReportItem and extract CVE candidates"""
        candidates = []
        
        # Extract service information
        service_info = self._extract_service_info(report_item)
        port = service_info['port']
        service_name = service_info['service_name']
        
        # Skip if no service or port 0
        if not service_name or port == '0':
            return candidates
        
        # Extract severity
        risk_factor = report_item.findtext('risk_factor', 'None')
        severity = self._calculate_severity(risk_factor)
        
        # Extract explicit CVE IDs from plugin
        plugin_cves = self._extract_cves_from_plugin(report_item)
        
        # Extract version from plugin output
        version = self._extract_version(report_item)
        
        # Extract scan details
        plugin_output = report_item.findtext('plugin_output', '')
        description = report_item.findtext('description', '')
        scan_details = f"Plugin Output:\n{plugin_output}\n\nDescription:\n{description}"[:1000] # Truncate if too long
        
        # Create CVE candidates for explicitly mentioned CVEs
        for cve_id in plugin_cves:
            candidate = CVECandidate(
                cve_id=cve_id,
                target=target,
                port=port,
                service=service_name,
                version=version,
                severity=severity,
                scan_source='nessus',
                confidence=80,  # High confidence for explicit CVE mentions
                os_info=os_info,
                scan_details=scan_details
            )
            candidates.append(candidate)
        
        # If no explicit CVEs found, use CVE mapper to infer CVEs
        if not plugin_cves:
            banner = report_item.findtext('plugin_output', '')
            mapped_cves = self.cve_mapper.map_service_to_cves(
                service_name, version, banner
            )
            
            for cve_id, confidence in mapped_cves:
                candidate = CVECandidate(
                    cve_id=cve_id,
                    target=target,
                    port=port,
                    service=service_name,
                    version=version,
                    severity=severity,
                    scan_source='nessus',
                    confidence=confidence,
                    os_info=os_info,
                    scan_details=scan_details
                )
                candidates.append(candidate)
        
        return candidates
    
    def _extract_service_info(self, report_item: Element) -> Dict[str, str]:
        """Extract service name and port from ReportItem"""
        port = report_item.get('port', '0')
        service_name = report_item.get('svc_name', 'unknown')
        
        # Normalize service name
        service_name = service_name.lower().strip()
        
        # Handle common service name variations
        service_map = {
            'www': 'http',
            'https': 'http',
            'microsoft-ds': 'smb',
            'netbios-ssn': 'smb',
            'ms-wbt-server': 'rdp',
        }
        
        service_name = service_map.get(service_name, service_name)
        
        return {
            'port': port,
            'service_name': service_name,
        }
    
    def _extract_cves_from_plugin(self, report_item: Element) -> List[str]:
        """Extract CVE IDs from ReportItem"""
        cve_ids = []
        
        # Check explicit CVE tags
        for cve_elem in report_item.findall('cve'):
            cve_id = cve_elem.text
            if cve_id and re.match(r'CVE-\d{4}-\d{4,}', cve_id):
                cve_ids.append(cve_id)
        
        # Also check plugin_output for CVE mentions
        plugin_output = report_item.findtext('plugin_output', '')
        if plugin_output:
            cve_pattern = r'CVE-\d{4}-\d{4,}'
            found_cves = re.findall(cve_pattern, plugin_output)
            cve_ids.extend(found_cves)
        
        # Remove duplicates while preserving order
        seen = set()
        unique_cves = []
        for cve in cve_ids:
            if cve not in seen:
                seen.add(cve)
                unique_cves.append(cve)
        
        return unique_cves
    
    def _extract_version(self, report_item: Element) -> Optional[str]:
        """Extract service version from plugin output"""
        plugin_output = report_item.findtext('plugin_output', '')
        
        if not plugin_output:
            return None
        
        # Common version patterns
        patterns = [
            r'version\s*:?\s*([0-9]+\.[0-9]+[0-9a-z.\-]*)',  # "version: 2.4.29" or "version 2.4.29"
            r'v([0-9]+\.[0-9]+[0-9a-z.\-]*)',           # "v2.4.29"
            r'([0-9]+\.[0-9]+\.[0-9]+[0-9a-z.\-]*)',    # "2.4.29"
        ]
        
        for pattern in patterns:
            match = re.search(pattern, plugin_output, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None
    
    def _calculate_severity(self, risk_factor: str) -> str:
        """Convert Nessus risk factor to CVSS severity"""
        return self.SEVERITY_MAP.get(risk_factor, 'LOW')
    
    def _deduplicate_candidates(self, candidates: List[CVECandidate]) -> List[CVECandidate]:
        """Remove duplicate CVE candidates"""
        seen = {}
        unique = []
        
        for candidate in candidates:
            key = (candidate.cve_id, candidate.target, candidate.port)
            
            # Keep the candidate with higher confidence
            if key not in seen or candidate.confidence > seen[key].confidence:
                if key in seen:
                    # Replace existing with higher confidence
                    unique.remove(seen[key])
                seen[key] = candidate
                unique.append(candidate)
        
        return unique
