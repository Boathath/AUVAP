"""Nmap XML Parser"""

import re
import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Dict
from xml.etree.ElementTree import Element

from src.models.cve_candidate import CVECandidate
from src.parsers.cve_mapper import CVEMapper


class NmapParser:
    """Parse Nmap XML scan results"""
    
    def __init__(self, cve_mapper: CVEMapper):
        self.cve_mapper = cve_mapper
        self.logger = logging.getLogger(__name__)
    
    def parse_file(self, file_path: Path) -> List[CVECandidate]:
        """
        Parse Nmap XML file and extract CVE candidates
        
        Args:
            file_path: Path to Nmap XML output
            
        Returns:
            List of CVECandidate objects
        """
        if not file_path.exists():
            raise FileNotFoundError(f"Nmap file not found: {file_path}")
        
        try:
            self.logger.info(f"Parsing Nmap file: {file_path}")
            tree = ET.parse(file_path)
            root = tree.getroot()
            
            cve_candidates = []
            
            # Iterate through hosts
            for host in root.findall('host'):
                # Get host address
                address_elem = host.find('address[@addrtype="ipv4"]')
                if address_elem is None:
                    address_elem = host.find('address[@addrtype="ipv6"]')
                
                if address_elem is None:
                    continue
                
                target = address_elem.get('addr', 'unknown')
                self.logger.debug(f"Processing host: {target}")
                
                # Get host status
                status = host.find('status')
                if status is None or status.get('state') != 'up':
                    continue
                
                # Extract OS info
                os_info = "unknown"
                os_elem = host.find('os')
                if os_elem is not None:
                    osmatch = os_elem.find('osmatch')
                    if osmatch is not None:
                        os_info = osmatch.get('name', 'unknown')
                
                # Process open ports
                ports = host.find('ports')
                if ports is not None:
                    for port in ports.findall('port'):
                        # Only process open ports
                        state = port.find('state')
                        if state is None or state.get('state') != 'open':
                            continue
                        
                        candidates = self._process_port(port, target, os_info)
                        cve_candidates.extend(candidates)
            
            # Deduplicate
            cve_candidates = self._deduplicate_candidates(cve_candidates)
            
            self.logger.info(f"Parsed {len(cve_candidates)} CVE candidates from Nmap scan")
            return cve_candidates
            
        except ET.ParseError as e:
            self.logger.error(f"Failed to parse Nmap XML: {e}")
            return []
        except Exception as e:
            self.logger.error(f"Error parsing Nmap file: {e}", exc_info=True)
            return []
    
    def _process_port(self, port: Element, target: str, os_info: str = "unknown") -> List[CVECandidate]:
        """Process a single port and extract CVE candidates"""
        candidates = []
        
        # Extract port info
        service_info = self._parse_service_info(port)
        port_num = service_info['port']
        service_name = service_info['service_name']
        version = service_info['version']
        product = service_info['product']
        
        if not service_name or port_num == '0':
            return candidates
        
        # Extract scan details from scripts
        scan_details = ""
        for script in port.findall('script'):
            script_id = script.get('id', '')
            output = script.get('output', '')
            scan_details += f"Script: {script_id}\nOutput: {output}\n\n"
        
        # Extract CVEs from NSE scripts
        script_cves = self._extract_cves_from_scripts(port)
        
        # Create candidates for script-detected CVEs
        for cve_id in script_cves:
            candidate = CVECandidate(
                cve_id=cve_id,
                target=target,
                port=port_num,
                service=service_name,
                version=version,
                scan_source='nmap',
                confidence=85,  # High confidence for script-detected CVEs
                os_info=os_info,
                scan_details=scan_details
            )
            candidates.append(candidate)
        
        # If no script CVEs, use CVE mapper
        if not script_cves:
            banner = f"{product} {version}".strip() if product else version
            mapped_cves = self.cve_mapper.map_service_to_cves(
                service_name, version, banner
            )
            
            for cve_id, confidence in mapped_cves:
                candidate = CVECandidate(
                    cve_id=cve_id,
                    target=target,
                    port=port_num,
                    service=service_name,
                    version=version,
                    scan_source='nmap',
                    confidence=confidence,
                    os_info=os_info,
                    scan_details=scan_details
                )
                candidates.append(candidate)
        
        return candidates
    
    def _parse_service_info(self, port: Element) -> Dict[str, Optional[str]]:
        """Extract service info from port element"""
        port_num = port.get('portid', '0')
        
        service = port.find('service')
        if service is None:
            return {
                'port': port_num,
                'service_name': 'unknown',
                'version': None,
                'product': None,
            }
        
        service_name = service.get('name', 'unknown').lower().strip()
        version = service.get('version', None)
        product = service.get('product', None)
        
        # Normalize service names
        service_map = {
            'http-proxy': 'http',
            'http-alt': 'http',
            'https': 'http',
            'ms-wbt-server': 'rdp',
            'microsoft-ds': 'smb',
            'netbios-ssn': 'smb',
        }
        
        service_name = service_map.get(service_name, service_name)
        
        return {
            'port': port_num,
            'service_name': service_name,
            'version': version,
            'product': product,
        }
    
    def _extract_cves_from_scripts(self, port: Element) -> List[str]:
        """Extract CVEs from NSE script outputs (vulners, vulscan, etc.)"""
        cve_ids = []
        
        # Check for script elements
        for script in port.findall('script'):
            script_id = script.get('id', '')
            script_output = script.get('output', '')
            
            # Scripts that typically report CVEs
            if script_id in ['vulners', 'vulscan', 'vuln', 'http-vuln-cve']:
                # Extract CVE IDs from output
                cve_pattern = r'CVE-\d{4}-\d{4,}'
                found_cves = re.findall(cve_pattern, script_output)
                cve_ids.extend(found_cves)
            
            # Also check script elem text
            if script.text:
                cve_pattern = r'CVE-\d{4}-\d{4,}'
                found_cves = re.findall(cve_pattern, script.text)
                cve_ids.extend(found_cves)
        
        # Remove duplicates while preserving order
        seen = set()
        unique_cves = []
        for cve in cve_ids:
            if cve not in seen:
                seen.add(cve)
                unique_cves.append(cve)
        
        return unique_cves
    
    def _deduplicate_candidates(self, candidates: List[CVECandidate]) -> List[CVECandidate]:
        """Remove duplicate CVE candidates"""
        seen = {}
        unique = []
        
        for candidate in candidates:
            key = (candidate.cve_id, candidate.target, candidate.port)
            
            # Keep the candidate with higher confidence
            if key not in seen or candidate.confidence > seen[key].confidence:
                if key in seen:
                    unique.remove(seen[key])
                seen[key] = candidate
                unique.append(candidate)
        
        return unique
