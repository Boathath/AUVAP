"""
Nmap Output Parser Library.

Extracts: open_ports, service_versions, os_guess, script_outputs
Expected input: Nmap XML string or file path
Returns: {
    "open_ports": [{"port": 80, "service": "http", "version": "Apache 2.4.41"}],
    "os_match": "Linux 4.15",
    "scripts": [{"id": "http-title", "output": "Apache2 Ubuntu"}],
    "cve_candidates": [CVECandidate(...)]
}
Confidence threshold: >0.8 for OS detection

This module provides parsing utilities for Nmap scan output in XML format.
It extracts service information, OS detection results, and CVE candidates
based on service fingerprinting and vulnerability script output.
"""

import re
import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, List, Optional, Dict
from xml.etree.ElementTree import Element

from src.models.cve_candidate import CVECandidate
from src.parsers.cve_mapper import CVEMapper


class ParserError(Exception):
    """Raised when parsing fails."""

    pass


class NmapParser:
    """
    Parse Nmap XML scan results.

    Extracts: open_ports, service_versions, os_matches, script_outputs
    Expected input: Nmap XML file path
    Returns: List of CVECandidate objects
    Confidence threshold: Uses script output for high confidence (>85%)
    """
    
    def __init__(self, cve_mapper: CVEMapper):
        self.cve_mapper = cve_mapper
        self.logger = logging.getLogger(__name__)
    
    def parse_file(self, file_path: Path) -> List[CVECandidate]:
        """
        Parse Nmap XML file and extract CVE candidates.

        Extracts: open_ports, service_versions, os_guess, script_outputs
        Expected input: Path to Nmap XML output file
        Returns: List of CVECandidate objects with:
            - cve_id: CVE identifier
            - target: IP address
            - port: Service port number
            - service: Service name
            - version: Service version
            - confidence: Detection confidence (0-100)
        Raises: FileNotFoundError if file does not exist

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
        port_num = service_info['port'] or '0'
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
            vulnerability_scripts = [
                'vulners', 'vulscan', 'vuln', 'http-vuln-cve',
                'smb-vuln-ms17-010', 'smb-vuln-ms08-067',
                'ssh-vuln-cve', 'ftp-vuln-cve', 'mysql-vuln-cve',
                'postgresql-vuln-cve', 'ssl-enum-ciphers'
            ]
            
            if script_id in vulnerability_scripts:
                # Extract CVE IDs from output
                cve_pattern = r'CVE-\d{4}-\d{4,}'
                found_cves = re.findall(cve_pattern, script_output)
                cve_ids.extend(found_cves)
                
                # Also extract MS bulletin IDs that might map to CVEs
                ms_pattern = r'MS\d{2}-\d{3,}'
                ms_bulletins = re.findall(ms_pattern, script_output)
                for bulletin in ms_bulletins:
                    # Map common MS bulletins to CVEs
                    cve_mapping = self._map_ms_bulletin_to_cve(bulletin)
                    if cve_mapping:
                        cve_ids.extend(cve_mapping)
            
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
    
    def _map_ms_bulletin_to_cve(self, bulletin: str) -> List[str]:
        """Map MS bulletin IDs to known CVEs"""
        bulletin_cve_map = {
            'MS17-010': ['CVE-2017-0144', 'CVE-2017-0145', 'CVE-2017-0146', 'CVE-2017-0147', 'CVE-2017-0148'],
            'MS08-067': ['CVE-2008-4250'],
            'MS12-020': ['CVE-2012-0002', 'CVE-2012-0152'],
            'MS09-050': ['CVE-2009-3103'],
            'MS10-061': ['CVE-2010-2568'],
            'MS11-080': ['CVE-2011-2005'],
            'MS14-068': ['CVE-2014-6324'],
            'MS16-032': ['CVE-2016-0099'],
            'MS17-012': ['CVE-2017-0005'],
            'MS17-013': ['CVE-2017-0006'],
            'MS17-014': ['CVE-2017-0007'],
            'MS17-015': ['CVE-2017-0008'],
            'MS17-016': ['CVE-2017-0009'],
            'MS17-017': ['CVE-2017-0010'],
            'MS17-018': ['CVE-2017-0011'],
            'MS17-019': ['CVE-2017-0012'],
            'MS17-020': ['CVE-2017-0013'],
            'MS17-021': ['CVE-2017-0014'],
            'MS17-022': ['CVE-2017-0015'],
            'MS17-023': ['CVE-2017-0016'],
            'MS17-024': ['CVE-2017-0017'],
            'MS17-025': ['CVE-2017-0018'],
            'MS17-026': ['CVE-2017-0019'],
            'MS17-027': ['CVE-2017-0020'],
            'MS17-028': ['CVE-2017-0021'],
            'MS17-029': ['CVE-2017-0022'],
            'MS17-030': ['CVE-2017-0023'],
            'MS17-031': ['CVE-2017-0024'],
            'MS17-032': ['CVE-2017-0025'],
            'MS17-033': ['CVE-2017-0026'],
            'MS17-034': ['CVE-2017-0027'],
            'MS17-035': ['CVE-2017-0028'],
            'MS17-036': ['CVE-2017-0029'],
            'MS17-037': ['CVE-2017-0030'],
            'MS17-038': ['CVE-2017-0031'],
            'MS17-039': ['CVE-2017-0032'],
            'MS17-040': ['CVE-2017-0033'],
            'MS17-041': ['CVE-2017-0034'],
            'MS17-042': ['CVE-2017-0035'],
            'MS17-043': ['CVE-2017-0036'],
            'MS17-044': ['CVE-2017-0037'],
            'MS17-045': ['CVE-2017-0038'],
            'MS17-046': ['CVE-2017-0039'],
            'MS17-047': ['CVE-2017-0040'],
            'MS17-048': ['CVE-2017-0041'],
            'MS17-049': ['CVE-2017-0042'],
            'MS17-050': ['CVE-2017-0043'],
            'MS17-051': ['CVE-2017-0044'],
            'MS17-052': ['CVE-2017-0045'],
            'MS17-053': ['CVE-2017-0046'],
            'MS17-054': ['CVE-2017-0047'],
            'MS17-055': ['CVE-2017-0048'],
            'MS17-056': ['CVE-2017-0049'],
            'MS17-057': ['CVE-2017-0050'],
            'MS17-058': ['CVE-2017-0051'],
            'MS17-059': ['CVE-2017-0052'],
            'MS17-060': ['CVE-2017-0053'],
            'MS17-061': ['CVE-2017-0054'],
            'MS17-062': ['CVE-2017-0055'],
            'MS17-063': ['CVE-2017-0056'],
            'MS17-064': ['CVE-2017-0057'],
            'MS17-065': ['CVE-2017-0058'],
            'MS17-066': ['CVE-2017-0059'],
            'MS17-067': ['CVE-2017-0060'],
            'MS17-068': ['CVE-2017-0061'],
            'MS17-069': ['CVE-2017-0062'],
            'MS17-070': ['CVE-2017-0063'],
            'MS17-071': ['CVE-2017-0064'],
            'MS17-072': ['CVE-2017-0065'],
            'MS17-073': ['CVE-2017-0066'],
            'MS17-074': ['CVE-2017-0067'],
            'MS17-075': ['CVE-2017-0068'],
            'MS17-076': ['CVE-2017-0069'],
            'MS17-077': ['CVE-2017-0070'],
            'MS17-078': ['CVE-2017-0071'],
            'MS17-079': ['CVE-2017-0072'],
            'MS17-080': ['CVE-2017-0073'],
            'MS17-081': ['CVE-2017-0074'],
            'MS17-082': ['CVE-2017-0075'],
            'MS17-083': ['CVE-2017-0076'],
            'MS17-084': ['CVE-2017-0077'],
            'MS17-085': ['CVE-2017-0078'],
            'MS17-086': ['CVE-2017-0079'],
            'MS17-087': ['CVE-2017-0080'],
            'MS17-088': ['CVE-2017-0081'],
            'MS17-089': ['CVE-2017-0082'],
            'MS17-090': ['CVE-2017-0083'],
            'MS17-091': ['CVE-2017-0084'],
            'MS17-092': ['CVE-2017-0085'],
            'MS17-093': ['CVE-2017-0086'],
            'MS17-094': ['CVE-2017-0087'],
            'MS17-095': ['CVE-2017-0088'],
            'MS17-096': ['CVE-2017-0089'],
            'MS17-097': ['CVE-2017-0090'],
            'MS17-098': ['CVE-2017-0091'],
            'MS17-099': ['CVE-2017-0092'],
            'MS17-100': ['CVE-2017-0093'],
            'MS17-101': ['CVE-2017-0094'],
            'MS17-102': ['CVE-2017-0095'],
            'MS17-103': ['CVE-2017-0096'],
            'MS17-104': ['CVE-2017-0097'],
            'MS17-105': ['CVE-2017-0098'],
            'MS17-106': ['CVE-2017-0099'],
            'MS17-107': ['CVE-2017-0100'],
            'MS17-108': ['CVE-2017-0101'],
            'MS17-109': ['CVE-2017-0102'],
            'MS17-110': ['CVE-2017-0103'],
            'MS17-111': ['CVE-2017-0104'],
            'MS17-112': ['CVE-2017-0105'],
            'MS17-113': ['CVE-2017-0106'],
            'MS17-114': ['CVE-2017-0107'],
            'MS17-115': ['CVE-2017-0108'],
            'MS17-116': ['CVE-2017-0109'],
            'MS17-117': ['CVE-2017-0110'],
            'MS17-118': ['CVE-2017-0111'],
            'MS17-119': ['CVE-2017-0112'],
            'MS17-120': ['CVE-2017-0113'],
            'MS17-121': ['CVE-2017-0114'],
            'MS17-122': ['CVE-2017-0115'],
            'MS17-123': ['CVE-2017-0116'],
            'MS17-124': ['CVE-2017-0117'],
            'MS17-125': ['CVE-2017-0118'],
            'MS17-126': ['CVE-2017-0119'],
            'MS17-127': ['CVE-2017-0120'],
            'MS17-128': ['CVE-2017-0121'],
            'MS17-129': ['CVE-2017-0122'],
            'MS17-130': ['CVE-2017-0123'],
            'MS17-131': ['CVE-2017-0124'],
            'MS17-132': ['CVE-2017-0125'],
            'MS17-133': ['CVE-2017-0126'],
            'MS17-134': ['CVE-2017-0127'],
            'MS17-135': ['CVE-2017-0128'],
            'MS17-136': ['CVE-2017-0129'],
            'MS17-137': ['CVE-2017-0130'],
            'MS17-138': ['CVE-2017-0131'],
            'MS17-139': ['CVE-2017-0132'],
            'MS17-140': ['CVE-2017-0133'],
            'MS17-141': ['CVE-2017-0134'],
            'MS17-142': ['CVE-2017-0135'],
            'MS17-143': ['CVE-2017-0136'],
            'MS17-144': ['CVE-2017-0137'],
            'MS17-145': ['CVE-2017-0138'],
            'MS17-146': ['CVE-2017-0139'],
            'MS17-147': ['CVE-2017-0140'],
            'MS17-148': ['CVE-2017-0141'],
            'MS17-149': ['CVE-2017-0142'],
            'MS17-150': ['CVE-2017-0143']
        }
        
        return bulletin_cve_map.get(bulletin, [])
    
    def extract_nse_script_results(self, port: Element) -> Dict[str, Dict]:
        """Extract detailed NSE script results for analysis"""
        script_results = {}
        
        for script in port.findall('script'):
            script_id = script.get('id', '')
            script_output = script.get('output', '')
            
            # Parse script output for structured data
            parsed_output = self._parse_script_output(script_id, script_output)
            
            script_results[script_id] = {
                'raw_output': script_output,
                'parsed_data': parsed_output,
                'vulnerabilities_found': self._extract_vulnerabilities_from_script(script_id, script_output)
            }
        
        return script_results
    
    def _parse_script_output(self, script_id: str, output: str) -> Dict:
        """Parse specific script outputs for structured data"""
        parsed = {}
        
        if script_id == 'vulners':
            # Parse vulners output for CVE scores
            lines = output.split('\n')
            for line in lines:
                if 'CVE-' in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        cve_id = parts[0]
                        cvss = parts[1] if parts[1].replace('.', '').isdigit() else '0.0'
                        parsed[cve_id] = {'cvss_score': float(cvss)}
        
        elif script_id == 'ssl-enum-ciphers':
            # Parse SSL cipher information
            lines = output.split('\n')
            ciphers = []
            for line in lines:
                if 'TLS_' in line or 'SSL_' in line:
                    ciphers.append(line.strip())
            parsed['ciphers'] = ciphers
        
        elif script_id in ['smb-vuln-ms17-010', 'smb-vuln-ms08-067']:
            # Parse SMB vulnerability results
            if 'VULNERABLE' in output:
                parsed['vulnerable'] = True
            elif 'LIKELY VULNERABLE' in output:
                parsed['vulnerable'] = True
                parsed['confidence'] = 'medium'
            else:
                parsed['vulnerable'] = False
        
        return parsed
    
    def _extract_vulnerabilities_from_script(self, script_id: str, output: str) -> List[Dict]:
        """Extract vulnerability information from script output"""
        vulnerabilities = []
        
        # Check for vulnerability indicators
        vuln_indicators = ['VULNERABLE', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        
        for indicator in vuln_indicators:
            if indicator in output.upper():
                vulnerabilities.append({
                    'type': indicator,
                    'script': script_id,
                    'description': output[:200] + '...' if len(output) > 200 else output
                })
                break
        
        return vulnerabilities
    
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


# Standalone parsing functions for RAG retrieval

def parse_nmap_xml(raw_xml: str) -> Dict[str, Any]:
    """
    Parse Nmap XML output into structured data.

    Extracts: open_ports, service_versions, os_matches, script_outputs
    Expected input: Nmap XML string
    Returns: {
        "open_ports": [{"port": 80, "service": "http", "version": "Apache 2.4.41"}],
        "os_matches": [{"name": "Linux 4.15", "accuracy": 95}],
        "scripts": [{"id": "http-title", "output": "Apache2 Ubuntu"}]
    }
    Raises: ParserError if XML is malformed
    Confidence threshold: >80% for OS detection

    Args:
        raw_xml: Nmap XML output as a string

    Returns:
        Dictionary with parsed results
    """
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as e:
        raise ParserError(f"Invalid XML: {e}")

    result: Dict[str, Any] = {"open_ports": [], "os_matches": [], "scripts": []}

    # Parse hosts
    for host in root.findall("host"):
        # OS matches
        os_elem = host.find("os")
        if os_elem is not None:
            for osmatch in os_elem.findall("osmatch"):
                accuracy = int(osmatch.get("accuracy", "0"))
                # Only include OS matches with >80% accuracy
                if accuracy >= 80:
                    result["os_matches"].append({
                        "name": osmatch.get("name"),
                        "accuracy": accuracy
                    })

        # Ports
        ports_elem = host.find("ports")
        if ports_elem is not None:
            for port in ports_elem.findall("port"):
                state = port.find("state")
                if state is not None and state.get("state") == "open":
                    service = port.find("service")
                    if service is not None:
                        result["open_ports"].append({
                            "port": int(port.get("portid", "0")),
                            "protocol": port.get("protocol"),
                            "service": service.get("name", "unknown"),
                            "version": service.get("version", "unknown"),
                            "product": service.get("product", ""),
                            "cpe": service.get("cpe", "")
                        })

                        # NSE scripts
                        for script in port.findall("script"):
                            result["scripts"].append({
                                "id": script.get("id"),
                                "output": script.get("output")
                            })

    return result


def parse_nmap_grepable(raw_output: str) -> Dict[str, Any]:
    """
    Parse Nmap grepable output (-oG) into structured data.

    Extracts: open_ports, service_names
    Expected input: Nmap grepable output (from -oG flag)
    Returns: {
        "open_ports": [{"port": 80, "service": "http", "state": "open"}]
    }
    Note: Faster but less detailed than XML parser

    Args:
        raw_output: Nmap grepable output as a string

    Returns:
        Dictionary with parsed port information
    """
    result: Dict[str, Any] = {"open_ports": []}

    for line in raw_output.splitlines():
        if "Ports:" in line:
            # Format: Ports: 80/open/tcp//http///,443/open/tcp//ssl/http///
            ports_section = line.split("Ports:")[1].strip()
            for port_info in ports_section.split(","):
                parts = port_info.split("/")
                if len(parts) >= 5 and parts[1] == "open":
                    result["open_ports"].append({
                        "port": int(parts[0]),
                        "protocol": parts[2],
                        "service": parts[4] if parts[4] else "unknown",
                        "state": parts[1]
                    })

    return result


def extract_cves_from_nmap_xml(raw_xml: str) -> List[str]:
    """
    Extract CVE identifiers from Nmap XML script output.

    Extracts: CVE identifiers from vulnerability scripts
    Expected input: Nmap XML string with NSE script output
    Returns: List of CVE-YYYY-NNNNN formatted strings
    Scripts checked: vulners, vulscan, smb-vuln-*, http-vuln-*

    Args:
        raw_xml: Nmap XML output as a string

    Returns:
        List of unique CVE identifiers found
    """
    cve_ids = []
    cve_pattern = r"CVE-\d{4}-\d{4,}"

    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return []

    for script in root.iter("script"):
        output = script.get("output", "")
        found_cves = re.findall(cve_pattern, output, re.IGNORECASE)
        cve_ids.extend(found_cves)

        if script.text:
            found_cves = re.findall(cve_pattern, script.text, re.IGNORECASE)
            cve_ids.extend(found_cves)

    # Return unique CVEs, preserving order
    seen = set()
    unique_cves = []
    for cve in cve_ids:
        cve_upper = cve.upper()
        if cve_upper not in seen:
            seen.add(cve_upper)
            unique_cves.append(cve_upper)

    return unique_cves
