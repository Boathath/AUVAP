"""
NSE integration utilities for LLM manager.
"""

from typing import List, Dict, Any
from src.utils.logger import logger


class NSEIntegration:
    """NSE script selection and integration utilities."""
    
    @staticmethod
    def suggest_nse_scripts_for_cve(cve_id: str, service: str, port: str, version: str = None) -> List[str]:
        """
        Suggest NSE scripts based on CVE and service information.
        
        Args:
            cve_id: CVE identifier
            service: Service name (http, ssh, smb, etc.)
            port: Port number
            version: Service version (optional)
            
        Returns:
            List of recommended NSE scripts
        """
        # Base vulnerability scripts
        base_scripts = ['vulners', 'vulscan']
        
        # Service-specific script mapping
        service_scripts = {
            'http': ['http-vuln-cve', 'http-title', 'http-server-header', 'http-methods', 'http-enum'],
            'https': ['http-vuln-cve', 'http-title', 'http-server-header', 'http-methods', 'http-enum', 'ssl-enum-ciphers'],
            'ssh': ['ssh-vuln-cve', 'ssh-hostkey', 'ssh-auth-methods'],
            'smb': ['smb-vuln-ms17-010', 'smb-vuln-ms08-067', 'smb-enum-shares'],
            'ftp': ['ftp-vuln-cve', 'ftp-anon'],
            'mysql': ['mysql-vuln-cve', 'mysql-info'],
            'postgresql': ['postgresql-vuln-cve', 'postgresql-info'],
            'rdp': ['rdp-vuln-ms12-020', 'rdp-enum-encryption'],
            'vnc': ['vnc-vuln-auth-bypass', 'realvnc-auth-bypass']
        }
        
        # CVE-specific script mapping
        cve_scripts = {
            'CVE-2017-0144': ['smb-vuln-ms17-010'],  # EternalBlue
            'CVE-2017-5638': ['http-vuln-cve'],      # Struts2
            'CVE-2014-6271': ['http-vuln-cve'],      # Shellshock
            'CVE-2021-44228': ['http-vuln-cve'],     # Log4j
            'CVE-2012-0022': ['rdp-vuln-ms12-020'],  # RDP
            'CVE-2008-4250': ['smb-vuln-ms08-067'],  # Conficker
            'CVE-2014-3566': ['ssl-poodle', 'ssl-enum-ciphers'], # POODLE
        }
        
        suggested_scripts = base_scripts.copy()
        
        # Add service-specific scripts
        service_lower = service.lower()
        if service_lower in service_scripts:
            suggested_scripts.extend(service_scripts[service_lower])
        
        # Add CVE-specific scripts
        if cve_id in cve_scripts:
            suggested_scripts.extend(cve_scripts[cve_id])
        
        # Add SSL/TLS scripts for secure ports
        if port and port in ['443', '8443', '993', '995', '465', '636'] or service_lower in ['https', 'imaps', 'pop3s', 'smtps', 'ldaps']:
            suggested_scripts.append('ssl-enum-ciphers')
        
        # Remove duplicates while preserving order
        seen = set()
        unique_scripts = []
        for script in suggested_scripts:
            if script not in seen:
                seen.add(script)
                unique_scripts.append(script)
        
        logger.debug(f"Suggested NSE scripts for {cve_id} ({service}:{port}): {unique_scripts}")
        return unique_scripts
    
    @staticmethod
    def generate_nse_scan_command(cve_id: str, target: str, port: str, service: str, version: str = None) -> Dict[str, Any]:
        """
        Generate NSE scan command parameters for LLM.
        
        Args:
            cve_id: CVE identifier
            target: Target IP address
            port: Target port
            service: Service name
            version: Service version (optional)
            
        Returns:
            Dictionary with nmap_scan parameters including NSE scripts
        """
        # Get suggested scripts
        suggested_scripts = NSEIntegration.suggest_nse_scripts_for_cve(cve_id, service, port, version)
        
        # Build scan parameters
        scan_params = {
            'target': target,
            'port': port,
            'scan_type': 'nse',  # Use NSE scan type
            'nse_scripts': suggested_scripts,
            'output_format': 'xml'  # XML format for better parsing
        }
        
        return scan_params